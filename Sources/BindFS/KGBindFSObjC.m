// Objective-C-level bindfs: rewrites the paths Foundation APIs receive and send to the
// mapped tree. Method swizzling only, so it cannot recurse into the C-level interposition.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#include "../litehook/src/litehook.h"
#import "KGBindFS.h"
#import "KGBindFSInternal.h"
#import "KGSwizzle.h"
#import "KGEnvironmentStore.h"
#import "KGSharedPreferencesPath.h"
#import "KGRuntime.h"

extern void CLOG(const char *format, ...);
// ==================== ObjC-level bindfs (no libc interpose -> no recursion) ==================
// Maps path prefixes into <HOME>/Documents/bindfs, then calls through. Uses only method swizzling,
// the mechanism we have proven to work on device.
static NSString* sbh_map_path(NSString* path) {
    if (!path || !g_bindfs_n) return path;
    const char* c = path.UTF8String;
    if (!c) return path;
    if (sbh_hidden(c)) return path;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(c, g_bindfs_prefixes[i])) continue;
        NSString* cand = [NSString stringWithFormat:@"%s%@", g_bindfs_root, path];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cand]) {
            CLOG("[fx] map %s -> %s", c, cand.UTF8String);
            return cand;
        }
        CLOG("[fx] map(miss) %s", c);
        return path;
    }
    {   // rootful layout (Sileo runs with CommandPath.prefix == ""); read only when present
        char b[1024];
        const char* r = sbh_bind_rootful(c, b, sizeof(b), 0);
        if (r) { CLOG("[fx] rmap %s -> %s", c, r); return [NSString stringWithUTF8String:r]; }
    }
    return path;
}
// Write intent: always land inside the fake tree, even for paths that do not exist yet.
static NSString* sbh_map_path_w(NSString* path) {
    if (!path || !g_bindfs_n) return path;
    const char* c = path.UTF8String;
    if (!c) return path;
    if (sbh_hidden(c)) return path;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(c, g_bindfs_prefixes[i])) continue;
        return [NSString stringWithFormat:@"%s%@", g_bindfs_root, path];
    }
    char b[1024];
    const char* r = sbh_bind_rootful(c, b, sizeof(b), 1);
    if (r) return [NSString stringWithUTF8String:r];
    return path;
}
static IMP o_fm_contents, o_fm_exists, o_fm_existsDir, o_fm_attrs, o_fm_contentsAtPath;
static IMP o_fm_createDir, o_fm_remove, o_fm_move, o_fm_copy, o_fm_createFile;
static IMP o_fm_symlink, o_fm_destsym, o_fm_enumerator, o_fm_subpaths, o_fm_setattrs;
static NSArray*  h_fm_contents(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return @[];
    return ((NSArray*(*)(id,SEL,NSString*,NSError**))o_fm_contents)(s, c, sbh_map_path(path), e); }
static BOOL      h_fm_exists(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return NO;
    return ((BOOL(*)(id,SEL,NSString*))o_fm_exists)(s, c, sbh_map_path(path)); }
static BOOL      h_fm_existsDir(id s, SEL c, NSString* path, BOOL* isDir) {
    if (path && sbh_hidden(path.UTF8String)) { if (isDir) *isDir = NO; return NO; }
    return ((BOOL(*)(id,SEL,NSString*,BOOL*))o_fm_existsDir)(s, c, sbh_map_path(path), isDir); }
static NSDictionary* h_fm_attrs(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSDictionary*(*)(id,SEL,NSString*,NSError**))o_fm_attrs)(s, c, sbh_map_path(path), e); }
static NSData*   h_fm_contentsAtPath(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSData*(*)(id,SEL,NSString*))o_fm_contentsAtPath)(s, c, sbh_map_path(path)); }
// Mutating operations: map to the fake tree even when the target does not exist yet, so Sileo's
// lists/cache/deb writes never land on the (read-only, absent) rootful host paths.
static BOOL h_fm_createDir(id s, SEL c, NSString* path, BOOL inter, NSDictionary* attr, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL,NSDictionary*,NSError**))o_fm_createDir)
        (s, c, sbh_map_path_w(path), inter, attr, e); }
static BOOL h_fm_remove(id s, SEL c, NSString* path, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSError**))o_fm_remove)(s, c, sbh_map_path_w(path), e); }
static BOOL h_fm_move(id s, SEL c, NSString* a, NSString* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_move)
        (s, c, sbh_map_path_w(a), sbh_map_path_w(b2), e); }
static BOOL h_fm_copy(id s, SEL c, NSString* a, NSString* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_copy)
        (s, c, sbh_map_path(a), sbh_map_path_w(b2), e); }
static BOOL h_fm_createFile(id s, SEL c, NSString* path, NSData* data, NSDictionary* attr) {
    return ((BOOL(*)(id,SEL,NSString*,NSData*,NSDictionary*))o_fm_createFile)
        (s, c, sbh_map_path_w(path), data, attr); }
static BOOL h_fm_symlink(id s, SEL c, NSString* path, NSString* dest, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_symlink)
        (s, c, sbh_map_path_w(path), dest, e); }
static NSString* h_fm_destsym(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSString*(*)(id,SEL,NSString*,NSError**))o_fm_destsym)(s, c, sbh_map_path(path), e); }
static id h_fm_enumerator(id s, SEL c, NSString* path) {
    return ((id(*)(id,SEL,NSString*))o_fm_enumerator)(s, c, sbh_map_path(path)); }
static NSArray* h_fm_subpaths(id s, SEL c, NSString* path) {
    return ((NSArray*(*)(id,SEL,NSString*))o_fm_subpaths)(s, c, sbh_map_path(path)); }
static BOOL h_fm_setattrs(id s, SEL c, NSDictionary* attr, NSString* path, NSError** e) {
    return ((BOOL(*)(id,SEL,NSDictionary*,NSString*,NSError**))o_fm_setattrs)
        (s, c, attr, sbh_map_path_w(path), e); }
static IMP o_data_file, o_data_file_opt, o_dict_file, o_arr_file;
static id sbh_call_orig4(IMP imp, id s, SEL c, NSString* p, NSInteger o, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSInteger,NSError**))imp)(s, c, sbh_map_path(p), o, e); }
static id h_data_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_data_file)(s, c, sbh_map_path(path)); }
static id h_data_file_opt(id s, SEL c, NSString* path, NSInteger opts, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) { if (e) *e = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil]; return nil; }
    return sbh_call_orig4(o_data_file_opt, s, c, path, opts, e); }
static id h_dict_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_dict_file)(s, c, sbh_map_path(path)); }
static id h_arr_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_arr_file)(s, c, sbh_map_path(path)); }
// Writes. Rootless Sileo writes its sources/lists under /var/jb, and those writes go through
// Foundation, which opens the file itself — so the path has to be rewritten here (the write
// destination usually does not exist yet, hence the write-intent mapper).
static IMP o_data_w1, o_data_w2, o_data_w3, o_data_w4, o_str_w1, o_str_w2, o_dict_w, o_arr_w;
static BOOL h_data_w1(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_data_w1)(s, c, sbh_map_path_w(p), atom); }
static BOOL h_data_w2(id s, SEL c, NSString* p, NSInteger opts, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSInteger,NSError**))o_data_w2)(s, c, sbh_map_path_w(p), opts, e); }
static NSURL* sbh_map_url_w(NSURL* u) {
    if (!u || !u.isFileURL) return u;
    NSString* m = sbh_map_path_w(u.path);
    return m ? [NSURL fileURLWithPath:m] : u;
}
static BOOL h_data_w3(id s, SEL c, NSURL* u, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL))o_data_w3)(s, c, sbh_map_url_w(u), atom); }
static NSInteger h_data_w4(id s, SEL c, NSURL* u, NSInteger opts, NSError** e) {
    return ((NSInteger(*)(id,SEL,NSURL*,NSInteger,NSError**))o_data_w4)
        (s, c, sbh_map_url_w(u), opts, e); }
static BOOL h_str_w1(id s, SEL c, NSString* p, BOOL atom, NSUInteger enc, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL,NSUInteger,NSError**))o_str_w1)
        (s, c, sbh_map_path_w(p), atom, enc, e); }
static BOOL h_str_w2(id s, SEL c, NSURL* u, BOOL atom, NSUInteger enc, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL,NSUInteger,NSError**))o_str_w2)
        (s, c, sbh_map_url_w(u), atom, enc, e); }
static BOOL h_dict_w(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_dict_w)(s, c, sbh_map_path_w(p), atom); }
static BOOL h_arr_w(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_arr_w)(s, c, sbh_map_path_w(p), atom); }

// URL-flavoured FileManager APIs. Foundation opens the file itself, so the path has to be
// rewritten before the call. Evander (Sileo's networking layer) enumerates the apt sources
// directory with `contentsOfDirectory(at:includingPropertiesForKeys:)` — the URL variant — which
// would otherwise silently return nothing for a rootless /var/jb path.
static NSURL* sbh_map_url_r(NSURL* u) {
    if (!u || !u.isFileURL) return u;
    NSString* m = sbh_map_path(u.path);
    return m ? [NSURL fileURLWithPath:m] : u;
}
static IMP o_fm_contents_url, o_fm_createDir_url, o_fm_remove_url, o_fm_move_url,
           o_fm_copy_url, o_fm_symlink_url, o_fm_enumerator_url;
static NSArray* h_fm_contents_url(id s, SEL c, NSURL* u, NSArray* keys, NSInteger opts, NSError** e) {
    if (u.isFileURL && u.path && sbh_hidden(u.path.UTF8String)) return @[];
    return ((NSArray*(*)(id,SEL,NSURL*,NSArray*,NSInteger,NSError**))o_fm_contents_url)
        (s, c, sbh_map_url_r(u), keys, opts, e); }
static id h_fm_enumerator_url(id s, SEL c, NSURL* u, NSArray* keys, NSInteger opts, void* handler) {
    return ((id(*)(id,SEL,NSURL*,NSArray*,NSInteger,void*))o_fm_enumerator_url)
        (s, c, sbh_map_url_r(u), keys, opts, handler); }
static BOOL h_fm_createDir_url(id s, SEL c, NSURL* u, BOOL inter, NSDictionary* attr, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL,NSDictionary*,NSError**))o_fm_createDir_url)
        (s, c, sbh_map_url_w(u), inter, attr, e); }
static BOOL h_fm_remove_url(id s, SEL c, NSURL* u, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSError**))o_fm_remove_url)(s, c, sbh_map_url_w(u), e); }
static BOOL h_fm_move_url(id s, SEL c, NSURL* a, NSURL* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_move_url)
        (s, c, sbh_map_url_r(a), sbh_map_url_w(b2), e); }
static BOOL h_fm_copy_url(id s, SEL c, NSURL* a, NSURL* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_copy_url)
        (s, c, sbh_map_url_r(a), sbh_map_url_w(b2), e); }
static BOOL h_fm_symlink_url(id s, SEL c, NSURL* u, NSURL* dest, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_symlink_url)
        (s, c, sbh_map_url_w(u), dest, e); }

// Content reads. Swift's `String(contentsOf:)` / `Data(contentsOf:)` land on Foundation's
// NSString/NSData initialisers, which read the file themselves — again unhookable from our side,
// so the path has to be rewritten before the call. Sileo parses sources and apt Packages files
// this way.
static IMP o_data_url, o_data_url_opt, o_data_init_file, o_data_init_file_opt;
static IMP o_data_init_url, o_data_init_url_opt;
static IMP o_handle_read_path, o_handle_write_path, o_handle_update_path;
static IMP o_handle_read_url, o_handle_write_url, o_handle_update_url;
static IMP o_url_resolve_links;
typedef id KGDataURLInitializer(id __attribute__((ns_consumed)), SEL, NSURL *) __attribute__((ns_returns_retained));
typedef id KGDataURLInitializerOptions(id __attribute__((ns_consumed)), SEL, NSURL *, NSUInteger, NSError **) __attribute__((ns_returns_retained));
static id h_data_init_url(id __attribute__((ns_consumed)) s, SEL c, NSURL *u) __attribute__((ns_returns_retained));
static id h_data_init_url_opt(id __attribute__((ns_consumed)) s, SEL c, NSURL *u, NSUInteger options, NSError **error) __attribute__((ns_returns_retained));
static void KGTraceFoundationRead(NSString *api, NSString *path, NSData *data) {
    if (!KGRGetenv("KAGURA_FS_READ_DEBUG") || !path) return;
    NSString *root = g_bindfs_root[0] ? @(g_bindfs_root) : nil;
    if (![path hasPrefix:@"/var/jb/"] && !(root && [path hasPrefix:[root stringByAppendingString:@"/"]])) return;
    CLOG("[fsread] %s path=%s bytes=%lld", api.UTF8String, path.UTF8String, data ? (long long)data.length : -1LL);
}
void KGTraceSwiftFileRead(const char *path, size_t bytes) {
    if (KGRGetenv("KAGURA_FS_READ_DEBUG") && path && sbh_prefixof(path, "/var/jb"))
        CLOG("[fsread] Swift.Data path=%s bytes=%zu", path, bytes);
}
static IMP o_str_init_file_enc, o_str_init_file_used, o_str_init_url_enc, o_str_init_url_used;
static id h_data_url(id s, SEL c, NSURL* u) {
    NSData *result = ((id(*)(id,SEL,NSURL*))o_data_url)(s, c, sbh_map_url_r(u));
    KGTraceFoundationRead(@"dataWithContentsOfURL", u.path, result);
    return result; }
static id h_data_url_opt(id s, SEL c, NSURL* u, NSInteger o, NSError** e) {
    NSData *result = ((id(*)(id,SEL,NSURL*,NSInteger,NSError**))o_data_url_opt)(s, c, sbh_map_url_r(u), o, e);
    KGTraceFoundationRead(@"dataWithContentsOfURL:options", u.path, result);
    return result; }
static id h_data_init_file(id s, SEL c, NSString* p) {
    return ((id(*)(id,SEL,NSString*))o_data_init_file)(s, c, sbh_map_path(p)); }
static id h_data_init_file_opt(id s, SEL c, NSString* p, NSInteger o, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSInteger,NSError**))o_data_init_file_opt)(s, c, sbh_map_path(p), o, e); }
static id h_data_init_url(id __attribute__((ns_consumed)) s, SEL c, NSURL *u) {
    NSData *result = ((KGDataURLInitializer *)o_data_init_url)(s, c, sbh_map_url_r(u));
    KGTraceFoundationRead(@"initWithContentsOfURL", u.path, result);
    return result;
}
static id h_data_init_url_opt(id __attribute__((ns_consumed)) s, SEL c, NSURL *u, NSUInteger options, NSError **error) {
    NSData *result = ((KGDataURLInitializerOptions *)o_data_init_url_opt)(s, c, sbh_map_url_r(u), options, error);
    KGTraceFoundationRead(@"initWithContentsOfURL:options", u.path, result);
    return result;
}
static id h_handle_read_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_read_path)(s, c, sbh_map_path(path));
}
static id h_handle_write_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_write_path)(s, c, sbh_map_path_w(path));
}
static id h_handle_update_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_update_path)(s, c, sbh_map_path_w(path));
}
static id h_handle_read_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_read_url)(s, c, sbh_map_url_r(url), error);
}
static id h_handle_write_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_write_url)(s, c, sbh_map_url_w(url), error);
}
static id h_handle_update_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_update_url)(s, c, sbh_map_url_w(url), error);
}
static NSURL *h_url_resolve_links(NSURL *self, SEL selector) {
    NSURL *mapped = sbh_map_url_r(self);
    NSURL *result = ((id(*)(id,SEL))o_url_resolve_links)(mapped, selector);
    // Only virtual inputs get virtual outputs. Host physical paths must remain
    // physical, including setup/staging paths used by Foundation itself.
    if (self.isFileURL && ![mapped.path isEqual:self.path] && g_bindfs_root[0]) {
        NSString *root = @(g_bindfs_root);
        NSArray *aliases = [root hasPrefix:@"/private/var/"] ? @[root, [root substringFromIndex:8]] :
            ([root hasPrefix:@"/var/"] ? @[root, [@"/private" stringByAppendingString:root]] : @[root]);
        for (NSString *prefix in aliases) if ([result.path hasPrefix:[prefix stringByAppendingString:@"/"]])
            return [NSURL fileURLWithPath:[result.path substringFromIndex:prefix.length]];
    }
    return result;
}
// Swift Foundation can bypass all Objective-C NSData/NSString entry points.
// Rebind matching *Swift ABI* entry points in non-system images only. Never
// touch the host's own slots: its Swift shim calls the originals via those slots.
typedef struct { const char *symbol; const char *replacementName; void *original; void *replacement; } KGSwiftIOEntry;
static KGSwiftIOEntry g_swiftIO[] = {
    {"$s10Foundation4DataV10contentsOf7optionsAcA3URLVh_So20NSDataReadingOptionsVtKcfC", "KGSwiftMappedDataRead", NULL, NULL},
    {"$s10Foundation4DataV5write2to7optionsyAA3URLV_So20NSDataWritingOptionsVtKF", "KGSwiftMappedDataWrite", NULL, NULL},
    {"$sSS10FoundationE10contentsOf8encodingSSAA3URLVh_SSAAE8EncodingVtKcfC", "KGSwiftMappedStringRead", NULL, NULL},
    {"$sSS10FoundationE10contentsOfSSAA3URLVh_tKcfC", "KGSwiftMappedStringAutoRead", NULL, NULL},
    {"$s10Foundation3URLV23resolvingSymlinksInPathACyF", "KGSwiftMappedResolveLinks", NULL, NULL},
};
static void KGSwiftIOAddedImage(const struct mach_header *header, intptr_t slide) {
    if (header == _dyld_get_image_header(0) || (header->flags & MH_DYLIB_IN_CACHE)) return;
    for (NSUInteger i = 0; i < sizeof(g_swiftIO) / sizeof(g_swiftIO[0]); i++) {
        KGSwiftIOEntry *entry = &g_swiftIO[i];
        if (entry->original && entry->replacement)
            litehook_rebind_symbol((const mach_header_u *)header, entry->original, entry->replacement, NULL);
    }
}
static void KGInstallSwiftIOHooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSUInteger i = 0; i < sizeof(g_swiftIO) / sizeof(g_swiftIO[0]); i++) {
            KGSwiftIOEntry *entry = &g_swiftIO[i];
            entry->original = dlsym(RTLD_DEFAULT, entry->symbol);
            entry->replacement = dlsym(RTLD_DEFAULT, entry->replacementName);
            CLOG("[swift-fs] %s available=%d", entry->replacementName, entry->original && entry->replacement);
        }
        _dyld_register_func_for_add_image(KGSwiftIOAddedImage);
    });
}
static id h_str_init_file_enc(id s, SEL c, NSString* p, NSUInteger enc, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSUInteger,NSError**))o_str_init_file_enc)(s, c, sbh_map_path(p), enc, e); }
static id h_str_init_file_used(id s, SEL c, NSString* p, NSUInteger* enc, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSUInteger*,NSError**))o_str_init_file_used)(s, c, sbh_map_path(p), enc, e); }
static id h_str_init_url_enc(id s, SEL c, NSURL* u, NSUInteger enc, NSError** e) {
    return ((id(*)(id,SEL,NSURL*,NSUInteger,NSError**))o_str_init_url_enc)(s, c, sbh_map_url_r(u), enc, e); }
static id h_str_init_url_used(id s, SEL c, NSURL* u, NSUInteger* enc, NSError** e) {
    return ((id(*)(id,SEL,NSURL*,NSUInteger*,NSError**))o_str_init_url_used)(s, c, sbh_map_url_r(u), enc, e); }

static BOOL h_url_reachable(NSURL* self, SEL _cmd, NSError** err) {
    const char* p = self.fileSystemRepresentation;
    if (!p) return NO;
    char b[1024];
    const char* q = sbh_bind(p, b, sizeof(b));
    struct stat st;
    if (stat(q, &st) == 0) return YES;
    if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
    return NO;
}

void sbh_bindfs_objc_init(void) {
    if (!g_bindfs_n) return;
    Class fm = [NSFileManager class];
    Class fmReal = object_getClass([NSFileManager defaultManager]);
    CLOG("[fx] NSFileManager=%s defaultManager class=%s", class_getName(fm), class_getName(fmReal));
    swizzleAny(fm, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, &o_fm_contents);
    if (fmReal != fm) swizzleAny(fmReal, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, NULL);
    swizzleAny(fm, "fileExistsAtPath:",            (IMP)h_fm_exists,   &o_fm_exists);
    swizzleAny(fm, "fileExistsAtPath:isDirectory:",(IMP)h_fm_existsDir,&o_fm_existsDir);
    swizzleAny(fm, "attributesOfItemAtPath:error:",(IMP)h_fm_attrs,    &o_fm_attrs);
    swizzleAny(fm, "contentsAtPath:",              (IMP)h_fm_contentsAtPath, &o_fm_contentsAtPath);
    swizzleCls([NSData class],        "dataWithContentsOfFile:",                 (IMP)h_data_file,     &o_data_file);
    swizzleCls([NSData class],        "dataWithContentsOfFile:options:error:",   (IMP)h_data_file_opt, &o_data_file_opt);
    swizzleCls([NSDictionary class],  "dictionaryWithContentsOfFile:",           (IMP)h_dict_file,     &o_dict_file);
    swizzleCls([NSArray class],       "arrayWithContentsOfFile:",                (IMP)h_arr_file,      &o_arr_file);
    swizzle(fm, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir, &o_fm_createDir);
    if (fmReal != fm) swizzle(fmReal, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir, NULL);
    swizzle(fm, "removeItemAtPath:error:",        (IMP)h_fm_remove,      &o_fm_remove);
    if (fmReal != fm) swizzle(fmReal, "removeItemAtPath:error:", (IMP)h_fm_remove, NULL);
    swizzle(fm, "moveItemAtPath:toPath:error:",   (IMP)h_fm_move,        &o_fm_move);
    swizzle(fm, "copyItemAtPath:toPath:error:",   (IMP)h_fm_copy,        &o_fm_copy);
    swizzle(fm, "createFileAtPath:contents:attributes:", (IMP)h_fm_createFile, &o_fm_createFile);
    if (fmReal != fm) swizzle(fmReal, "createFileAtPath:contents:attributes:", (IMP)h_fm_createFile, NULL);
    swizzle(fm, "createSymbolicLinkAtPath:withDestinationPath:error:", (IMP)h_fm_symlink, &o_fm_symlink);
    swizzle(fm, "destinationOfSymbolicLinkAtPath:error:", (IMP)h_fm_destsym, &o_fm_destsym);
    swizzle(fm, "enumeratorAtPath:",              (IMP)h_fm_enumerator,  &o_fm_enumerator);
    swizzle(fm, "subpathsAtPath:",                (IMP)h_fm_subpaths,    &o_fm_subpaths);
    swizzle(fm, "setAttributes:ofItemAtPath:error:", (IMP)h_fm_setattrs, &o_fm_setattrs);
    swizzle([NSURL class], "checkResourceIsReachableAndReturnError:", (IMP)h_url_reachable, NULL);
    swizzle(fm, "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)h_fm_contents_url, &o_fm_contents_url);
    if (fmReal != fm) swizzle(fmReal, "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)h_fm_contents_url, NULL);
    swizzle(fm, "enumeratorAtURL:includingPropertiesForKeys:options:errorHandler:", (IMP)h_fm_enumerator_url, &o_fm_enumerator_url);
    swizzle(fm, "createDirectoryAtURL:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir_url, &o_fm_createDir_url);
    if (fmReal != fm) swizzle(fmReal, "createDirectoryAtURL:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir_url, NULL);
    swizzle(fm, "removeItemAtURL:error:", (IMP)h_fm_remove_url, &o_fm_remove_url);
    if (fmReal != fm) swizzle(fmReal, "removeItemAtURL:error:", (IMP)h_fm_remove_url, NULL);
    swizzle(fm, "moveItemAtURL:toURL:error:", (IMP)h_fm_move_url, &o_fm_move_url);
    swizzle(fm, "copyItemAtURL:toURL:error:", (IMP)h_fm_copy_url, &o_fm_copy_url);
    swizzle(fm, "createSymbolicLinkAtURL:withDestinationURL:error:", (IMP)h_fm_symlink_url, &o_fm_symlink_url);
    swizzle([NSData class],      "writeToFile:atomically:",                    (IMP)h_data_w1, &o_data_w1);
    swizzle([NSData class],      "writeToFile:options:error:",                 (IMP)h_data_w2, &o_data_w2);
    swizzle([NSData class],      "writeToURL:atomically:",                     (IMP)h_data_w3, &o_data_w3);
    swizzle([NSData class],      "writeToURL:options:error:",                  (IMP)h_data_w4, &o_data_w4);
    swizzle([NSString class],    "writeToFile:atomically:encoding:error:",     (IMP)h_str_w1,  &o_str_w1);
    swizzle([NSString class],    "writeToURL:atomically:encoding:error:",      (IMP)h_str_w2,  &o_str_w2);
    swizzle([NSDictionary class], "writeToFile:atomically:",                   (IMP)h_dict_w,  &o_dict_w);
    swizzle([NSArray class],     "writeToFile:atomically:",                    (IMP)h_arr_w,   &o_arr_w);
    swizzleCls([NSData class],   "dataWithContentsOfURL:",                     (IMP)h_data_url, &o_data_url);
    swizzleCls([NSData class],   "dataWithContentsOfURL:options:error:",       (IMP)h_data_url_opt, &o_data_url_opt);
    swizzle([NSData class],      "initWithContentsOfFile:",                    (IMP)h_data_init_file, &o_data_init_file);
    swizzle([NSData class],      "initWithContentsOfFile:options:error:",      (IMP)h_data_init_file_opt, &o_data_init_file_opt);
    swizzle([NSData class],      "initWithContentsOfURL:",                    (IMP)h_data_init_url, &o_data_init_url);
    swizzle([NSData class],      "initWithContentsOfURL:options:error:",      (IMP)h_data_init_url_opt, &o_data_init_url_opt);
    swizzleCls([NSFileHandle class], "fileHandleForReadingAtPath:", (IMP)h_handle_read_path, &o_handle_read_path);
    swizzleCls([NSFileHandle class], "fileHandleForWritingAtPath:", (IMP)h_handle_write_path, &o_handle_write_path);
    swizzleCls([NSFileHandle class], "fileHandleForUpdatingAtPath:", (IMP)h_handle_update_path, &o_handle_update_path);
    swizzleCls([NSFileHandle class], "fileHandleForReadingFromURL:error:", (IMP)h_handle_read_url, &o_handle_read_url);
    swizzleCls([NSFileHandle class], "fileHandleForWritingToURL:error:", (IMP)h_handle_write_url, &o_handle_write_url);
    swizzleCls([NSFileHandle class], "fileHandleForUpdatingURL:error:", (IMP)h_handle_update_url, &o_handle_update_url);
    swizzle([NSURL class], "URLByResolvingSymlinksInPath", (IMP)h_url_resolve_links, &o_url_resolve_links);
    KGInstallSwiftIOHooks();
    swizzle([NSString class],    "initWithContentsOfFile:encoding:error:",     (IMP)h_str_init_file_enc,  &o_str_init_file_enc);
    swizzle([NSString class],    "initWithContentsOfFile:usedEncoding:error:", (IMP)h_str_init_file_used, &o_str_init_file_used);
    swizzle([NSString class],    "initWithContentsOfURL:encoding:error:",      (IMP)h_str_init_url_enc,   &o_str_init_url_enc);
    swizzle([NSString class],    "initWithContentsOfURL:usedEncoding:error:",  (IMP)h_str_init_url_used,  &o_str_init_url_used);
    CLOG("[fx] objc bindfs installed");

    // End-to-end probe for the Foundation file APIs Sileo uses against /var/jb. Enable with
    // KAGURA_SELFTEST_WRITE=1; it writes, reads back, enumerates and removes one source file.
    const char* selftest = KGRGetenv("KAGURA_SELFTEST_WRITE");
    if (selftest && selftest[0] == '1') {
        NSString* dir = @"/var/jb/etc/apt/sources.list.d";
        NSString* probe = [dir stringByAppendingPathComponent:@"_sbhost_probe.sources"];
        NSString* body = @"Types: deb\nURIs: https://example.invalid/\nSuites: x\nComponents: main\n";
        NSError* ew = nil, *er = nil, *el = nil, *ed = nil;
        BOOL wrote = [body writeToFile:probe atomically:YES encoding:NSUTF8StringEncoding error:&ew];
        NSString* back = [NSString stringWithContentsOfFile:probe encoding:NSUTF8StringEncoding error:&er];
        NSArray* items = [[NSFileManager defaultManager]
            contentsOfDirectoryAtURL:[NSURL fileURLWithPath:dir]
            includingPropertiesForKeys:nil options:0 error:&el];
        BOOL listed = NO;
        for (NSURL* u in items) if ([u.lastPathComponent isEqualToString:@"_sbhost_probe.sources"]) listed = YES;
        BOOL removed = [[NSFileManager defaultManager]
            removeItemAtURL:[NSURL fileURLWithPath:probe] error:&ed];
        CLOG("[selftest] write=%d(%s) readback=%lu items=%lu listed=%d removed=%d",
             (int)wrote, wrote ? "ok" : (ew.localizedDescription.UTF8String ?: "?"),
             (unsigned long)back.length, (unsigned long)items.count, (int)listed, (int)removed);
    }
}
