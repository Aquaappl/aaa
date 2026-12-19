// Escapist — tweaks.
//
// ellekit's injector loads the tweaks whose filters match this program, as on a jailbroken
// device. What cannot work as usual is MSHookFunction: it rewrites code, and code is not writable
// here (no JIT). So MSHookFunction / LHHookFunctions are answered by the runtime: every call that
// goes through a symbol pointer (calls between images: an app calling into a library, a library
// calling another) is redirected to the replacement, and the original stays callable through the
// pointer the tweak gets back. Calls inside one image cannot be redirected that way; Objective-C
// hooks (MSHookMessageEx, Logos %hook) are not affected and work fully.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "EKGuest.h"
#include <dlfcn.h>
#include <string.h>
#include <sys/stat.h>
#include <dirent.h>
#include <mach-o/dyld.h>

static void ek_prepare(const char *path)
{
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "path", path);
    int err = ek_call0(EK_OP_PREPARE, d, NULL);
    CFRelease(d);
    if (err) ek_log("tweaks: cannot prepare %s: %d", path, err);
}

static bool ek_jb_path(const char *rel, char *out, size_t size)
{
    if (ek_proc.jbrootLen == 0) return false;
    snprintf(out, size, "%s%s", ek_proc.jbroot, rel);
    struct stat st;
    return stat(out, &st) == 0;
}

typedef struct { void *function; void *replacement; void *oldptr; void *options; } ek_lhhook_t;

static void ek_MSHookFunction(void *symbol, void *replacement, void **result)
{
    if (symbol == NULL || replacement == NULL) { if (result) *result = NULL; return; }
    Dl_info info = { 0 };
    dladdr(replacement, &info);
    Dl_info target = { 0 };
    dladdr(symbol, &target);
    if (result) *result = symbol;
    ek_rebind_function_hook(symbol, replacement, info.dli_fbase);
    ek_log("tweaks: %s hooks %s%s%s", info.dli_fname ? strrchr(info.dli_fname, '/') + 1 : "?",
           target.dli_sname ?: "?", target.dli_fname ? " in " : "", target.dli_fname ? strrchr(target.dli_fname, '/') + 1 : "");
}

static int ek_LHHookFunctions(const ek_lhhook_t *hooks, int count)
{
    for (int i = 0; i < count; i++) ek_MSHookFunction(hooks[i].function, hooks[i].replacement, (void **)hooks[i].oldptr);
    return count;
}

static void *ek_MSHookFunctionEx(void *symbol, void *replacement, void **result, int options)
{
    (void)options;
    ek_MSHookFunction(symbol, replacement, result);
    return symbol;
}

static void ek_register_substrate(void *handle)
{
    void *f;
    if ((f = dlsym(handle, "MSHookFunction"))) ek_rebind(f, (void *)ek_MSHookFunction);
    if ((f = dlsym(handle, "LHHookFunctions"))) ek_rebind(f, (void *)ek_LHHookFunctions);
    if ((f = dlsym(handle, "MSHookFunctionEx"))) ek_rebind(f, (void *)ek_MSHookFunctionEx);
}

static void ek_tweaks_prepare_libs(void)
{
    static const char *libs[] = {
        "/usr/lib/libellekit.dylib",
        "/usr/lib/libsubstrate.dylib",
        "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libsubstitute.dylib",
    };
    char path[PATH_MAX];
    bool any = false;
    for (size_t i = 0; i < sizeof(libs) / sizeof(libs[0]); i++) {
        if (!ek_jb_path(libs[i], path, sizeof(path))) continue;
        ek_prepare(path);
        void *h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
        if (h == NULL) { ek_log("tweaks: %s: %s", libs[i], dlerror()); continue; }
        ek_register_substrate(h);
        any = true;
    }
    if (any) ek_rebind_commit();
}

const char *ek_tweaks_injector;

void ek_tweaks_prepare(void) {}   // the hooking libraries now load with the injector (ek_tweaks_load)

static bool ek_filter_matches(CFDictionaryRef filter);

// Whether any tweak in TweakInject has a filter that takes this process. When none does, neither
// the hooking libraries nor the injector are loaded: that was five libraries, an injector and a
// second GOT rewrite in every short command (patch.sh runs a couple of hundred; each took ~130 ms
// between its hooks and its main, build 091036d0615d), for nothing. The injector applies the same
// filters, so it would have loaded nothing either.
static bool ek_any_tweak_matches(int *count)
{
    *count = 0;
    char dir[PATH_MAX];
    if (!ek_jb_path("/usr/lib/TweakInject", dir, sizeof(dir))) return false;
    DIR *d = opendir(dir);
    if (d == NULL) return false;
    bool any = false;
    struct dirent *e;
    while (!any && (e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (n < 7 || strcmp(e->d_name + n - 6, ".plist") != 0) continue;
        *count += 1;
        char plist[PATH_MAX];
        snprintf(plist, sizeof(plist), "%s/%s", dir, e->d_name);
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:@(plist)];
        if ([info isKindOfClass:NSDictionary.class] && ek_filter_matches((__bridge CFDictionaryRef)info[@"Filter"])) any = true;
    }
    closedir(d);
    return any;
}

// ellekit's injector decides by the tweak's filter plist and dlopens it. If it left out a tweak whose
// filter matches this process (it looks for its directory through paths of the jailbreak it was built
// for), Escapist loads it the same way: the same filter rules (Bundles, Classes, Executables,
// CoreFoundationVersion) and the same order (reverse alphabetical, as ellekit's scandir sort).
static bool ek_filter_matches(CFDictionaryRef filter)
{
    if (filter == NULL || CFGetTypeID(filter) != CFDictionaryGetTypeID()) return false;
    CFArrayRef versions = CFDictionaryGetValue(filter, CFSTR("CoreFoundationVersion"));
    if (versions && CFGetTypeID(versions) == CFArrayGetTypeID() && CFArrayGetCount(versions) >= 1) {
        double lo = 0, hi = 0;
        CFTypeRef v = CFArrayGetValueAtIndex(versions, 0);
        if (CFGetTypeID(v) == CFNumberGetTypeID() && CFNumberGetValue(v, kCFNumberDoubleType, &lo) && lo > kCFCoreFoundationVersionNumber) return false;
        if (CFArrayGetCount(versions) >= 2) {
            v = CFArrayGetValueAtIndex(versions, 1);
            if (CFGetTypeID(v) == CFNumberGetTypeID() && CFNumberGetValue(v, kCFNumberDoubleType, &hi) && hi <= kCFCoreFoundationVersionNumber) return false;
        }
    }
    bool any = false;
    CFArrayRef bundles = CFDictionaryGetValue(filter, CFSTR("Bundles"));
    if (bundles && CFGetTypeID(bundles) == CFArrayGetTypeID()) {
        any = true;
        CFStringRef me = ek_proc.bundleID[0] ? CFStringCreateWithCString(NULL, ek_proc.bundleID, kCFStringEncodingUTF8) : NULL;
        bool hit = false;
        for (CFIndex i = 0; i < CFArrayGetCount(bundles) && !hit; i++) {
            CFStringRef id = CFArrayGetValueAtIndex(bundles, i);
            if (CFGetTypeID(id) != CFStringGetTypeID()) continue;
            hit = (me && CFStringCompare(me, id, kCFCompareCaseInsensitive) == kCFCompareEqualTo) || CFBundleGetBundleWithIdentifier(id) != NULL;
        }
        if (me) CFRelease(me);
        if (hit) return true;
    }
    CFArrayRef classes = CFDictionaryGetValue(filter, CFSTR("Classes"));
    if (classes && CFGetTypeID(classes) == CFArrayGetTypeID()) {
        any = true;
        for (CFIndex i = 0; i < CFArrayGetCount(classes); i++) {
            char name[256];
            CFStringRef c = CFArrayGetValueAtIndex(classes, i);
            if (CFGetTypeID(c) == CFStringGetTypeID() && CFStringGetCString(c, name, sizeof(name), kCFStringEncodingUTF8) && objc_getClass(name)) return true;
        }
    }
    CFArrayRef executables = CFDictionaryGetValue(filter, CFSTR("Executables"));
    if (executables && CFGetTypeID(executables) == CFArrayGetTypeID()) {
        any = true;
        const char *slash = ek_proc.path[0] ? strrchr(ek_proc.path, '/') : NULL;
        const char *exe = slash ? slash + 1 : getprogname();
        for (CFIndex i = 0; i < CFArrayGetCount(executables); i++) {
            char name[256];
            CFStringRef x = CFArrayGetValueAtIndex(executables, i);
            if (CFGetTypeID(x) == CFStringGetTypeID() && CFStringGetCString(x, name, sizeof(name), kCFStringEncodingUTF8) && exe && strcmp(name, exe) == 0) return true;
        }
    }
    (void)any;
    return false;
}

static bool ek_image_loaded(const char *file)
{
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        const char *base = name ? strrchr(name, '/') : NULL;
        if (base && strcmp(base + 1, file) == 0 && strstr(name, "/.jbroot-") != NULL) return true;
    }
    return false;
}

static int ek_reverse_alpha(const struct dirent **a, const struct dirent **b) { return -strcmp((*a)->d_name, (*b)->d_name); }

static void ek_tweaks_load_missing(NSArray *excluded)
{
    char dir[PATH_MAX];
    if (!ek_jb_path("/usr/lib/TweakInject", dir, sizeof(dir))) return;
    struct dirent **files = NULL;
    int n = scandir(dir, &files, NULL, ek_reverse_alpha);
    if (n < 0) return;
    for (int i = 0; i < n; i++) {
        const char *name = files[i]->d_name;
        size_t len = strlen(name);
        if (len > 6 && strcmp(name + len - 6, ".dylib") == 0 && ![excluded containsObject:@(name)] && !ek_image_loaded(name)) {
            char dylib[PATH_MAX], plist[PATH_MAX];
            snprintf(dylib, sizeof(dylib), "%s/%s", dir, name);
            snprintf(plist, sizeof(plist), "%s/%.*s.plist", dir, (int)(len - 6), name);
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:@(plist)];
            if ([info isKindOfClass:NSDictionary.class] && ek_filter_matches((__bridge CFDictionaryRef)info[@"Filter"])) {
                ek_prepare(dylib);
                void *h = dlopen(dylib, RTLD_LAZY | RTLD_GLOBAL);
                ek_log("tweaks: matching %s%s%s", name, h ? "" : " — failed: ", h ? "" : (dlerror() ?: "?"));
            }
        }
        free(files[i]);
    }
    free(files);
}

// One line saying which tweaks of TweakInject are in this process and which are not (filters decide),
// so a tweak that "does nothing" shows at once whether it was loaded at all.
static void ek_tweaks_report(void)
{
    char dir[PATH_MAX];
    if (!ek_jb_path("/usr/lib/TweakInject", dir, sizeof(dir))) return;
    DIR *d = opendir(dir);
    if (d == NULL) return;
    char loaded[1024] = "", skipped[1024] = "";
    struct dirent *e;
    uint32_t count = _dyld_image_count();
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (n < 7 || strcmp(e->d_name + n - 6, ".dylib") != 0) continue;
        bool in = false;
        for (uint32_t i = 0; i < count && !in; i++) {
            const char *name = _dyld_get_image_name(i);
            const char *base = name ? strrchr(name, '/') : NULL;
            in = base && strcmp(base + 1, e->d_name) == 0 && strstr(name, "/.jbroot-") != NULL;
        }
        char *list = in ? loaded : skipped;
        if (list[0]) strlcat(list, ", ", 1024);
        strlcat(list, e->d_name, 1024);
    }
    closedir(d);
    if (loaded[0] || skipped[0]) ek_log("tweaks: loaded %s; not for this process: %s", loaded[0] ? loaded : "none", skipped[0] ? skipped : "none");
}

void ek_tweaks_load(CFArrayRef exclusions)
{
    if (!ek_proc.tweaks) return;
    int count = 0;
    if (!ek_any_tweak_matches(&count)) {
        if (count && ek_proc.isApp) ek_tweaks_report();   // (a line per command was noise)
        return;
    }
    ek_tweaks_prepare_libs();
    NSArray *excluded = (__bridge NSArray *)exclusions;
    if (excluded.count) {
        // The autonomous injector cannot observe per-app exclusions. Keep the same
        // filter checks and load only the allowed matches through the existing loader.
        ek_log("tweaks: per-app exclusions %s", [excluded componentsJoinedByString:@","].UTF8String);
        ek_tweaks_load_missing(excluded);
        ek_tweaks_report();
        return;
    }
    static const char *injectors[] = {
        "/usr/lib/ellekit/libinjector.dylib",
        "/usr/lib/TweakLoader.dylib",
        "/usr/lib/TweakInject.dylib",
    };
    char path[PATH_MAX];
    for (size_t i = 0; i < sizeof(injectors) / sizeof(injectors[0]); i++) {
        if (!ek_jb_path(injectors[i], path, sizeof(path))) continue;
        // the tweaks themselves are signed when the injector opens them (its dlopen is the runtime's)
        ek_prepare(path);
        void *h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
        // success shows on the program's start line (one line per process instead of two)
        if (h) ek_tweaks_injector = injectors[i];
        else ek_log("tweaks: %s: %s", injectors[i], dlerror());
        if (h) ek_tweaks_load_missing(nil);
        if (h && (ek_proc.isApp || !ek_log_quiet())) ek_tweaks_report();
        return;
    }
}
