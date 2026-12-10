// Escapist — signing guest code (see EKSigner.h). Signing itself is LiveContainer's ZSign.
#import "EKSigner.h"
#import <Security/Security.h>
#include <sys/xattr.h>
#include "../../Shared/EKMeta.h"
#import "EKPaths.h"
#import "EKLog.h"
#import "EKMachOBridge.h"
#include "EKZSign.h"
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <os/lock.h>

static NSString *const kCertFile = @"certificate.plist";
static NSString *const kDBFile = @"sigdb.plist";

// roothide programs find their libraries through "@loader_path/.jbroot/…": every directory of the
// jbroot holding a Mach-O has a relative ".jbroot" link to the jbroot (dpkg's roothide hook makes
// them on a real device; here the signer does, before dyld or the walk below needs one).
static void EKEnsureJBRootLink(NSString *dir)
{
    NSString *jb = EKPaths.jbroot;
    if (jb == nil) return;
    if (![dir isEqualToString:jb] && ![dir hasPrefix:[jb stringByAppendingString:@"/"]]) return;
    NSString *link = [dir stringByAppendingPathComponent:@".jbroot"];
    struct stat st;
    if (lstat(link.fileSystemRepresentation, &st) == 0) return;
    NSString *rel = [dir substringFromIndex:jb.length];
    NSUInteger depth = 0;
    for (NSString *c in [rel componentsSeparatedByString:@"/"]) if (c.length) depth++;
    NSMutableString *target = [NSMutableString string];
    for (NSUInteger i = 0; i < depth; i++) [target appendString:i ? @"/.." : @".."];
    if (depth == 0) [target setString:@"."];
    symlink(target.fileSystemRepresentation, link.fileSystemRepresentation);
}

// Records are keyed by the path inside Library/Escapist/: an update of Escapist moves its data
// container (a new UUID in every path), and every program was signed again as if new (build
// ce2f75e7f495). The file's own key (device, inode, size, time) still decides whether it changed.
static NSString *EKDBKey(NSString *path)
{
    if (![path hasPrefix:@"/var/mobile/Containers/Data/Application/"] && ![path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) return path;
    NSRange r = [path rangeOfString:@"/Library/Escapist/"];
    return r.location == NSNotFound ? path : [@"@" stringByAppendingString:[path substringFromIndex:r.location + 1]];
}

static NSDictionary *EKCertificateQuery(void)
{
    return @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
              (__bridge id)kSecAttrService: @"org.aquaappl.escapist.signer",
              (__bridge id)kSecAttrAccount: @"certificate" };
}

static OSStatus EKStoreCertificate(NSDictionary *record)
{
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:record format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    if (!data) return errSecParam;
    NSDictionary *attrs = @{ (__bridge id)kSecValueData: data,
                             (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
    NSMutableDictionary *query = [EKCertificateQuery() mutableCopy];
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)attrs);
    if (status != errSecItemNotFound) return status;
    [query addEntriesFromDictionary:attrs];
    return SecItemAdd((__bridge CFDictionaryRef)query, NULL);
}

// A signing operation retains its identity even if the loader replaces the certificate.
@interface EKSigningIdentity : NSObject
@property (nonatomic, readonly) void *handle;
- (instancetype)initWithHandle:(void *)handle;
@end

@implementation EKSigningIdentity
- (instancetype)initWithHandle:(void *)handle
{
    if (!handle) return nil;
    if ((self = [super init])) _handle = handle;
    return self;
}
- (void)dealloc { EKZSignAssetFree(_handle); }
@end

@implementation EKSigner {
    NSString *_summary;
    os_unfair_lock _lock;
    NSMutableDictionary<NSString *, NSDictionary *> *_db;   // path → {k, e, b}
    BOOL _dirty;
    EKSigningIdentity *_asset;
    NSData *_p12;
    NSString *_password;
    dispatch_queue_t _saveQueue;
}

+ (EKSigner *)shared
{
    static EKSigner *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [EKSigner new]; });
    return s;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _lock = OS_UNFAIR_LOCK_INIT;
        _saveQueue = dispatch_queue_create("escapist.sigdb", DISPATCH_QUEUE_SERIAL);
        NSDictionary *db = [NSDictionary dictionaryWithContentsOfFile:[EKPaths.state stringByAppendingPathComponent:kDBFile]];
        _db = [NSMutableDictionary dictionary];
        for (NSString *k in db) {
            if ([k isKindOfClass:NSString.class]) _db[EKDBKey(k)] = db[k];
        }
        NSString *legacy = [EKPaths.state stringByAppendingPathComponent:kCertFile];
        NSMutableDictionary *query = [EKCertificateQuery() mutableCopy];
        query[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        NSData *data = CFBridgingRelease(result);
        NSDictionary *cert = data ? [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:nil] : nil;
        if (status == errSecItemNotFound) {
            cert = [NSDictionary dictionaryWithContentsOfFile:legacy];
            if (cert[@"p12"]) status = EKStoreCertificate(cert);
        }
        if (status == errSecSuccess && cert[@"p12"] && [NSFileManager.defaultManager fileExistsAtPath:legacy]) {
            NSError *err;
            if (![NSFileManager.defaultManager removeItemAtPath:legacy error:&err]) EKLog(@"signer: legacy certificate cleanup: %@", err.localizedDescription);
        }
        _summary = cert[@"summary"];
        _p12 = cert[@"p12"];
        _password = cert[@"password"];
    }
    return self;
}

#pragma mark - Certificate

- (BOOL)hasCertificate { return _p12.length > 0; }

- (NSString *)certificateSummary
{
    if (!self.hasCertificate) return nil;
    return _summary ?: @"certificate imported";
}

- (BOOL)setCertificate:(NSData *)p12 password:(NSString *)password error:(NSString **)error
{
    void *asset = EKZSignAssetCreate(p12.bytes, (int)p12.length, password.UTF8String ?: "");
    if (asset == NULL) {
        if (error) *error = @"The certificate could not be opened (wrong password?)";
        return NO;
    }
    NSString *summary = [NSString stringWithFormat:@"imported %@", [NSDateFormatter localizedStringFromDate:NSDate.date dateStyle:NSDateFormatterMediumStyle timeStyle:NSDateFormatterShortStyle]];
    OSStatus status = EKStoreCertificate(@{ @"p12": p12, @"password": password ?: @"", @"summary": summary });
    if (status != errSecSuccess) {
        EKZSignAssetFree(asset);
        if (error) *error = [NSString stringWithFormat:@"Keychain error %d", (int)status];
        return NO;
    }
    _summary = summary;
    os_unfair_lock_lock(&_lock);
    _asset = [[EKSigningIdentity alloc] initWithHandle:asset];
    _p12 = p12;
    _password = password;
    os_unfair_lock_unlock(&_lock);

    EKLog(@"signer: certificate imported (%lu bytes)", (unsigned long)p12.length);
    return YES;
}

- (BOOL)removeCertificate
{
    NSString *legacy = [EKPaths.state stringByAppendingPathComponent:kCertFile];
    if ([NSFileManager.defaultManager fileExistsAtPath:legacy] && ![NSFileManager.defaultManager removeItemAtPath:legacy error:nil]) return NO;
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)EKCertificateQuery());
    if (status != errSecSuccess && status != errSecItemNotFound) return NO;
    os_unfair_lock_lock(&_lock);
    _asset = nil;
    _p12 = nil;
    _password = nil;
    os_unfair_lock_unlock(&_lock);
    return YES;
}

- (EKSigningIdentity *)asset
{
    os_unfair_lock_lock(&_lock);
    if (!_asset && _p12.length) {
        _asset = [[EKSigningIdentity alloc] initWithHandle:EKZSignAssetCreate(_p12.bytes, (int)_p12.length, _password.UTF8String ?: "")];
    }
    EKSigningIdentity *a = _asset;
    os_unfair_lock_unlock(&_lock);
    return a;
}

#pragma mark - Database

// The entitlements a program was originally signed with also travel with the file itself, in an
// extended attribute: the database is keyed by path, and paths change whenever iOS gives Escapist a
// new data container (an update), after which re-signed files only carry our entitlements (Fila's
// wiki.qaq.fila.client went "missing" again, build 9aba11c7a93a).
static const char *const kEntsXattr = "org.aquaappl.escapist.entitlements";

static void EKWriteEntsXattr(NSString *path, NSDictionary *ents)
{
    NSData *d = ents ? [NSPropertyListSerialization dataWithPropertyList:ents format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil] : nil;
    if (d) setxattr(path.fileSystemRepresentation, kEntsXattr, d.bytes, d.length, 0, XATTR_NOFOLLOW);
}

static NSDictionary *EKReadEntsXattr(NSString *path)
{
    ssize_t n = getxattr(path.fileSystemRepresentation, kEntsXattr, NULL, 0, 0, 0);
    if (n <= 0 || n > 1 << 20) return nil;
    NSMutableData *d = [NSMutableData dataWithLength:(NSUInteger)n];
    if (getxattr(path.fileSystemRepresentation, kEntsXattr, d.mutableBytes, (size_t)n, 0, 0) != n) return nil;
    id plist = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:nil];
    return [plist isKindOfClass:NSDictionary.class] ? plist : nil;
}

static NSString *EKFileKey(NSString *path)
{
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) return nil;
    return [NSString stringWithFormat:@"%llu:%llu:%lld:%ld.%09ld", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
            (long long)st.st_size, (long)st.st_mtimespec.tv_sec, (long)st.st_mtimespec.tv_nsec];
}

- (NSDictionary *)recordFor:(NSString *)path
{
    path = EKDBKey(path);
    os_unfair_lock_lock(&_lock);
    NSDictionary *r = _db[path];
    os_unfair_lock_unlock(&_lock);
    return r;
}

- (void)setRecord:(NSDictionary *)r for:(NSString *)path
{
    path = EKDBKey(path);
    os_unfair_lock_lock(&_lock);
    _db[path] = r;
    _dirty = YES;
    os_unfair_lock_unlock(&_lock);
    [self scheduleSave];
}

- (void)scheduleSave
{
    static BOOL pending;
    @synchronized (self) {
        if (pending) return;
        pending = YES;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), _saveQueue, ^{
        @synchronized (self) { pending = NO; }
        [self writeDirtyRecords];
    });
}

- (void)flush
{
    dispatch_sync(_saveQueue, ^{ [self writeDirtyRecords]; });
}

- (void)writeDirtyRecords
{
    os_unfair_lock_lock(&_lock);
    NSDictionary *copy = _dirty ? [_db copy] : nil;
    _dirty = NO;
    os_unfair_lock_unlock(&_lock);
    if (copy && ![copy writeToFile:[EKPaths.state stringByAppendingPathComponent:kDBFile] atomically:YES]) {
        os_unfair_lock_lock(&_lock);
        _dirty = YES;
        os_unfair_lock_unlock(&_lock);
        EKLog(@"signer: could not save signing records");
    }
}

static int EKDuplicateRpaths(NSString *path, BOOL remove);

- (BOOL)isPrepared:(NSString *)path
{
    NSString *key = EKFileKey(path);
    NSDictionary *rec = [self recordFor:path];
    if (key == nil || ![rec[@"k"] isEqualToString:key]) return NO;
    if (rec[@"r"] == nil) {
        // signed before duplicate rpaths were removed: sign again if it has any, else note it is clean
        if (EKDuplicateRpaths(path, NO) > 0) return NO;
        NSMutableDictionary *m = [rec mutableCopy];
        m[@"r"] = @YES;
        [self setRecord:m for:path];
    }
    return YES;
}

- (NSDictionary *)entitlementsForPath:(NSString *)path
{
    NSDictionary *e = EKReadEntsXattr(path) ?: [self recordFor:path][@"e"];
    if (e == nil) {
        // the same file is named /private/var/… by the kernel (real paths) and /var/… where it was
        // signed (NSHomeDirectory): Fila's entitlements were "missing" (build 57c8e181b059)
        char real[PATH_MAX];
        if (realpath(path.fileSystemRepresentation, real)) e = [self recordFor:@(real)][@"e"];
        if (e == nil && [path hasPrefix:@"/private/var/"]) e = [self recordFor:[path substringFromIndex:8]][@"e"];
        if (e == nil && [path hasPrefix:@"/var/"]) e = [self recordFor:[@"/private" stringByAppendingString:path]][@"e"];
    }
    return [e isKindOfClass:NSDictionary.class] ? e : nil;
}

#pragma mark - Mach-O helpers

+ (BOOL)isMachO:(NSString *)path
{
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NO;
    uint32_t magic = 0;
    ssize_t n = read(fd, &magic, sizeof(magic));
    close(fd);
    if (n != sizeof(magic)) return NO;
    return magic == MH_MAGIC_64 || magic == MH_CIGAM_64 || magic == FAT_MAGIC || magic == FAT_CIGAM ||
           magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64;
}

static NSDictionary *EKReadEntitlements(NSString *path)
{
    __block NSDictionary *ents = nil;
    LCParseMachO(path.fileSystemRepresentation, true, ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
        if (ents || header->magic != MH_MAGIC_64 || header->cputype != CPU_TYPE_ARM64) return;
        void *xml = NULL;
        NSString *s = getEntitlementXML(header, &xml);
        if (xml == NULL || ![s hasPrefix:@"<"]) return;
        NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
        id plist = d ? [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:nil] : nil;
        if ([plist isKindOfClass:NSDictionary.class]) ents = plist;
    });
    return ents;
}

static BOOL EKIsExecutable(NSString *path)
{
    __block BOOL exec = NO;
    LCParseMachO(path.fileSystemRepresentation, true, ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
        if (header->magic == MH_MAGIC_64 && header->filetype == MH_EXECUTE) exec = YES;
    });
    return exec;
}

// Executable → loadable dylib, in place. Returns NO if the file cannot be converted.
static BOOL EKConvertExecutable(NSString *path, BOOL *bypass)
{
    __block int result = 0;
    __block BOOL converted = NO, refused = NO;
    NSString *err = LCParseMachO(path.fileSystemRepresentation, false, ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
        if (header->magic != MH_MAGIC_64 || header->filetype != MH_EXECUTE) return;
        struct load_command *first = (struct load_command *)((uint8_t *)header + sizeof(struct mach_header_64));
        if (first->cmd != LC_SEGMENT_64 && first->cmd != LC_ID_DYLIB) { refused = YES; return; }
        result |= LCPatchExecSlice(p, header, false);
        converted = YES;
    });
    if (bypass) *bypass = (result & PATCH_EXEC_RESULT_SEG_COUNT_MISMATCH) != 0;
    if (err) EKLog(@"signer: %@: %@", path.lastPathComponent, err);
    return err == nil && !refused;
}

// roothide Patcher turns each /var/jb rpath into @loader_path/.jbroot/…, so a package that already had
// that rpath ends up with it twice. The dyld of iOS 18 and later refuses a library with a duplicate
// LC_RPATH when the program was built with a new SDK ("duplicate LC_RPATH"): Cylinder.dylib could not
// load into SpringBoard (build 0cb37412062d) while its settings bundle loaded into the old-SDK
// TweakSettings. Remove the repeats before signing (the signature covers the header afterwards).
static int EKDuplicateRpaths(NSString *path, BOOL remove)
{
    __block int removed = 0;
    LCParseMachO(path.fileSystemRepresentation, !remove, ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
        if (header->magic != MH_MAGIC_64) return;
        uint8_t *start = (uint8_t *)header + sizeof(struct mach_header_64);
        uint8_t *end = start + header->sizeofcmds;
        NSMutableSet<NSString *> *seen = [NSMutableSet set];
        uint8_t *cur = start;
        for (uint32_t i = 0; i < header->ncmds && cur + sizeof(struct load_command) <= end; ) {
            struct load_command *lc = (struct load_command *)cur;
            if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > end) return;
            if (lc->cmd == LC_RPATH) {
                struct rpath_command *rp = (struct rpath_command *)lc;
                NSString *rpath = rp->path.offset < lc->cmdsize ? [[NSString alloc] initWithBytes:cur + rp->path.offset length:strnlen((char *)cur + rp->path.offset, lc->cmdsize - rp->path.offset) encoding:NSUTF8StringEncoding] : nil;
                if (rpath && [seen containsObject:rpath] && !remove) { removed++; return; }
                if (rpath && [seen containsObject:rpath]) {
                    uint32_t size = lc->cmdsize;
                    memmove(cur, cur + size, (size_t)(end - cur - size));
                    memset(end - size, 0, size);
                    end -= size;
                    header->ncmds--;
                    header->sizeofcmds -= size;
                    removed++;
                    continue;   // the next command is now at cur
                }
                if (rpath) [seen addObject:rpath];
            }
            cur += lc->cmdsize;
            i++;
        }
    });
    if (removed && remove) EKLog(@"signer: %@: removed %d duplicate LC_RPATH", path.lastPathComponent, removed);
    return removed;
}

// LiveContainer's zsign.mm: replace the file with a copy so the kernel does not keep serving the
// signature it cached for the old vnode.
static BOOL EKRefreshFile(NSString *path, NSString **error)
{
    NSString *tmp = [path.stringByDeletingLastPathComponent stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *err = nil;
    if (![NSFileManager.defaultManager copyItemAtPath:path toPath:tmp error:&err] ||
        rename(tmp.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
        if (error) *error = err.localizedDescription ?: [NSString stringWithUTF8String:strerror(errno)];
        unlink(tmp.fileSystemRepresentation);
        return NO;
    }
    return YES;
}

- (BOOL)signFile:(NSString *)path executable:(BOOL)executable bypass:(BOOL *)bypassOut error:(NSString **)error
{
    EKEnsureJBRootLink(path.stringByDeletingLastPathComponent);
    __attribute__((objc_precise_lifetime)) EKSigningIdentity *asset = [self asset];
    if (asset == NULL) {
        if (error) *error = @"no certificate";
        return NO;
    }
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (error) *error = @"not a regular file";
        return NO;
    }
    // the entitlements the program was built with, before our signature replaces them
    NSDictionary *old = [self recordFor:path];
    // A file we signed before carries our signature, whose entitlements are Escapist's: keep what was
    // recorded from the original. Only a file with someone else's signature (new or replaced) is read.
    NSDictionary *read = EKReadEntitlements(path);
    BOOL ours = [read[@"application-identifier"] isKindOfClass:NSString.class] &&
                [read[@"application-identifier"] hasSuffix:NSBundle.mainBundle.bundleIdentifier ?: @"org.aquaappl.escapist"];
    NSDictionary *ents = (ours ? nil : read) ?: old[@"e"] ?: EKReadEntsXattr(path);

    mode_t mode = st.st_mode & 07777;
    // the virtual owner and set-id bits (EKMeta) live in an xattr that ZSign's rewrite drops: a
    // setuid-root program lost them when it was signed at its first run (tweaksettings-utility,
    // made setuid by its postinst, ran as mobile and refused to respring: exit 77)
    char meta[64];
    ssize_t metaLen = getxattr(path.fileSystemRepresentation, EK_META_XATTR, meta, sizeof(meta), 0, XATTR_NOFOLLOW);
    // Work on a fresh copy: a file that already ran (its vnode carries the signature the kernel
    // checked) may not be written through a mapping — Escapist was killed for CODESIGNING
    // "Invalid Page" in ZSign's memmove when SpringBoard.app was signed again after the bootstrap
    // was removed (build ce2f75e7f495). The copy is a new vnode.
    if (!EKRefreshFile(path, error)) return NO;
    if (!(mode & S_IWUSR)) chmod(path.fileSystemRepresentation, mode | S_IWUSR);
    EKDuplicateRpaths(path, YES);
    BOOL bypass = [old[@"b"] boolValue];
    if (executable) {
        if (!EKConvertExecutable(path, &bypass)) {
            if (!(mode & S_IWUSR)) chmod(path.fileSystemRepresentation, mode);
            if (error) *error = @"cannot convert the executable";
            return NO;
        }
    } else {
        LCPatchMachOFixupARM64eSlice(path.fileSystemRepresentation);
    }
    BOOL ok = NO;
    {
        ok = EKZSignFile(asset.handle, path.fileSystemRepresentation, NSBundle.mainBundle.bundleIdentifier.UTF8String ?: "org.aquaappl.escapist");
    }
    if (!(mode & S_IWUSR)) chmod(path.fileSystemRepresentation, mode);
    if (!ok) {
        if (error) *error = @"zsign failed";
        return NO;
    }
    if (!EKRefreshFile(path, error)) return NO;
    // ZSign and the refresh copy write new files: put the permission bits back (dpkg and the shells
    // look for execute bits; build 0b1252d41dd6 lost them on every signed program)
    chmod(path.fileSystemRepresentation, mode & 0777);
    if (metaLen > 0) setxattr(path.fileSystemRepresentation, EK_META_XATTR, meta, (size_t)metaLen, 0, XATTR_NOFOLLOW);
    EKWriteEntsXattr(path, ents);
    NSString *key = EKFileKey(path);
    NSMutableDictionary *rec = [NSMutableDictionary dictionary];
    if (key) rec[@"k"] = key;
    if (ents) rec[@"e"] = ents;
    if (bypass) rec[@"b"] = @YES;
    rec[@"r"] = @YES;   // duplicate rpaths removed (EKDuplicateRpaths)
    [self setRecord:rec for:path];
    if (bypassOut) *bypassOut = bypass;
    return YES;
}

#pragma mark - Public

- (BOOL)prepareExecutable:(NSString *)path linkeditBypass:(BOOL *)linkeditBypass error:(NSString **)error
{
    // its own pool: called for every spawn on the kernel's work queue, and the walk through the
    // dependencies makes many strings (hundreds of spawns in a row for the Patcher)
    BOOL ok = NO;
    NSString *failure = nil;
    @autoreleasepool {
        if ([self isPrepared:path]) {
            if (linkeditBypass) *linkeditBypass = [[self recordFor:path][@"b"] boolValue];
            [self prepareDependenciesOf:path visited:[NSMutableSet set]];
            return YES;
        }
        if (![EKSigner isMachO:path]) {
            if (error) *error = @"not a Mach-O file";
            return NO;
        }
        NSString *e = nil;
        ok = [self signFile:path executable:EKIsExecutable(path) bypass:linkeditBypass error:&e];
        failure = e;   // kept past the pool
        if (ok) EKLog(@"signer: prepared %@", path.lastPathComponent);
        else EKLog(@"signer: %@: %@", path, e ?: @"failed");
        [self prepareDependenciesOf:path visited:[NSMutableSet set]];
    }
    if (error && !ok) *error = failure;
    return ok;
}

- (BOOL)prepareLibrary:(NSString *)path error:(NSString **)error
{
    // its own pool, as above (every dlopen of a guest)
    BOOL ok = YES;
    NSString *failure = nil;
    @autoreleasepool {
        char real[PATH_MAX];
        if (realpath(path.fileSystemRepresentation, real) == NULL) {
            if (error) *error = @"no such file";
            return NO;
        }
        NSString *p = @(real);
        if (![self isPrepared:p] && [self isOurs:p] && [EKSigner isMachO:p]) {
            NSString *e = nil;
            ok = [self signFile:p executable:NO bypass:NULL error:&e];
            failure = e;
            if (ok) EKLog(@"signer: prepared %@", p.lastPathComponent);
        }
        [self prepareDependenciesOf:p visited:[NSMutableSet set]];
    }
    if (error && !ok) *error = failure;
    return ok;
}

// Only files inside the host's container are ever touched.
- (BOOL)isOurs:(NSString *)path
{
    return [path hasPrefix:[EKPaths.base stringByAppendingString:@"/"]];
}

// The jbroot / container libraries `path` links (resolving @loader_path, @rpath, .jbroot links).
- (void)prepareDependenciesOf:(NSString *)path visited:(NSMutableSet *)visited
{
    if ([visited containsObject:path] || visited.count > 400) return;
    [visited addObject:path];
    EKEnsureJBRootLink(path.stringByDeletingLastPathComponent);
    NSMutableArray<NSString *> *deps = [NSMutableArray array];
    NSMutableArray<NSString *> *rpaths = [NSMutableArray array];
    NSString *dir = path.stringByDeletingLastPathComponent;
    __block BOOL done = NO;
    LCParseMachO(path.fileSystemRepresentation, true, ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
        if (done || header->magic != MH_MAGIC_64) return;
        done = YES;
        struct load_command *lc = (struct load_command *)((uint8_t *)header + sizeof(struct mach_header_64));
        for (uint32_t i = 0; i < header->ncmds; i++) {
            if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB ||
                lc->cmd == LC_LAZY_LOAD_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
                struct dylib_command *dc = (struct dylib_command *)lc;
                [deps addObject:@((char *)lc + dc->dylib.name.offset)];
            } else if (lc->cmd == LC_RPATH) {
                struct rpath_command *rc = (struct rpath_command *)lc;
                [rpaths addObject:@((char *)lc + rc->path.offset)];
            }
            lc = (struct load_command *)((uint8_t *)lc + lc->cmdsize);
        }
    });
    NSMutableArray<NSString *> *resolvedRpaths = [NSMutableArray array];
    for (NSString *r in rpaths) {
        if ([r hasPrefix:@"@loader_path"]) [resolvedRpaths addObject:[dir stringByAppendingString:[r substringFromIndex:12]]];
        else if ([r hasPrefix:@"@executable_path"]) [resolvedRpaths addObject:[dir stringByAppendingString:[r substringFromIndex:16]]];
        else [resolvedRpaths addObject:r];
    }
    for (NSString *dep in deps) {
        NSMutableArray<NSString *> *candidates = [NSMutableArray array];
        if ([dep hasPrefix:@"@loader_path"]) [candidates addObject:[dir stringByAppendingString:[dep substringFromIndex:12]]];
        else if ([dep hasPrefix:@"@executable_path"]) [candidates addObject:[dir stringByAppendingString:[dep substringFromIndex:16]]];
        else if ([dep hasPrefix:@"@rpath"]) {
            NSString *rest = [dep substringFromIndex:6];
            for (NSString *r in resolvedRpaths) [candidates addObject:[r stringByAppendingString:rest]];
        } else if ([dep hasPrefix:EKPaths.base]) [candidates addObject:dep];
        for (NSString *c in candidates) {
            char real[PATH_MAX];
            if (realpath(c.fileSystemRepresentation, real) == NULL) continue;
            NSString *rp = @(real);
            if (![self isOurs:rp]) break;
            if (![self isPrepared:rp] && [EKSigner isMachO:rp]) {
                NSString *e = nil;
                if ([self signFile:rp executable:NO bypass:NULL error:&e]) EKLog(@"signer: prepared dependency %@", rp.lastPathComponent);
                else EKLog(@"signer: dependency %@: %@", rp, e);
            }
            [self prepareDependenciesOf:rp visited:visited];
            break;
        }
    }
}

- (NSUInteger)prepareFiles:(NSArray<NSString *> *)files errors:(NSMutableArray<NSString *> *)errors
{
    __block NSUInteger signedCount = 0;
    NSLock *l = [NSLock new];
    dispatch_apply(files.count, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t i) {
        @autoreleasepool {
            NSString *f = files[i];
            NSString *e = nil;
            BOOL ok = [self signFile:f executable:EKIsExecutable(f) bypass:NULL error:&e];
            [l lock];
            if (ok) signedCount++;
            else [errors addObject:[NSString stringWithFormat:@"%@: %@", f.lastPathComponent, e]];
            [l unlock];
        }
    });
    [self flush];
    return signedCount;
}

- (NSUInteger)prepareTree:(NSString *)directory errors:(NSMutableArray<NSString *> *)errors
                 progress:(void (^)(NSUInteger, NSUInteger))progress
{
    NSMutableArray<NSString *> *todo = [NSMutableArray array];
    NSDirectoryEnumerator *e = [NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:directory]
                                                  includingPropertiesForKeys:@[ NSURLIsRegularFileKey, NSURLFileSizeKey ]
                                                                     options:0 errorHandler:nil];
    for (NSURL *url in e) {
        NSNumber *regular = nil, *size = nil;
        [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        [url getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
        if (!regular.boolValue || size.unsignedLongLongValue < 4096) continue;
        NSString *p = url.path;
        if ([p hasSuffix:@".ektmp"]) continue;
        if (![EKSigner isMachO:p] || [self isPrepared:p]) continue;
        [todo addObject:p];
    }
    NSUInteger total = todo.count, done = 0, signedCount = 0;
    const NSUInteger chunk = 32;
    for (NSUInteger i = 0; i < total; i += chunk) {
        NSArray *part = [todo subarrayWithRange:NSMakeRange(i, MIN(chunk, total - i))];
        signedCount += [self prepareFiles:part errors:errors];
        done += part.count;
        if (progress) progress(done, total);
    }
    return signedCount;
}

@end
