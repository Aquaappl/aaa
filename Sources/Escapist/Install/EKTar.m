// Escapist — unpacking tar archives (plain or zstd-compressed), streamed.
//
// Ownership and set-id bits recorded in the archive cannot be applied in the app sandbox (every
// file belongs to mobile); they are kept as Escapist's virtual ownership (EKMeta.h) wherever they
// differ from the default, so guests see root-owned and set-uid files as the bootstrap meant.
#import "EKTar.h"
#include "../../Shared/EKMeta.h"
// zstd's streaming decoder (third_party/zstd/zstddeclib.c); declared here because zstd.h wants
// zstd_errors.h, which the single-file decoder does not ship.
typedef struct ZSTD_DCtx_s ZSTD_DStream;
typedef struct { const void *src; size_t size; size_t pos; } ZSTD_inBuffer;
typedef struct { void *dst; size_t size; size_t pos; } ZSTD_outBuffer;
extern ZSTD_DStream *ZSTD_createDStream(void);
extern size_t ZSTD_freeDStream(ZSTD_DStream *zds);
extern size_t ZSTD_initDStream(ZSTD_DStream *zds);
extern size_t ZSTD_decompressStream(ZSTD_DStream *zds, ZSTD_outBuffer *output, ZSTD_inBuffer *input);
extern size_t ZSTD_DStreamInSize(void);
extern size_t ZSTD_DStreamOutSize(void);
extern unsigned ZSTD_isError(size_t code);
extern const char *ZSTD_getErrorName(size_t code);
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#pragma mark - Sources

@interface EKByteSource : NSObject
- (NSInteger)read:(uint8_t *)buf length:(NSUInteger)len;   // 0 = end, -1 = error
@property (copy, nullable) NSString *error;
@end
@implementation EKByteSource
- (NSInteger)read:(uint8_t *)buf length:(NSUInteger)len { return -1; }
@end

@interface EKFileSource : EKByteSource
- (instancetype)initWithPath:(NSString *)path;
@end
@implementation EKFileSource {
    int _fd;
}
- (instancetype)initWithPath:(NSString *)path
{
    if ((self = [super init])) {
        _fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
        if (_fd < 0) self.error = [NSString stringWithFormat:@"cannot open %@: %s", path.lastPathComponent, strerror(errno)];
    }
    return self;
}
- (void)dealloc { if (_fd >= 0) close(_fd); }
- (NSInteger)read:(uint8_t *)buf length:(NSUInteger)len
{
    if (_fd < 0) return -1;
    for (;;) {
        ssize_t n = read(_fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) self.error = [NSString stringWithFormat:@"read: %s", strerror(errno)];
        return n;
    }
}
@end

@interface EKZstdSource : EKByteSource
- (instancetype)initWithSource:(EKByteSource *)source;
@end
@implementation EKZstdSource {
    EKByteSource *_src;
    ZSTD_DStream *_ds;
    uint8_t *_in, *_out;
    size_t _inCap, _outCap;
    ZSTD_inBuffer _ib;
    size_t _outPos, _outLen;
    BOOL _srcDone;
}
- (instancetype)initWithSource:(EKByteSource *)source
{
    if ((self = [super init])) {
        _src = source;
        _ds = ZSTD_createDStream();
        if (!_ds || ZSTD_isError(ZSTD_initDStream(_ds))) { self.error = @"cannot initialize zstd"; return self; }
        _inCap = ZSTD_DStreamInSize();
        _outCap = ZSTD_DStreamOutSize();
        _in = malloc(_inCap);
        _out = malloc(_outCap);
        if (!_in || !_out) self.error = @"cannot allocate zstd buffers";
        _ib = (ZSTD_inBuffer){ _in, 0, 0 };
    }
    return self;
}
- (void)dealloc
{
    ZSTD_freeDStream(_ds);
    free(_in);
    free(_out);
}
- (NSInteger)read:(uint8_t *)buf length:(NSUInteger)len
{
    if (self.error) return -1;
    while (_outPos == _outLen) {
        if (_ib.pos == _ib.size) {
            if (_srcDone) return 0;
            NSInteger n = [_src read:_in length:_inCap];
            if (n < 0) { self.error = _src.error ?: @"read error"; return -1; }
            if (n == 0) { _srcDone = YES; }
            _ib.src = _in;
            _ib.size = (size_t)n;
            _ib.pos = 0;
            if (n == 0) return 0;
        }
        ZSTD_outBuffer ob = { _out, _outCap, 0 };
        size_t r = ZSTD_decompressStream(_ds, &ob, &_ib);
        if (ZSTD_isError(r)) { self.error = [NSString stringWithFormat:@"zstd: %s", ZSTD_getErrorName(r)]; return -1; }
        _outPos = 0;
        _outLen = ob.pos;
    }
    NSUInteger n = MIN(len, _outLen - _outPos);
    memcpy(buf, _out + _outPos, n);
    _outPos += n;
    return (NSInteger)n;
}
@end

#pragma mark - Tar

static BOOL EKReadFully(EKByteSource *s, uint8_t *buf, NSUInteger len)
{
    NSUInteger got = 0;
    while (got < len) {
        NSInteger n = [s read:buf + got length:len - got];
        if (n <= 0) return NO;
        got += (NSUInteger)n;
    }
    return YES;
}

static uint64_t EKOctal(const char *p, size_t n)
{
    if ((uint8_t)p[0] & 0x80) {   // base-256
        uint64_t v = (uint8_t)p[0] & 0x7f;
        for (size_t i = 1; i < n; i++) v = (v << 8) | (uint8_t)p[i];
        return v;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\0')) i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) v = v * 8 + (uint64_t)(p[i] - '0');
    return v;
}

static NSString *EKField(const char *p, size_t n)
{
    size_t len = strnlen(p, n);
    return [[NSString alloc] initWithBytes:p length:len encoding:NSUTF8StringEncoding] ?: [[NSString alloc] initWithBytes:p length:len encoding:NSISOLatin1StringEncoding];
}

static NSString *EKSafeRelative(NSString *name)
{
    while ([name hasPrefix:@"./"]) name = [name substringFromIndex:2];
    while ([name hasPrefix:@"/"]) name = [name substringFromIndex:1];
    if ([name hasSuffix:@"/"]) name = [name substringToIndex:name.length - 1];
    if (name.length == 0 || [name isEqualToString:@"."]) return nil;
    for (NSString *c in [name componentsSeparatedByString:@"/"]) if ([c isEqualToString:@".."]) return nil;
    return name;
}

static void EKParsePax(NSData *d, NSMutableDictionary *out)
{
    const char *p = d.bytes, *end = p + d.length;
    while (p < end) {
        char *sp = memchr(p, ' ', (size_t)(end - p));
        if (sp == NULL) break;
        size_t len = 0;
        for (const char *digit = p; digit < sp; digit++) {
            if (*digit < '0' || *digit > '9' || len > (SIZE_MAX - 9) / 10) return;
            len = len * 10 + (size_t)(*digit - '0');
        }
        if (len > (size_t)(end - p) || len <= (size_t)(sp - p) + 2) break;
        const char *kv = sp + 1, *rec_end = p + len - 1;   // without the trailing \n
        const char *eq = memchr(kv, '=', (size_t)(rec_end - kv));
        if (eq) {
            NSString *k = [[NSString alloc] initWithBytes:kv length:(NSUInteger)(eq - kv) encoding:NSUTF8StringEncoding];
            NSString *v = [[NSString alloc] initWithBytes:eq + 1 length:(NSUInteger)(rec_end - eq - 1) encoding:NSUTF8StringEncoding];
            if (k && v) out[k] = v;
        }
        p += len;
    }
}

static NSString *EKExtract(EKByteSource *src, NSString *dest, BOOL ownership, NSString *_Nullable jbroot,
                           NSUInteger *outEntries, void (^progress)(NSUInteger))
{
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dest withIntermediateDirectories:YES attributes:nil error:nil];
    uint8_t hdr[512];
    NSUInteger entries = 0;
    NSString *longName = nil, *longLink = nil;
    NSMutableDictionary *pax = [NSMutableDictionary dictionary];
    NSMutableDictionary *globalPax = [NSMutableDictionary dictionary];
    NSMutableArray<NSArray *> *dirModes = [NSMutableArray array];
    uint8_t *buf = malloc(1 << 20);
    if (!buf) return @"cannot allocate tar buffer";
    NSString *err = nil;
    int zeros = 0;
    for (;;) {
        if (!EKReadFully(src, hdr, 512)) { err = src.error ?: (entries == 0 ? @"not a tar archive (empty)" : @"tar: missing end of archive"); break; }
        BOOL allZero = YES;
        for (int i = 0; i < 512; i++) if (hdr[i]) { allZero = NO; break; }
        if (allZero) { if (++zeros >= 2) break; continue; }
        zeros = 0;
        const char *h = (const char *)hdr;
        uint64_t chk = EKOctal(h + 148, 8), sum = 0;
        for (int i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? ' ' : hdr[i];
        if (chk != sum) { err = @"tar header checksum mismatch"; break; }
        char type = h[156];
        uint64_t size = EKOctal(h + 124, 12);
        NSString *name = EKField(h, 100);
        if (memcmp(h + 257, "ustar", 5) == 0) {
            NSString *prefix = EKField(h + 345, 155);
            if (prefix.length) name = [prefix stringByAppendingPathComponent:name];
        }
        NSString *linkName = EKField(h + 157, 100);
        mode_t mode = (mode_t)EKOctal(h + 100, 8);
        uid_t uid = (uid_t)EKOctal(h + 108, 8);
        gid_t gid = (gid_t)EKOctal(h + 116, 8);
        time_t mtime = (time_t)EKOctal(h + 136, 12);
        uint64_t padded = (size + 511) & ~511ull;

        if (type == 'L' || type == 'K' || type == 'x' || type == 'g') {
            if (size > (16 << 20)) { err = @"tar: oversized extended header"; break; }
            NSMutableData *d = [NSMutableData dataWithLength:(NSUInteger)padded];
            if (!EKReadFully(src, d.mutableBytes, (NSUInteger)padded)) { err = src.error ?: @"tar: truncated"; break; }
            [d setLength:(NSUInteger)size];
            if (type == 'L') longName = EKField(d.bytes, d.length);
            else if (type == 'K') longLink = EKField(d.bytes, d.length);
            else if (type == 'x') EKParsePax(d, pax);
            else EKParsePax(d, globalPax);
            continue;
        }
        if (longName) { name = longName; longName = nil; }
        if (longLink) { linkName = longLink; longLink = nil; }
        NSMutableDictionary *ext = [globalPax mutableCopy];
        [ext addEntriesFromDictionary:pax];
        [pax removeAllObjects];
        if (ext[@"path"]) name = ext[@"path"];
        if (ext[@"linkpath"]) linkName = ext[@"linkpath"];
        if (ext[@"size"]) { size = strtoull([ext[@"size"] UTF8String], NULL, 10); padded = (size + 511) & ~511ull; }
        if (ext[@"uid"]) uid = (uid_t)[ext[@"uid"] longLongValue];
        if (ext[@"gid"]) gid = (gid_t)[ext[@"gid"] longLongValue];

        NSString *rel = EKSafeRelative(name);
        NSString *path = rel ? [dest stringByAppendingPathComponent:rel] : nil;
        const char *cpath = path.fileSystemRepresentation;
        BOOL isFile = type == '0' || type == '\0' || type == '7';
        if (path && (isFile || type == '2' || type == '1' || type == '5')) {
            [fm createDirectoryAtPath:path.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
        }
        if (isFile) {
            int fd = -1;
            if (path) {
                struct stat st;
                if (lstat(cpath, &st) == 0 && !S_ISREG(st.st_mode)) [fm removeItemAtPath:path error:nil];
                fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd < 0) { unlink(cpath); fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600); }
            }
            if (path && fd < 0) { err = [NSString stringWithFormat:@"open %@: %s", rel, strerror(errno)]; break; }
            uint64_t left = padded, written = 0;
            BOOL ok = YES;
            while (left > 0) {
                NSUInteger chunk = (NSUInteger)MIN(left, (uint64_t)(1 << 20));
                if (!EKReadFully(src, buf, chunk)) { ok = NO; break; }
                if (fd >= 0 && written < size) {
                    size_t w = (size_t)MIN((uint64_t)chunk, size - written);
                    if (write(fd, buf, w) != (ssize_t)w) { err = [NSString stringWithFormat:@"write %@: %s", rel, strerror(errno)]; }
                    written += w;
                }
                left -= chunk;
            }
            if (fd >= 0) {
                fchmod(fd, mode & 0777);
                struct timeval tv[2] = { { mtime, 0 }, { mtime, 0 } };
                futimes(fd, tv);
                if (close(fd) != 0 && !err) err = [NSString stringWithFormat:@"close %@: %s", rel, strerror(errno)];
            }
            if (!ok) { err = src.error ?: @"tar: truncated archive"; break; }
            if (err) break;
        } else {
            // no data for links/directories; skip anything else's data
            uint64_t left = padded;
            BOOL ok = YES;
            while (left > 0) {
                NSUInteger chunk = (NSUInteger)MIN(left, (uint64_t)(1 << 20));
                if (!EKReadFully(src, buf, chunk)) { ok = NO; break; }
                left -= chunk;
            }
            if (!ok) { err = src.error ?: @"tar: truncated archive"; break; }
            if (path == nil) continue;
            if (type == '5') {
                if (mkdir(cpath, 0755) != 0) {
                    int reason = errno;
                    struct stat st;
                    if (reason != EEXIST || stat(cpath, &st) != 0 || !S_ISDIR(st.st_mode)) {
                        err = [NSString stringWithFormat:@"mkdir %@: %s", rel, strerror(reason)];
                        break;
                    }
                }
                [dirModes addObject:@[ path, @(mode & 07777) ]];
            } else if (type == '2') {
                [fm removeItemAtPath:path error:nil];
                if (symlink(linkName.fileSystemRepresentation, cpath) != 0) { err = [NSString stringWithFormat:@"symlink %@: %s", rel, strerror(errno)]; break; }
            } else if (type == '1') {
                NSString *lrel = EKSafeRelative(linkName);
                if (lrel) {
                    NSString *target = [dest stringByAppendingPathComponent:lrel];
                    [fm removeItemAtPath:path error:nil];
                    if (link(target.fileSystemRepresentation, cpath) != 0) {
                        NSError *failure = nil;
                        if (![fm copyItemAtPath:target toPath:path error:&failure]) { err = failure.localizedDescription; break; }
                    }
                }
            } else {
                continue;   // devices, fifos: not in a sandbox
            }
        }
        if (ownership && path && type != '2') {
            uid_t du = 0;
            gid_t dg = 0;
            BOOL hasDefault = jbroot && ek_meta_default(cpath, jbroot.fileSystemRepresentation, &du, &dg);
            mode_t setid = mode & 07000;
            if (!hasDefault || du != uid || dg != gid || setid) ek_meta_write(cpath, -1, true, uid, gid, setid);
        }
        entries++;
        if (progress && entries % 500 == 0) progress(entries);
    }
    free(buf);
    // directory modes last (a read-only directory would have stopped its own contents)
    for (NSArray *d in dirModes.reverseObjectEnumerator) chmod([d[0] fileSystemRepresentation], ([d[1] unsignedShortValue] & 0777) | 0700);
    if (outEntries) *outEntries = entries;
    return err;
}

NSString *EKExtractTarFile(NSString *archive, NSString *dest, BOOL ownership, NSString *jbroot,
                           NSUInteger *entries, void (^progress)(NSUInteger))
{
    EKFileSource *f = [[EKFileSource alloc] initWithPath:archive];
    if (f.error) return f.error;
    uint8_t magic[4] = { 0 };
    int fd = open(archive.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { read(fd, magic, 4); close(fd); }
    EKByteSource *src = f;
    if (magic[0] == 0x28 && magic[1] == 0xB5 && magic[2] == 0x2F && magic[3] == 0xFD) src = [[EKZstdSource alloc] initWithSource:f];
    return EKExtract(src, dest, ownership, jbroot, entries, progress);
}
