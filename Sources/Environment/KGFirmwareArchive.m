#import "KGFirmwareArchive.h"
#include <zlib.h>
#include <sys/stat.h>
#include <TargetConditionals.h>
#include <fcntl.h>
#include <unistd.h>

static uint16_t U16(const uint8_t *p) { return p[0] | (uint16_t)p[1] << 8; }
static uint32_t U32(const uint8_t *p) { return U16(p) | (uint32_t)U16(p + 2) << 16; }
static BOOL ZipError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"KAGURA.Firmware" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}

@implementation KGFirmwareArchive
+ (BOOL)extractZIP:(NSURL *)zip toDirectory:(NSURL *)directory error:(NSError **)error {
    return [self extractZIP:zip toDirectory:directory allowSymlinks:NO error:error];
}
+ (BOOL)extractZIP:(NSURL *)zip toDirectory:(NSURL *)directory allowSymlinks:(BOOL)allowSymlinks error:(NSError **)error {
    NSNumber *size;
    if (![zip getResourceValue:&size forKey:NSURLFileSizeKey error:error]) return NO;
    if (size.unsignedLongLongValue > 1024ULL * 1024 * 1024) return ZipError(error, @"ZIP exceeds 1 GB.");
    NSData *data = [NSData dataWithContentsOfURL:zip options:NSDataReadingMappedIfSafe error:error];
    if (!data) return NO;
    const uint8_t *b = data.bytes;
    NSUInteger n = data.length;
    if (n < 22) return ZipError(error, @"Invalid ZIP.");
    NSUInteger end = NSNotFound;
    NSUInteger floor = n > 65557 ? n - 65557 : 0;
    for (NSUInteger p = n - 22;; p--) {
        if (U32(b + p) == 0x06054b50 && p + 22 + U16(b + p + 20) == n) { end = p; break; }
        if (p == floor) break;
    }
    if (end == NSNotFound) return ZipError(error, @"ZIP directory not found.");
    uint32_t count = U16(b + end + 10), centralSize = U32(b + end + 12), central = U32(b + end + 16);
    if (U16(b + end + 4) || U16(b + end + 6) || U16(b + end + 8) != count || count == 65535 || !count ||
        (uint64_t)central + centralSize != end) return ZipError(error, @"Split and ZIP64 archives are unsupported.");
    NSFileManager *fm = NSFileManager.defaultManager;
    if ([fm fileExistsAtPath:directory.path]) return ZipError(error, @"Extraction directory already exists.");
    NSDictionary *attributes = nil;
#if TARGET_OS_IPHONE
    attributes = @{NSFileProtectionKey:NSFileProtectionCompleteUntilFirstUserAuthentication};
#endif
    if (![fm createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:attributes error:error]) return NO;
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableDictionary<NSString *, NSString *> *links = [NSMutableDictionary dictionary];
    uint64_t total = 0;
    NSUInteger p = central;
    for (uint32_t i = 0; i < count; i++) {
        {
            if (p + 46 > end || U32(b + p) != 0x02014b50) return ZipError(error, @"Invalid ZIP directory entry.");
            uint16_t flags = U16(b + p + 8), method = U16(b + p + 10);
            uint32_t crc = U32(b + p + 16), compressed = U32(b + p + 20), expanded = U32(b + p + 24);
            uint16_t nameLen = U16(b + p + 28), extraLen = U16(b + p + 30), commentLen = U16(b + p + 32);
            uint32_t local = U32(b + p + 42), mode = U32(b + p + 38) >> 16;
            if (p + 46ULL + nameLen + extraLen + commentLen > end || !nameLen || nameLen > 2048 || U16(b + p + 34) ||
                (flags & (1 | 0x40)) || (method != 0 && method != 8) || expanded > 256U * 1024 * 1024)
                return ZipError(error, @"Unsupported or oversized ZIP entry.");
            NSString *name = [[NSString alloc] initWithBytes:b + p + 46 length:nameLen encoding:NSUTF8StringEncoding];
            if (!name || [name hasPrefix:@"/"] || [name containsString:@"\\"] || [name containsString:@":"] ||
                [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound)
                return ZipError(error, @"Unsafe ZIP path.");
            BOOL isDir = [name hasSuffix:@"/"];
            if (isDir) name = [name substringToIndex:name.length - 1];
            for (NSString *part in [name componentsSeparatedByString:@"/"]) {
                if (!part.length || [part isEqual:@"."] || [part isEqual:@".."]) return ZipError(error, @"Unsafe ZIP path.");
            }
            if (!name.length || [name containsString:@"//"]) return ZipError(error, @"Unsafe ZIP path.");
            NSString *key = name.precomposedStringWithCanonicalMapping.lowercaseString;
            if ([seen containsObject:key]) return ZipError(error, @"Duplicate ZIP path.");
            [seen addObject:key];
            BOOL isLink = (mode & S_IFMT) == S_IFLNK;
            if (isLink && !allowSymlinks)
                return ZipError(error, @"ZIP links and special files are not allowed. Declare links in manifest.json.");
            if ((mode & S_IFMT) && (mode & S_IFMT) != (isDir ? S_IFDIR : (isLink ? S_IFLNK : S_IFREG)))
                return ZipError(error, @"Unsupported ZIP entry type.");
            total += expanded;
            if (total > 2ULL * 1024 * 1024 * 1024) return ZipError(error, @"Expanded firmware exceeds 2 GB.");
            if ((uint64_t)local + 30 > central || U32(b + local) != 0x04034b50 ||
                U16(b + local + 6) != flags || U16(b + local + 8) != method || U16(b + local + 26) != nameLen)
                return ZipError(error, @"ZIP header mismatch.");
            uint64_t start = (uint64_t)local + 30 + U16(b + local + 26) + U16(b + local + 28);
            if (start + compressed > central || memcmp(b + local + 30, b + p + 46, nameLen))
                return ZipError(error, @"Invalid ZIP data range.");
            NSURL *dest = [directory URLByAppendingPathComponent:name];
            if (isDir) {
                if (expanded || compressed) return ZipError(error, @"Invalid directory entry.");
                if (![fm createDirectoryAtURL:dest withIntermediateDirectories:YES attributes:nil error:error]) return NO;
            } else {
                if (![fm createDirectoryAtURL:dest.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error]) return NO;
                int fd = open(dest.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
                FILE *file = fd < 0 ? NULL : fdopen(fd, "wb");
                if (!file && fd >= 0) close(fd);
                if (!file) return ZipError(error, @"Could not create firmware file.");
                uint64_t written = 0;
                uLong actualCRC = crc32(0, Z_NULL, 0);
                BOOL ok = YES;
                if (method == 0) {
                    ok = compressed == expanded && fwrite(b + start, 1, compressed, file) == compressed;
                    written = compressed;
                    actualCRC = crc32(actualCRC, b + start, compressed);
                } else {
                    z_stream stream = {0};
                    stream.next_in = (Bytef *)(b + start); stream.avail_in = compressed;
                    int r = inflateInit2(&stream, -MAX_WBITS);
                    if (r != Z_OK) ok = NO;
                    else {
                        uint8_t out[65536];
                        do {
                            stream.next_out = out; stream.avail_out = sizeof(out);
                            r = inflate(&stream, Z_NO_FLUSH);
                            size_t produced = sizeof(out) - stream.avail_out;
                            written += produced;
                            if (written > expanded || (r != Z_OK && r != Z_STREAM_END) ||
                                fwrite(out, 1, produced, file) != produced) { ok = NO; break; }
                            actualCRC = crc32(actualCRC, out, (uInt)produced);
                            if (!produced && !stream.avail_in && r != Z_STREAM_END) { ok = NO; break; }
                        } while (r != Z_STREAM_END);
                        if (stream.avail_in) ok = NO;
                        inflateEnd(&stream);
                    }
                }
                if (fclose(file)) ok = NO;
                if (!ok || written != expanded || actualCRC != crc) return ZipError(error, @"ZIP data integrity check failed.");
                if (isLink) {
                    NSData *targetData = [NSData dataWithContentsOfFile:dest.path];
                    NSString *target = targetData ? [[NSString alloc] initWithData:targetData encoding:NSUTF8StringEncoding] : nil;
                    unlink(dest.fileSystemRepresentation);
                    if (!target.length || [target hasPrefix:@"/"] || [target containsString:@"\\"] ||
                        [target containsString:@":"] || [target rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound)
                        return ZipError(error, @"Unsafe ZIP symlink.");
                    NSString *resolved = [[name.stringByDeletingLastPathComponent stringByAppendingPathComponent:target] stringByStandardizingPath];
                    if ([resolved hasPrefix:@"../"] || [resolved isEqual:@".."] || [resolved hasPrefix:@"/"])
                        return ZipError(error, @"ZIP symlink escapes its directory.");
                    links[name] = target;
                } else if (chmod(dest.fileSystemRepresentation, (mode & 0777) ?: 0644)) {
                    return ZipError(error, @"Could not set firmware permissions.");
                }
            }
            p += 46ULL + nameLen + extraLen + commentLen;
        }
    }
    if (p != end) return ZipError(error, @"Invalid ZIP directory size.");
    for (NSString *name in links) {
        NSURL *dest = [directory URLByAppendingPathComponent:name];
        if (![fm createDirectoryAtURL:dest.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error]) return NO;
        if (![fm createSymbolicLinkAtPath:dest.path withDestinationPath:links[name] error:error]) return NO;
    }
    return YES;
}
@end
