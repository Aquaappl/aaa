#import "KGDpkgDatabase.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

static BOOL DatabaseError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"KAGURA.Dpkg" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}
static BOOL SameContents(NSString *left, NSString *right) {
    int a = open(left.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    int b = open(right.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    BOOL equal = a >= 0 && b >= 0;
    struct stat sa, sb;
    if (equal) equal = !fstat(a, &sa) && !fstat(b, &sb) && S_ISREG(sa.st_mode) && S_ISREG(sb.st_mode) && sa.st_size == sb.st_size;
    char ba[65536], bb[65536];
    while (equal) {
        ssize_t na, nb;
        do { na = read(a, ba, sizeof(ba)); } while (na < 0 && errno == EINTR);
        do { nb = read(b, bb, sizeof(bb)); } while (nb < 0 && errno == EINTR);
        if (na < 0 || nb < 0 || na != nb) { equal = NO; break; }
        if (!na) break;
        if (memcmp(ba, bb, na)) equal = NO;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    return equal;
}

@implementation KGDpkgDatabase
+ (BOOL)isUnifiedAtPrefix:(NSString *)prefix {
    NSString *canonical = [prefix stringByAppendingPathComponent:@"var/lib/dpkg"];
    NSString *legacy = [prefix stringByAppendingPathComponent:@"Library/dpkg"];
    struct stat a, b, link;
    return !lstat(legacy.fileSystemRepresentation, &link) && S_ISLNK(link.st_mode) &&
           !stat(canonical.fileSystemRepresentation, &a) && S_ISDIR(a.st_mode) &&
           !stat(legacy.fileSystemRepresentation, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
+ (BOOL)mergeLegacy:(NSString *)source canonical:(NSString *)destination error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *entries = [fm contentsOfDirectoryAtPath:source error:error];
    if (!entries) return NO;
    for (NSString *name in entries) {
        NSString *from = [source stringByAppendingPathComponent:name], *to = [destination stringByAppendingPathComponent:name];
        struct stat a, b;
        if (lstat(from.fileSystemRepresentation, &a)) return DatabaseError(error, @"Cannot inspect legacy dpkg data.");
        BOOL exists = lstat(to.fileSystemRepresentation, &b) == 0;
        if (!exists && errno != ENOENT) return DatabaseError(error, @"Cannot inspect canonical dpkg data.");
        if (!exists) {
            if (![fm copyItemAtPath:from toPath:to error:error]) return NO;
        } else if (S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode)) {
            if (![self mergeLegacy:from canonical:to error:error]) return NO;
        } else if (S_ISLNK(a.st_mode) && S_ISLNK(b.st_mode)) {
            NSString *ta = [fm destinationOfSymbolicLinkAtPath:from error:error];
            NSString *tb = [fm destinationOfSymbolicLinkAtPath:to error:error];
            if (!ta || ![ta isEqual:tb]) return DatabaseError(error, @"Conflicting dpkg symbolic links; existing runtime was not replaced.");
        } else if (!S_ISREG(a.st_mode) || !S_ISREG(b.st_mode) || !SameContents(from, to)) {
            return DatabaseError(error, [NSString stringWithFormat:@"Conflicting dpkg data: %@. Neither database was discarded; existing runtime was not replaced.", name]);
        }
    }
    return YES;
}
+ (BOOL)unifyAtPrefix:(NSString *)prefix error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *canonical = [prefix stringByAppendingPathComponent:@"var/lib/dpkg"];
    NSString *legacy = [prefix stringByAppendingPathComponent:@"Library/dpkg"];
    if ([self isUnifiedAtPrefix:prefix]) return YES;
    struct stat st;
    if (lstat(canonical.fileSystemRepresentation, &st) || !S_ISDIR(st.st_mode))
        return DatabaseError(error, @"Canonical var/lib/dpkg must be a real directory.");
    if (!lstat(legacy.fileSystemRepresentation, &st)) {
        if (!S_ISDIR(st.st_mode)) return DatabaseError(error, @"Unexpected legacy dpkg link or file; refusing to replace it.");
        // Called on an isolated setup candidate only. Conflicts abort setup, so
        // neither the active database nor the user's package state is overwritten.
        if (![self mergeLegacy:legacy canonical:canonical error:error]) return NO;
        if (![fm removeItemAtPath:legacy error:error]) return NO;
    } else if (errno != ENOENT) return DatabaseError(error, @"Cannot inspect legacy dpkg directory.");
    if (![fm createDirectoryAtPath:legacy.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    if (![fm createSymbolicLinkAtPath:legacy withDestinationPath:@"../var/lib/dpkg" error:error]) return NO;
    return [self isUnifiedAtPrefix:prefix] || DatabaseError(error, @"Sileo and apt dpkg databases are not identical after setup.");
}
@end
