#import "KGHostPaths.h"
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

BOOL KGRefreshHostLink(NSString *link, NSString *target, NSError **error) {
    struct stat info;
    if (lstat(link.fileSystemRepresentation, &info) == 0) {
        if (!S_ISLNK(info.st_mode)) {
            if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EEXIST userInfo:nil];
            return NO;
        }
        NSString *current = [NSFileManager.defaultManager destinationOfSymbolicLinkAtPath:link error:NULL];
        if ([current isEqualToString:target]) return YES;
    } else if (errno != ENOENT) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    NSString *temporary = [link stringByAppendingFormat:@".host-%@", NSUUID.UUID.UUIDString];
    if (symlink(target.fileSystemRepresentation, temporary.fileSystemRepresentation)) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    int status = rename(temporary.fileSystemRepresentation, link.fileSystemRepresentation);
    int savedError = errno;
    if (status) {
        unlink(temporary.fileSystemRepresentation);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:savedError userInfo:nil];
    }
    return status == 0;
}
