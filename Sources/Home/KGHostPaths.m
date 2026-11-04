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

static NSError *KGHostPathsError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"KGHostPaths" code:code userInfo:@{NSLocalizedDescriptionKey: message}];
}

NSString *KGHostAppBundlePathFromExecutable(NSString *executablePath) {
    if (!executablePath.length) return nil;
    NSString *dir = executablePath.stringByDeletingLastPathComponent;
    return [dir.pathExtension isEqualToString:@"app"] ? dir : nil;
}

NSString *KGResolveLiveProcessExtensionIdentifier(NSString *hostAppPath, NSString **hostIdentifier, NSError **error) {
    if (!hostAppPath.length) {
        if (error) *error = KGHostPathsError(1, @"host app bundle path unavailable");
        return nil;
    }
    NSDictionary *host = [NSDictionary dictionaryWithContentsOfFile:[hostAppPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *hostID = [host[@"CFBundleIdentifier"] isKindOfClass:NSString.class] ? host[@"CFBundleIdentifier"] : nil;
    if (!hostID.length) {
        if (error) *error = KGHostPathsError(2, @"host Info.plist has no CFBundleIdentifier");
        return nil;
    }
    NSString *appexPath = [hostAppPath stringByAppendingPathComponent:@"PlugIns/LiveProcess.appex"];
    NSDictionary *ext = [NSDictionary dictionaryWithContentsOfFile:[appexPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *extID = [ext[@"CFBundleIdentifier"] isKindOfClass:NSString.class] ? ext[@"CFBundleIdentifier"] : nil;
    if (!extID.length) {
        if (error) *error = KGHostPathsError(3, @"embedded LiveProcess.appex missing or has no CFBundleIdentifier");
        return nil;
    }
    if (![extID hasPrefix:[hostID stringByAppendingString:@"."]]) {
        if (error) *error = KGHostPathsError(4, [NSString stringWithFormat:@"LiveProcess.appex id %@ does not belong to host %@", extID, hostID]);
        return nil;
    }
    if (hostIdentifier) *hostIdentifier = hostID;
    return extID;
}
