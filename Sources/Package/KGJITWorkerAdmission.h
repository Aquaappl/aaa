#import <Foundation/Foundation.h>
#import "KGPackageGroup.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

// One JIT worker can execute exactly one request. Claiming its ready marker by
// atomic rename prevents two Sileo processes from sending to the same worker.
static inline NSString *KGJITWorkerReadyPath(void) {
    NSURL *group = KGPackageGroupURL();
    if (!group) return nil;
    return [[group.path stringByAppendingPathComponent:@"JITStatus"]
        stringByAppendingPathComponent:@"sileo-worker.ready"];
}

// Guest bindfs hooks intentionally remap App Group paths for guest code. These
// files are host/worker coordination, not guest data, and must bypass those
// hooks so every process sees the same physical App Group directory.
static inline BOOL KGJITWorkerPublishCoordination(NSString *path, NSString *value, BOOL exclusive) {
    if (!path || !value) return NO;
    NSString *temporary = [path stringByAppendingFormat:@".%@.tmp", NSUUID.UUID.UUIDString];
    int fd = (int)syscall(SYS_open, temporary.fileSystemRepresentation,
                          O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NO;
    NSData *bytes = [value dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *cursor = bytes.bytes;
    size_t left = bytes.length;
    while (left) {
        ssize_t written = syscall(SYS_write, fd, cursor, left);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) break;
        cursor += written;
        left -= (size_t)written;
    }
    int closeResult = (int)syscall(SYS_close, fd);
    BOOL ok = left == 0 && closeResult == 0;
    if (ok) {
        ok = exclusive ? syscall(SYS_link, temporary.fileSystemRepresentation,
                                 path.fileSystemRepresentation) == 0 :
                         syscall(SYS_rename, temporary.fileSystemRepresentation,
                                 path.fileSystemRepresentation) == 0;
    }
    if (!ok || exclusive) syscall(SYS_unlink, temporary.fileSystemRepresentation);
    return ok;
}

static inline BOOL KGJITWorkerWriteCoordination(NSString *path, NSString *value) {
    return KGJITWorkerPublishCoordination(path, value, NO);
}

// Return an unused claim without overwriting a newer worker's readiness token.
static inline void KGJITWorkerReturnReady(NSString *service) {
    if (service) KGJITWorkerPublishCoordination(KGJITWorkerReadyPath(), service, YES);
}

static inline NSString *KGJITWorkerReadCoordination(NSString *path) {
    if (!path) return nil;
    int fd = (int)syscall(SYS_open, path.fileSystemRepresentation, O_RDONLY, 0);
    if (fd < 0) return nil;
    char buffer[256];
    ssize_t count = syscall(SYS_read, fd, buffer, sizeof(buffer) - 1);
    syscall(SYS_close, fd);
    if (count <= 0) return nil;
    buffer[count] = 0;
    return [NSString stringWithUTF8String:buffer];
}

static inline NSString *KGJITWorkerClaimReady(void) {
    NSString *ready = KGJITWorkerReadyPath();
    if (!ready) return nil;
    NSString *claim = [ready stringByAppendingFormat:@".%@", NSUUID.UUID.UUIDString];
    // Several Sileo processes can queue requests while a worker performs a
    // signed update or installation. Do not time out after one short attach.
    for (int attempt = 0; attempt < 1800; attempt++) {
        if (syscall(SYS_rename, ready.fileSystemRepresentation, claim.fileSystemRepresentation) == 0) {
            NSString *service = KGJITWorkerReadCoordination(claim);
            syscall(SYS_unlink, claim.fileSystemRepresentation);
            return [service hasPrefix:@"group.jp.amania.kagura.jit."] ? service : nil;
        }
        if (errno != ENOENT) return nil;
        usleep(100000);
    }
    return nil;
}
