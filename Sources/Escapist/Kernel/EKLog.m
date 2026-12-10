// Escapist — the kernel log.
#import "EKLog.h"
#import "EKPaths.h"
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

static int gLogFD = -1;
static dispatch_queue_t gLogQueue;
static uint64_t gLogStart;

static void EKLogOpen(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gLogStart = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        gLogQueue = dispatch_queue_create("escapist.log", DISPATCH_QUEUE_SERIAL);
        [NSFileManager.defaultManager createDirectoryAtPath:EKPaths.logs withIntermediateDirectories:YES attributes:nil error:nil];
        gLogFD = open([EKPaths.logs stringByAppendingPathComponent:@"kernel.log"].fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    });
}

void EKLogLine(NSString *line)
{
    EKLogOpen();
    double t = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - gLogStart) / 1e9;
    NSString *stamped = [NSString stringWithFormat:@"[%9.3f] %@\n", t, line];
    NSData *data = [stamped dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:YES];
    dispatch_async(gLogQueue, ^{
        const uint8_t *bytes = data.bytes;
        size_t remaining = data.length;
        while (gLogFD >= 0 && remaining) {
            ssize_t n = write(gLogFD, bytes, remaining);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            bytes += n;
            remaining -= (size_t)n;
        }
    });
}

void EKLog(NSString *format, ...)
{
    va_list ap;
    va_start(ap, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:ap];
    va_end(ap);
    EKLogLine(line);
}

NSString *EKTail(NSString *path, NSUInteger maxBytes)
{
    NSFileHandle *h = [NSFileHandle fileHandleForReadingAtPath:path];
    if (h == nil) return nil;
    unsigned long long size = [h seekToEndOfFile];
    if (size == 0) { [h closeFile]; return nil; }
    unsigned long long from = size > maxBytes ? size - maxBytes : 0;
    [h seekToFileOffset:from];
    NSData *d = [h readDataToEndOfFile];
    [h closeFile];
    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (s == nil) s = [[NSString alloc] initWithData:d encoding:NSISOLatin1StringEncoding];
    if (from > 0) {
        NSRange nl = [s rangeOfString:@"\n"];
        if (nl.location != NSNotFound && nl.location + 1 < s.length) s = [s substringFromIndex:nl.location + 1];
    }
    return s.length ? s : nil;
}

NSArray<NSString *> *EKGrep(NSString *path, NSArray<NSString *> *needles, NSUInteger maxLines)
{
    NSString *all = EKTail(path, 8 * 1024 * 1024);
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *line in [all componentsSeparatedByString:@"\n"]) {
        if (line.length == 0) continue;
        BOOL match = needles.count == 0;
        for (NSString *n in needles) if ([line containsString:n]) { match = YES; break; }
        if (match) [out addObject:line];
    }
    if (out.count > maxLines) return [out subarrayWithRange:NSMakeRange(out.count - maxLines, maxLines)];
    return out;
}

void EKTrimLogs(unsigned long long limit, unsigned long long keep)
{
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator *e = [fm enumeratorAtPath:EKPaths.logs];
    for (NSString *rel in e) {
        NSString *p = [EKPaths.logs stringByAppendingPathComponent:rel];
        NSDictionary *a = [fm attributesOfItemAtPath:p error:nil];
        if (![a.fileType isEqualToString:NSFileTypeRegular] || a.fileSize <= limit) continue;
        NSFileHandle *h = [NSFileHandle fileHandleForReadingAtPath:p];
        [h seekToFileOffset:a.fileSize - keep];
        NSData *tail = [h readDataToEndOfFile];
        [h closeFile];
        [tail writeToFile:p atomically:YES];
    }
}
