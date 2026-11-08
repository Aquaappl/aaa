#import "KGTelemetry.h"
#import "KGBetaConfig.h"
#import "KGBetaPolicy.h"
#import "KGEnvironmentStore.h"
#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <signal.h>
#import <fcntl.h>
#import <unistd.h>
#import <limits.h>
#import <stdlib.h>
#import <string.h>

static NSString *const KGConsentKey = @"KAGURA_BETA_TELEMETRY_CONSENT";
static char gCrashPath[PATH_MAX];

static NSString *KGBetaDirectory(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Beta"];
}

static NSString *KGQueuePath(void) {
    return [KGBetaDirectory() stringByAppendingPathComponent:@"telemetry.jsonl"];
}

static NSString *KGCrashPath(void) {
    return [KGBetaDirectory() stringByAppendingPathComponent:@"crash.txt"];
}

static NSString *KGDeviceModel(void) {
    size_t size = 0;
    if (sysctlbyname("hw.machine", NULL, &size, NULL, 0) != 0 || !size)
        return UIDevice.currentDevice.model ?: @"iPhone";
    char *value = malloc(size);
    if (!value) return UIDevice.currentDevice.model ?: @"iPhone";
    NSString *model = nil;
    if (sysctlbyname("hw.machine", value, &size, NULL, 0) == 0)
        model = [NSString stringWithUTF8String:value];
    free(value);
    return model ?: (UIDevice.currentDevice.model ?: @"iPhone");
}

static NSArray<NSString *> *KGInstalledTweaks(void) {
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:
        @"Documents/bindfs/var/jb/var/lib/dpkg/status"];
    NSString *status = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!status.length) return @[];
    NSMutableArray<NSString *> *tweaks = [NSMutableArray array];
    for (NSString *stanza in [status componentsSeparatedByString:@"\n\n"]) {
        if (![stanza containsString:@"Section: Tweaks"]) continue;
        NSString *package = nil, *version = nil;
        for (NSString *line in [stanza componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Package: "]) package = [line substringFromIndex:9];
            else if ([line hasPrefix:@"Version: "]) version = [line substringFromIndex:9];
        }
        if (!package.length) continue;
        [tweaks addObject:version.length ? [NSString stringWithFormat:@"%@=%@", package, version] : package];
        if (tweaks.count >= 100) break;
    }
    return tweaks;
}

static NSString *KGFirmwareVersion(void) {
    @try {
        NSDictionary *info = [KGEnvironmentStore firmwareInfo];
        id version = info[@"version"];
        return [version isKindOfClass:NSString.class] ? version : @"";
    } @catch (__unused NSException *e) {
        return @"";
    }
}

void KGBetaPrepareCrashPath(void) {
    NSString *path = KGCrashPath();
    strlcpy(gCrashPath, path.fileSystemRepresentation, sizeof(gCrashPath));
}

void KGBetaRecordCrash(int sig, const char *detail) {
    if (!gCrashPath[0]) return;
    int fd = open(gCrashPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    char buffer[768];
    int length = snprintf(buffer, sizeof(buffer), "signal=%d\n%s\n", sig, detail ? detail : "");
    if (length > 0) write(fd, buffer, (size_t)MIN(length, (int)sizeof(buffer)));
    close(fd);
}

@implementation KGTelemetry

+ (dispatch_queue_t)queue {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("jp.amania.kagura.beta.telemetry", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

+ (void)configure {
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:KGBetaDirectory() withIntermediateDirectories:YES attributes:nil error:nil];
    KGBetaPrepareCrashPath();
    NSString *crash = [NSString stringWithContentsOfFile:KGCrashPath() encoding:NSUTF8StringEncoding error:nil];
    if (crash.length) {
        NSString *detail = crash.length > 4000 ? [crash substringToIndex:4000] : crash;
        [self logEvent:@"crash" props:@{@"detail": detail}];
        [fm removeItemAtPath:KGCrashPath() error:nil];
    }
    if ([self consent]) {
        NSArray *tweaks = KGInstalledTweaks();
        if (tweaks.count) [self logEvent:@"inventory" props:@{@"tweaks": tweaks}];
    }
    [self flush];
}

// Only non-secret format metadata leaves the device for signing imports. Keep a
// key allowlist so a future caller cannot accidentally attach the password, the
// p12 bytes, a fingerprint or a team to this event.
static NSDictionary *KGSanitizedProps(NSString *event, NSDictionary *props) {
    if (![event isEqualToString:@"signing_import"]) return props;
    NSSet *keys = [NSSet setWithArray:@[@"method", @"container", @"pbe", @"key", @"chain",
                                       @"identities", @"normalized", @"crypto", @"bags",
                                       @"legacy", @"result", @"error_stage"]];
    NSMutableDictionary *safe = [NSMutableDictionary dictionary];
    for (NSString *key in keys) {
        id value = props[key];
        if ([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class])
            safe[key] = value;
    }
    return safe;
}

+ (BOOL)consent {
#if DEBUG
    if (getenv("KAGURA_BETA_FORCE_CONSENT")) return YES;
#endif
    id value = [NSUserDefaults.standardUserDefaults objectForKey:KGConsentKey];
    return value ? [value boolValue] : NO;
}

+ (void)setConsent:(BOOL)consent {
    [NSUserDefaults.standardUserDefaults setBool:consent forKey:KGConsentKey];
    [NSUserDefaults.standardUserDefaults synchronize];
    [KGBetaPolicy writeStatus];
    if (consent) [self logEvent:@"consent" props:@{@"accepted": @YES}];
}

+ (void)logEvent:(NSString *)name {
    [self logEvent:name props:nil];
}

+ (void)logEvent:(NSString *)name props:(NSDictionary *)props {
    if (![self consent]) return;
    NSString *eventName = name.length ? name : @"event";
    NSDictionary *safeProps = KGSanitizedProps(eventName, [props isKindOfClass:NSDictionary.class] ? props : @{});
    dispatch_async([self queue], ^{
        NSDictionary *event = @{
            @"name": eventName,
            @"ts": @([[NSDate date] timeIntervalSince1970]),
            @"props": safeProps,
        };
        NSData *json = [NSJSONSerialization dataWithJSONObject:event options:0 error:nil];
        if (!json) return;
        NSMutableData *line = [json mutableCopy];
        [line appendBytes:"\n" length:1];
        NSString *path = KGQueuePath();
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm createDirectoryAtPath:KGBetaDirectory() withIntermediateDirectories:YES attributes:nil error:nil];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!handle) {
            [line writeToFile:path atomically:YES];
        } else {
            @try {
                [handle seekToEndOfFile];
                [handle writeData:line];
            } @catch (__unused NSException *e) {}
            [handle closeFile];
        }
        NSDictionary *attributes = [fm attributesOfItemAtPath:path error:nil];
        if ([attributes[NSFileSize] unsignedLongLongValue] > 5 * 1024 * 1024) {
            NSString *contents = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
            NSMutableArray<NSString *> *lines = [[contents componentsSeparatedByString:@"\n"] mutableCopy];
            [lines removeObject:@""];
            NSUInteger keep = lines.count / 2;
            NSArray *tail = keep ? [lines subarrayWithRange:NSMakeRange(lines.count - keep, keep)] : @[];
            NSString *trimmed = [tail componentsJoinedByString:@"\n"];
            if (trimmed.length) trimmed = [trimmed stringByAppendingString:@"\n"];
            [trimmed writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    });
}

+ (void)flush {
    if (![self consent]) return;
    if (!KGBETA_ENDPOINT.length || !KGBETA_TOKEN.length) return;
    dispatch_async([self queue], ^{
        static BOOL flushing;
        if (flushing) return;
        flushing = YES;
        NSString *path = KGQueuePath();
        NSString *contents = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        NSMutableArray<NSString *> *lines = [[contents componentsSeparatedByString:@"\n"] mutableCopy];
        [lines removeObject:@""];
        if (!lines.count) { flushing = NO; return; }
        NSUInteger sendCount = MIN(lines.count, (NSUInteger)100);
        NSArray<NSString *> *batch = [lines subarrayWithRange:NSMakeRange(0, sendCount)];
        NSMutableArray *events = [NSMutableArray arrayWithCapacity:sendCount];
        for (NSString *line in batch) {
            NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
            id event = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
            if ([event isKindOfClass:NSDictionary.class]) [events addObject:event];
        }
        NSMutableDictionary *payload = [@{
            @"token": KGBETA_TOKEN,
            @"install_id": [KGBetaPolicy installID],
            @"app": NSBundle.mainBundle.infoDictionary[@"CFBundleShortVersionString"] ?: @"0",
            @"build": NSBundle.mainBundle.infoDictionary[@"CFBundleVersion"] ?: @"0",
            @"ios": UIDevice.currentDevice.systemVersion ?: @"",
            @"device": KGDeviceModel(),
            @"locale": NSLocale.preferredLanguages.firstObject ?: @"",
            @"firmware": KGFirmwareVersion(),
            @"expiry": [KGBetaPolicy stateName],
            @"events": events,
        } mutableCopy];
        NSData *body = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
        if (!body) { flushing = NO; return; }
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:KGBETA_ENDPOINT]];
        request.HTTPMethod = @"POST";
        request.HTTPBody = body;
        request.timeoutInterval = 20.0;
        [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        configuration.timeoutIntervalForRequest = 20.0;
        configuration.timeoutIntervalForResource = 30.0;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration];
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        __block NSInteger status = 0;
        __block NSString *responseText = nil;
        __block NSError *responseError = nil;
        NSURLSessionDataTask *task = [session dataTaskWithRequest:request
            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
                status = [(NSHTTPURLResponse *)response statusCode];
                responseText = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
                responseError = error;
                dispatch_semaphore_signal(semaphore);
            }];
        [task resume];
        dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));
        [session finishTasksAndInvalidate];
        BOOL ok = status == 200 && [responseText containsString:@"ok"];
        if (ok) {
            NSMutableArray<NSString *> *remaining = [lines mutableCopy];
            NSUInteger drop = MIN(sendCount, remaining.count);
            [remaining removeObjectsInRange:NSMakeRange(0, drop)];
            NSString *trimmed = [remaining componentsJoinedByString:@"\n"];
            if (trimmed.length) trimmed = [trimmed stringByAppendingString:@"\n"];
            [trimmed writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        } else {
            NSLog(@"[beta] telemetry upload failed status=%ld error=%@", (long)status, responseError.localizedDescription);
        }
        NSString *report = ok
            ? [NSString stringWithFormat:@"ok %@\n", [NSDate date]]
            : [NSString stringWithFormat:@"failed status=%ld error=%@\n", (long)status,
                responseError.localizedDescription ?: responseText ?: @""];
        [report writeToFile:[KGBetaDirectory() stringByAppendingPathComponent:@"last-upload.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil];
        flushing = NO;
    });
}

+ (void)deleteLocalQueue {
    dispatch_async([self queue], ^{
        [NSFileManager.defaultManager removeItemAtPath:KGQueuePath() error:nil];
        [NSFileManager.defaultManager removeItemAtPath:KGCrashPath() error:nil];
    });
}

+ (void)resetInstallID {
    [KGBetaPolicy resetInstallID];
    [KGBetaPolicy writeStatus];
}

+ (NSUInteger)queueCount {
    NSString *contents = [NSString stringWithContentsOfFile:KGQueuePath() encoding:NSUTF8StringEncoding error:nil];
    if (!contents.length) return 0;
    NSUInteger count = 0;
    for (NSString *line in [contents componentsSeparatedByString:@"\n"])
        if (line.length) count++;
    return count;
}

@end
