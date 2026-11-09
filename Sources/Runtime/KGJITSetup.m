#import "KGJITSetup.h"
#import "KGDarwinJIT.h"
#import "../Package/KGPackageGroup.h"
#import <objc/message.h>
#import <sys/syscall.h>
#import <unistd.h>

extern void CLOG(const char *format, ...);
extern void kg_brk_detach(void);

@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
@end

static NSExtension *gJITExtension;
static NSUUID *gJITRequest;
static NSString *gPairingPath;
static NSString *gScriptBase64;

@implementation KGJITSetup

+ (void)report:(NSString *)format, ... {
    va_list ap;
    va_start(ap, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:ap];
    va_end(ap);
    CLOG("[jit-setup] %s", message.UTF8String ?: "");
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-jit-setup.txt"];
    FILE *file = fopen(path.fileSystemRepresentation, "a");
    if (!file) return;
    fprintf(file, "%s\n", message.UTF8String ?: "");
    fclose(file);
}

+ (NSString *)statusPath {
    NSURL *group = KGPackageGroupURL();
    if (!group) return nil;
    NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
    [NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:YES attributes:nil error:nil];
    return [directory stringByAppendingPathComponent:@"status.txt"];
}

+ (uint32_t)csStatus {
    uint32_t status = 0;
    syscall(169 /* csops */, getpid(), 0 /* CS_OPS_STATUS */, &status, sizeof(status));
    return status;
}

+ (BOOL)startHelper:(NSString *)operation completion:(void (^)(BOOL))completion {
    NSError *error = nil;
    NSString *identifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    NSExtension *extension = [NSExtension extensionWithIdentifier:identifier error:&error];
    if (!extension) {
        [self report:@"helper unavailable: %@", error.localizedDescription ?: @"-"];
        if (completion) completion(NO);
        return NO;
    }
    NSData *pairing = [NSData dataWithContentsOfFile:gPairingPath];
    if (!pairing.length) {
        [self report:@"pairing file missing at %@", gPairingPath];
        if (completion) completion(NO);
        return NO;
    }
    NSMutableDictionary *info = [@{
        @"jitHelper": @YES,
        @"jitOperation": operation,
        @"pairingData": pairing,
        @"jitTargetPID": @(getpid()),
        @"rsdPort": @0,
    } mutableCopy];
    if (gScriptBase64.length) info[@"jitScript"] = gScriptBase64;
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = info;
    // Remove stale status before every operation.
    NSString *statusPath = [self statusPath];
    [NSFileManager.defaultManager removeItemAtPath:statusPath error:nil];
    [self report:@"launching helper %@ pairing=%lu script=%lu", operation,
        (unsigned long)pairing.length, (unsigned long)gScriptBase64.length];
    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *request) {
        if (!request) {
            [self report:@"helper %@ rejected", operation];
            if (completion) completion(NO);
            return;
        }
        gJITExtension = extension;
        gJITRequest = request;
        [self report:@"helper %@ started pid=%d", operation,
            [extension pidForRequestIdentifier:request]];
        if (completion) completion(YES);
    }];
    return YES;
}

+ (void)waitForPrepare:(NSInteger)attempts completion:(void (^)(BOOL))completion {
    if (attempts <= 0) {
        [self report:@"prepare timed out"];
        if (completion) completion(NO);
        return;
    }
    NSString *status = [NSString stringWithContentsOfFile:[self statusPath]
        encoding:NSUTF8StringEncoding error:nil];
    status = [status stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([status hasPrefix:@"ready"]) {
        [self report:@"prepare ready"];
        if (completion) completion(YES);
        return;
    }
    if ([status hasPrefix:@"failed"] || [status hasPrefix:@"unreachable"]) {
        [self report:@"prepare error: %@", status];
        if (completion) completion(NO);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self waitForPrepare:attempts - 1 completion:completion];
    });
}

+ (void)waitForDebugger:(NSInteger)attempts completion:(void (^)(BOOL))completion {
    uint32_t status = [self csStatus];
    if ((status >> 28) & 1) {
        [self report:@"CS_DEBUGGED after %ld polls cs=%08x", (long)attempts, status];
        if (completion) completion(YES);
        return;
    }
    if (attempts <= 0) {
        NSString *helperStatus = [NSString stringWithContentsOfFile:[self statusPath]
            encoding:NSUTF8StringEncoding error:nil];
        [self report:@"debugger did not attach cs=%08x helper=%@", status, helperStatus ?: @"-"];
        if (completion) completion(NO);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self waitForDebugger:attempts - 1 completion:completion];
    });
}

+ (void)enable {
    [self report:@"start pid=%d cs=%08x", getpid(), [self csStatus]];
    NSString *home = NSHomeDirectory();
    gPairingPath = [home stringByAppendingPathComponent:@"Documents/StikJIT/pairingFile.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:gPairingPath])
        gPairingPath = [home stringByAppendingPathComponent:@"Documents/pairingFile.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:gPairingPath]) {
        [self report:@"no pairing file (put one at Documents/StikJIT/pairingFile.plist)"];
        return;
    }
    NSString *scriptPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:
        @"Frameworks/StikJIT.framework/universal.js"];
    NSData *script = [NSData dataWithContentsOfFile:scriptPath];
    if (script.length) gScriptBase64 = [script base64EncodedStringWithOptions:0];
    else [self report:@"script missing at %@", scriptPath];

    [self startHelper:@"prepare" completion:^(BOOL started) {
        if (!started) return;
        [self waitForPrepare:600 completion:^(BOOL ready) {
            if (!ready) return;
            [self startHelper:@"enable" completion:^(BOOL enabling) {
                if (!enabling) return;
                [self waitForDebugger:480 completion:^(BOOL debugged) {
                    if (!debugged) return;
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        int result = KGDarwinJITProbeRun();
                        [self report:@"probe result=%d", result];
                        kg_brk_detach();   // end the helper's script
                    });
                }];
            }];
        }];
    }];
}

@end
