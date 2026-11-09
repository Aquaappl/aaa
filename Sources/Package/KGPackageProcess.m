#import "KGPackageProcess.h"
#import <signal.h>
#import <unistd.h>
#import <stdlib.h>
#import <objc/message.h>

extern void CLOG(const char *format, ...);

// Private PlugInKit surface shared with KGGuestHost. Declared locally so this
// helper does not depend on the guest host object graph.
@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
@end

@implementation KGPackageProcess

+ (NSData *)bookmarkForURL:(NSURL *)url {
    return [url bookmarkDataWithOptions:(1 << 11) // NSURLBookmarkCreationWithSecurityScope
         includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
}

+ (void)runCommand:(NSArray<NSString *> *)argv
        completion:(void (^)(int, NSString *))completion {
    if (!completion) return;
    if (!argv.count) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(-1, @"No command was supplied."); });
        return;
    }
    NSString *home = NSHomeDirectory();
    NSString *directory = [[home stringByAppendingPathComponent:@"Documents/PackageProcess"]
        stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *error = nil;
    if (![NSFileManager.defaultManager createDirectoryAtPath:directory
            withIntermediateDirectories:YES attributes:nil error:&error]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, error.localizedDescription ?: @"Could not create the package-process directory.");
        });
        return;
    }
    NSString *outputPath = [directory stringByAppendingPathComponent:@"output.txt"];
    NSString *statusPath = [directory stringByAppendingPathComponent:@"status.txt"];
    NSString *bindfs = [home stringByAppendingPathComponent:@"Documents/bindfs"];
    NSMutableArray *bookmarks = [NSMutableArray array];
    for (NSURL *url in @[[NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents"]],
                         [NSURL fileURLWithPath:bindfs]]) {
        NSData *bookmark = [self bookmarkForURL:url];
        if (bookmark) [bookmarks addObject:bookmark];
    }
    NSMutableDictionary *userInfo = [@{
        @"hostIdentifier": NSBundle.mainBundle.bundleIdentifier ?: @"",
        @"packageCommand": argv,
        @"packageCwd": [bindfs stringByAppendingPathComponent:@"var/jb"],
        @"packageOutputPath": outputPath,
        @"packageStatusPath": statusPath,
        @"bindfsRoot": bindfs,
        @"lcHomePath": home,
        @"bookmarks": bookmarks,
    } mutableCopy];
    userInfo[@"packageContainer"] = @"SileoData";

    // A completed guest keeps the LiveProcess instance alive. The extension
    // cannot re-enter LiveProcessMain for a second request, so stop it first;
    // otherwise the request is accepted but no status is ever written.
    Class guestHostClass = NSClassFromString(@"KGGuestHost");
    id guestHost = [guestHostClass respondsToSelector:@selector(shared)] ?
        ((id(*)(id, SEL))objc_msgSend)(guestHostClass, @selector(shared)) : nil;
    if (guestHost && [guestHost respondsToSelector:@selector(terminateGuest)])
        ((void(*)(id, SEL))objc_msgSend)(guestHost, @selector(terminateGuest));
    if (guestHost) usleep(300 * 1000);

    NSString *extensionIdentifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    CLOG("[pkg-process] extension=%s command=%s", extensionIdentifier.UTF8String,
         [[argv componentsJoinedByString:@" "] UTF8String] ?: "-");
    NSExtension *extension = [NSExtension extensionWithIdentifier:extensionIdentifier error:&error];
    if (!extension) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, error.localizedDescription ?: @"The LiveProcess extension is unavailable.");
        });
        return;
    }
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = userInfo;

    NSLock *lock = [NSLock new];
    __block BOOL finished = NO;
    __block int requestedPid = -1;
    __block NSString *lastState = @"not started";
    void (^finish)(int, NSString *) = ^(int status, NSString *message) {
        [lock lock];
        if (finished) { [lock unlock]; return; }
        finished = YES;
        [lock unlock];
        NSString *output = [NSString stringWithContentsOfFile:outputPath
            encoding:NSUTF8StringEncoding error:nil] ?: @"";
        if (!output.length) output = message ?: @"";
        CLOG("[pkg-process] finish status=%d state=%@", status, lastState);
        if (requestedPid > 0) [extension _kill:SIGKILL];
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(status, output);
        });
    };

    NSTimeInterval timeout = 20.0;
    const char *timeoutEnv = getenv("KAGURA_PKG_TIMEOUT");
    if (timeoutEnv && timeoutEnv[0]) {
        double requested = atof(timeoutEnv);
        if (requested >= 5.0 && requested <= 300.0) timeout = requested;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        finish(-1, [NSString stringWithFormat:
            @"Timed out after %.0fs waiting for the package process (%@). Check Logs.",
            timeout, lastState]);
    });

    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        if (!identifier) {
            finish(-1, @"The LiveProcess extension did not accept the request. Is a guest already running?");
            return;
        }
        [lock lock];
        BOOL alreadyFinished = finished;
        [lock unlock];
        if (alreadyFinished) {
            if (requestedPid > 0) [extension _kill:SIGKILL];
            return;
        }
        requestedPid = [extension pidForRequestIdentifier:identifier];
        CLOG("[pkg-process] pid=%d status=%s", requestedPid, statusPath.UTF8String);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int status = -1;
            NSString *state = @"appex started";
            NSUInteger steps = (NSUInteger)(timeout * 10.0);
            for (NSUInteger i = 0; i < steps; i++) {
                NSString *raw = [NSString stringWithContentsOfFile:statusPath
                    encoding:NSUTF8StringEncoding error:nil];
                if (raw.length) {
                    NSString *trim = [raw stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceAndNewlineCharacterSet];
                    if (trim.length && ![trim isEqualToString:@"RUNNING"] &&
                        ![trim isEqualToString:@"BINDFS"] && ![trim isEqualToString:@"APT"]) {
                        status = trim.intValue;
                        break;
                    }
                    if (trim.length) state = trim;
                }
                usleep(100 * 1000);
            }
            if (status < 0) {
                finish(-1, [NSString stringWithFormat:
                    @"The package process did not finish (state=%@). Check Logs.", state]);
                return;
            }
            finish(status, @"");
        });
    }];
}

@end
