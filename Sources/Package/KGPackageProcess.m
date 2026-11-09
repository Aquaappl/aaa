#import "KGPackageProcess.h"
#import "KGPackageGroup.h"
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
    NSURL *group = KGPackageGroupURL();
    if (!group) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, [NSString stringWithFormat:
                @"App Group %@ is unavailable. The signing profile must include it.",
                KGPackageGroupIdentifier]);
        });
        return;
    }
    NSString *home = NSHomeDirectory();
    BOOL useHostBindfs = getenv("KAGURA_PKG_HOST_BINDFS") != NULL;
    NSURL *packageRoot = useHostBindfs
        ? [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents/bindfs"]]
        : [group URLByAppendingPathComponent:@"PackageRoot"];
    NSURL *directory = [[group URLByAppendingPathComponent:@"PackageProcess"]
        URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *error = nil;
    NSArray<NSURL *> *required = useHostBindfs
        ? @[directory]
        : @[packageRoot, [packageRoot URLByAppendingPathComponent:@"var/jb"], directory];
    for (NSURL *url in required) {
        if (![NSFileManager.defaultManager createDirectoryAtURL:url
                withIntermediateDirectories:YES attributes:nil error:&error]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(-1, error.localizedDescription ?: @"Could not create the App Group package root.");
            });
            return;
        }
    }
    // The appex cannot see the host's Documents tree. Seed the shared package
    // root from the host bindfs once so dpkg has /var/jb/usr/bin and the dpkg
    // database. Later package changes must be synced back explicitly.
    NSString *hostJb = [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *sharedJb = [[packageRoot URLByAppendingPathComponent:@"var/jb"] path];
    NSString *sharedDpkg = [sharedJb stringByAppendingPathComponent:@"usr/bin/dpkg"];
    if (!useHostBindfs && access(sharedDpkg.fileSystemRepresentation, F_OK) != 0 &&
        [[NSFileManager defaultManager] fileExistsAtPath:hostJb]) {
        [[NSFileManager defaultManager] removeItemAtPath:sharedJb error:nil];
        NSError *copyError = nil;
        if (![[NSFileManager defaultManager] copyItemAtPath:hostJb toPath:sharedJb error:&copyError])
            CLOG("[pkg-process] package root sync failed: %s", copyError.localizedDescription.UTF8String ?: "-");
        else
            CLOG("[pkg-process] package root synced from %s", hostJb.UTF8String);
    }
    NSString *outputPath = [directory URLByAppendingPathComponent:@"output.txt"].path;
    NSString *statusPath = [directory URLByAppendingPathComponent:@"status.txt"].path;
    NSMutableDictionary *userInfo = [@{
        @"hostIdentifier": NSBundle.mainBundle.bundleIdentifier ?: @"",
        @"packageCommand": argv,
        @"packageCwd": [packageRoot URLByAppendingPathComponent:@"var/jb"].path,
        @"packageOutputPath": outputPath,
        @"packageStatusPath": statusPath,
        @"packageContainer": @"SileoData",
        @"bindfsRoot": packageRoot.path,
    } mutableCopy];
    if (useHostBindfs) {
        // Diagnostic: run the package command against the same bindfs tree the
        // Sileo guest uses, instead of the App Group copy.
        NSData *bookmark = [self bookmarkForURL:packageRoot];
        if (bookmark) userInfo[@"bookmarks"] = @[bookmark];
        CLOG("[pkg-process] host bindfs mode root=%s", packageRoot.path.UTF8String);
    }

    // A completed guest keeps the LiveProcess instance alive. The extension
    // cannot re-enter LiveProcessMain for a second request, so stop it first.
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

    NSTimeInterval timeout = 60.0;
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
            BOOL gotFinal = NO;
            NSString *state = @"appex started";
            NSUInteger steps = (NSUInteger)(timeout * 10.0);
            for (NSUInteger i = 0; i < steps; i++) {
                NSString *raw = [NSString stringWithContentsOfFile:statusPath
                    encoding:NSUTF8StringEncoding error:nil];
                if (raw.length) {
                    NSString *trim = [raw stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceAndNewlineCharacterSet];
                    CLOG("[pkg-process] poll raw=%s", trim.UTF8String ?: "-");
                    if (trim.length && ![trim isEqualToString:@"RUNNING"] &&
                        ![trim isEqualToString:@"BINDFS"] && ![trim isEqualToString:@"APT"]) {
                        status = trim.intValue;
                        gotFinal = YES;
                        break;
                    }
                    if (trim.length) state = trim;
                }
                usleep(100 * 1000);
            }
            if (!gotFinal) {
                finish(-1, [NSString stringWithFormat:
                    @"The package process did not finish (state=%@). Check Logs.", state]);
                return;
            }
            finish(status, @"");
        });
    }];
}

@end
