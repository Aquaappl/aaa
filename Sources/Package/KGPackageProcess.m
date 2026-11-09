#import "KGPackageProcess.h"
#import <signal.h>
#import <unistd.h>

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
        @"packageContainer": @"SileoData",
        @"bindfsRoot": bindfs,
        @"lcHomePath": home,
        @"bookmarks": bookmarks,
    } mutableCopy];

    NSString *extensionIdentifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    NSExtension *extension = [NSExtension extensionWithIdentifier:extensionIdentifier error:&error];
    if (!extension) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, error.localizedDescription ?: @"The LiveProcess extension is unavailable.");
        });
        return;
    }
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = userInfo;
    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        if (!identifier) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(-1, @"The LiveProcess extension did not accept the request.");
            });
            return;
        }
        int pid = [extension pidForRequestIdentifier:identifier];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            // The appex writes the status file when the command exits. Poll a
            // small file rather than relying on a Darwin notification that the
            // sandbox can drop during termination.
            int status = -1;
            for (int i = 0; i < 600; i++) {
                NSString *raw = [NSString stringWithContentsOfFile:statusPath
                    encoding:NSUTF8StringEncoding error:nil];
                if (raw.length) { status = raw.intValue; break; }
                usleep(200 * 1000);
            }
            NSString *output = [NSString stringWithContentsOfFile:outputPath
                encoding:NSUTF8StringEncoding error:nil] ?: @"";
            if (pid > 0) [extension _kill:SIGKILL];
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(status, output);
            });
        });
    }];
}

@end
