// Escapist — app and scene delegates: boot the kernel, show the shell, take SideStore's certificate.
#import "EKAppDelegate.h"
#import "../UI/EKShellViewController.h"
#import "../Kernel/EKKernel.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKPaths.h"
#import "../Kernel/EKSigner.h"
#include <dlfcn.h>
#include <sys/utsname.h>

@implementation EKAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    EKTrimLogs(4 * 1024 * 1024, 512 * 1024);
    struct utsname u;
    uname(&u);
    NSString *banner = [NSString stringWithFormat:@"==== Escapist %@ starting (%s, iOS %@) ====", [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev",
                                                 u.machine, UIDevice.currentDevice.systemVersion];
    EKLog(@"%@", banner);
    // the same line in guest.log, so each launch can be told apart there too (the Logs report's
    // "problems" are those of the latest launch)
    NSFileHandle *guest = [NSFileHandle fileHandleForWritingAtPath:[EKPaths.logs stringByAppendingPathComponent:@"guest.log"]];
    [guest seekToEndOfFile];
    [guest writeData:[[NSString stringWithFormat:@"%@\n", banner] dataUsingEncoding:NSUTF8StringEncoding]];
    [guest closeFile];
    // FrontBoard (process registration, scene hosting) is not loaded into apps by default
    if (!dlopen("/System/Library/PrivateFrameworks/FrontBoard.framework/FrontBoard", RTLD_NOW | RTLD_GLOBAL))
        EKLog(@"FrontBoard: %s", dlerror());
    [EKKernel.shared boot];
    return YES;
}

- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    UISceneConfiguration *c = [[UISceneConfiguration alloc] initWithName:@"Escapist" sessionRole:session.role];
    c.delegateClass = EKSceneDelegate.class;
    return c;
}

+ (BOOL)handleURL:(NSURL *)url
{
    if (![url.scheme isEqualToString:@"escapist"]) return NO;
    if ([url.host isEqualToString:@"certificate"]) {
        NSURLComponents *c = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
        NSString *b64 = nil, *password = @"";
        for (NSURLQueryItem *q in c.queryItems) {
            if ([q.name isEqualToString:@"cert"]) b64 = q.value;
            else if ([q.name isEqualToString:@"password"]) password = q.value ?: @"";
        }
        b64 = [b64 stringByReplacingOccurrencesOfString:@" " withString:@"+"];   // '+' may arrive as ' '
        NSData *p12 = b64 ? [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters] : nil;
        NSString *err = nil;
        BOOL ok = p12.length && [EKSigner.shared setCertificate:p12 password:password error:&err];
        EKLog(@"certificate from SideStore: %@", ok ? @"imported" : (err ?: @"no certificate in the callback"));
        [EKShellViewController.shared certificateChanged];
        return ok;
    }
    if ([url.host isEqualToString:@"loader"]) {
        [EKShellViewController.shared showLoader];
        return YES;
    }
    return NO;
}

@end

@implementation EKSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = EKShellViewController.shared;
    self.window.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    [self.window makeKeyAndVisible];
    for (UIOpenURLContext *ctx in options.URLContexts) [EKAppDelegate handleURL:ctx.URL];
    if (options.shortcutItem) [EKShellViewController.shared showLoader];
}

- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts
{
    for (UIOpenURLContext *ctx in URLContexts) [EKAppDelegate handleURL:ctx.URL];
}

- (void)windowScene:(UIWindowScene *)windowScene performActionForShortcutItem:(UIApplicationShortcutItem *)item completionHandler:(void (^)(BOOL))completion
{
    [EKShellViewController.shared showLoader];
    completion(YES);
}

@end
