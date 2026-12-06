// Escapist — see DOEnvironmentManager.h.
#import "DOEnvironmentManager.h"
#import "EKLoaderActions.h"
#import "DOSceneDelegate.h"

@implementation DOEnvironmentManager

+ (instancetype)sharedManager
{
    static DOEnvironmentManager *m;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ m = [self new]; });
    return m;
}

- (NSString *)appVersion { return [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"0"; }
- (NSString *)appVersionDisplayString { return [NSString stringWithFormat:@"%@ (%@)", self.appVersion, EKLoaderActions.shared.buildID]; }
- (BOOL)isJailbroken { return EKLoaderActions.shared.isInstalled; }
- (BOOL)isJailbrokenWithOtherJailbreak { return NO; }
- (BOOL)isBootstrapped { return EKLoaderActions.shared.isInstalled; }
- (BOOL)isSupported { return YES; }
- (BOOL)hasCertificate { return EKLoaderActions.shared.hasCertificate; }
- (NSString *)jailbrokenVersion { return EKLoaderActions.shared.bootstrapName; }

- (NSString *)versionSupportString
{
    // Dopamine shows the iOS versions it supports here; Escapist shows what it runs on and its build.
    return [NSString stringWithFormat:@"iOS %@ • %@", UIDevice.currentDevice.systemVersion, EKLoaderActions.shared.buildID];
}

// Dopamine fades its UI to black before these (it expects to be killed). Escapist's loader stays,
// so its UI is built again once the home screen is in front; it was black when opened again.
static void DORebuildLoaderSoon(void)
{
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [DOSceneDelegate relaunch];
    });
}
- (void)respring { [EKLoaderActions.shared respring]; DORebuildLoaderSoon(); }
- (void)rebootUserspace { [EKLoaderActions.shared restartAll]; DORebuildLoaderSoon(); }
- (BOOL)isTweakInjectionEnabled { return EKLoaderActions.shared.tweaksEnabled; }
- (void)setTweakInjectionEnabled:(BOOL)enabled { EKLoaderActions.shared.tweaksEnabled = enabled; }

@end

UIImage *EKLoaderTitleImage(void)
{
    static UIImage *image;
    if (image) return image;
    NSString *title = @"Escapist";
    NSDictionary *attrs = @{ NSFontAttributeName : [UIFont systemFontOfSize:40 weight:UIFontWeightHeavy], NSForegroundColorAttributeName : UIColor.whiteColor };
    CGSize size = [title sizeWithAttributes:attrs];
    size = CGSizeMake(ceil(size.width), 40);
    image = [[[UIGraphicsImageRenderer alloc] initWithSize:size] imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
        CGFloat h = [title sizeWithAttributes:attrs].height;
        [title drawAtPoint:CGPointMake(0, (size.height - h) / 2) withAttributes:attrs];
    }];
    return image;
}
