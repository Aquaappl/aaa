// Escapist — see DOEnvironmentManager.h.
#import "DOEnvironmentManager.h"
#import "EKLoaderActions.h"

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

- (void)respring { [EKLoaderActions.shared respring]; }
- (void)rebootUserspace { [EKLoaderActions.shared restartAll]; }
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
