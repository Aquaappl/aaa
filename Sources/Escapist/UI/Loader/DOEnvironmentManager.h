// Escapist — stands in for Dopamine's DOEnvironmentManager under the vendored Dopamine UI
// (third_party/dopamine): the same names, answered from Escapist (EKLoaderActions). Only what the
// UI asks is here; "jailbroken" means "OwnGoal Stripe is installed in Escapist".
#pragma once
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface DOEnvironmentManager : NSObject
+ (instancetype)sharedManager;
- (NSString *)appVersion;
- (NSString *)appVersionDisplayString;
- (BOOL)isJailbroken;
- (BOOL)isJailbrokenWithOtherJailbreak;
- (BOOL)isBootstrapped;
- (BOOL)isSupported;
- (BOOL)hasCertificate;
- (nullable NSString *)jailbrokenVersion;
- (NSString *)versionSupportString;
- (void)respring;
- (void)rebootUserspace;
- (BOOL)isTweakInjectionEnabled;
- (void)setTweakInjectionEnabled:(BOOL)enabled;
@end

/// The header's title, drawn the size of Dopamine's logo (its own logo is Dopamine's name).
UIImage *EKLoaderTitleImage(void);

NS_ASSUME_NONNULL_END
