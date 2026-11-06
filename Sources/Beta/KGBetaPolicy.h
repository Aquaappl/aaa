#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, KGBetaState) {
    KGBetaStateUnconfigured = 0,
    KGBetaStateActive,
    KGBetaStateExpiringSoon,
    KGBetaStateExpired,
    KGBetaStateTampered,
};

@interface KGBetaPolicy : NSObject
// Records firstSeen/lastSeen and detects a clock rollback. Call once per launch
// before reading -state.
+ (void)recordLaunch;
+ (KGBetaState)state;
+ (NSDate *)expirationDate;
+ (NSInteger)daysRemaining;
+ (NSString *)stateName;
+ (NSString *)versionString;
+ (NSString *)installID;
+ (void)resetInstallID;
+ (NSDictionary *)status;
+ (void)writeStatus;
@end
