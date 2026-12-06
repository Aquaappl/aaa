// Escapist — stands in for Dopamine's DOJailbreaker under the vendored Dopamine UI: "jailbreaking"
// is installing OwnGoal Stripe into Escapist (EKInstaller), with its lines in Dopamine's log view.
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface DOJailbreaker : NSObject
/// Runs the installation and waits for it (call it off the main queue, as Dopamine does).
- (void)runWithError:(NSError *_Nullable *_Nullable)errOut didRemoveJailbreak:(BOOL *)didRemove showLogs:(BOOL *)showLogs;
/// After the fade: the home screen with what was installed.
- (void)finalize;
@end

NS_ASSUME_NONNULL_END
