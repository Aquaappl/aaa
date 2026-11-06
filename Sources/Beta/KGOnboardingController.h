#import <UIKit/UIKit.h>

@interface KGOnboardingController : UIViewController
- (instancetype)initWithContinue:(void (^)(void))continuation;
+ (BOOL)needsOnboarding;
+ (void)markCompleted;
@end
