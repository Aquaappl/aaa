#import <UIKit/UIKit.h>

// Must be presented before SpringBoard, guests or optional tweaks are loaded.
@interface KGBootloaderController : UIViewController
- (instancetype)initWithContinue:(void (^)(void))continuation;
- (void)presentMenu;
@end
