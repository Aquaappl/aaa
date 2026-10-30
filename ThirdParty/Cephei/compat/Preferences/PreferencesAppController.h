#import <UIKit/UIKit.h>

// Settings' application class exposes -generateURL, used by Cephei only to
// compute a return URL after a respring. Declared here because the private
// header is not part of the iOS SDK.
@interface PreferencesAppController : UIApplication
+ (instancetype)sharedApplication;
- (void)generateURL;
@end
