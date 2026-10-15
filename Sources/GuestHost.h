//
//  GuestHost.h
//  SBHost
//
//  Hosts a guest app (Sileo) that runs in the separate LiveProcess.appex extension process.
//  The host spawns the extension, then presents the guest's scene fullscreen in its own window.
//
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface SBHGuestHost : NSObject

+ (instancetype)shared;

/// YES while the guest extension process is alive.
@property (nonatomic, readonly) BOOL guestRunning;
/// YES while the guest's fullscreen window is on screen (not the home).
@property (nonatomic, readonly) BOOL guestVisible;

/// Launch the guest, or bring its window back if it is already running. Returns NO (with an error
/// message) if the extension could not be spawned.
- (BOOL)launchOrResumeInWindowScene:(UIWindowScene *)windowScene error:(NSString *_Nullable *_Nullable)errorMessage;

/// Hide the guest window and return to the existing home, keeping the guest process alive.
- (void)returnHome;

/// Kill the guest process and tear down its scene.
- (void)terminateGuest;

@end

NS_ASSUME_NONNULL_END
