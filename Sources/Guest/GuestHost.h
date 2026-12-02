//
//  GuestHost.h
//  KAGURA
//
//  Hosts a guest app (Sileo) that runs in the separate LiveProcess.appex extension process.
//  The host spawns the extension, then presents the guest's scene fullscreen in its own window.
//
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface KGGuestHost : NSObject

+ (instancetype)shared;

/// Main-thread APIs. Each dictionary has app, container, name, state (running/launching/stopped),
/// visible and optionally snapshot (UIImage captured from the remote guest surface only).
- (NSArray<NSDictionary *> *)sessions;
- (BOOL)launchTarget:(NSString *)target inWindowScene:(UIWindowScene *)scene error:(NSString *_Nullable *_Nullable)errorMessage;
/// Launch or resume the target and hand it a URL once its scene is ready. The URL
/// is delivered to the guest's UIApplication, not replayed by the host.
- (BOOL)launchTarget:(NSString *)target inWindowScene:(UIWindowScene *)scene pendingURL:(NSURL *_Nullable)url error:(NSString *_Nullable *_Nullable)errorMessage;
/// Deliver a URL to the currently hosted guest without restarting it.
- (BOOL)deliverURL:(NSURL *)url;
- (void)terminateTarget:(NSString *)target completion:(void (^)(BOOL success, NSString *_Nullable errorMessage))completion;
- (void)captureGuestSnapshot;
/// Called by the appex-side home strip through a Darwin notification. Hides the
/// hosted guest window without terminating the extension process.
- (void)returnHomeFromGuest;

/// YES while the guest extension process is alive.
@property (nonatomic, readonly) BOOL guestRunning;
/// YES while the guest's fullscreen window is on screen (not the home).
@property (nonatomic, readonly) BOOL guestVisible;
/// Host-side presenter above the visible guest scene; nil when home is shown.
@property (nonatomic, readonly, nullable) UIViewController *guestPresentationController;

/// Launch the guest, or bring its window back if it is already running. Returns NO (with an error
/// message) if the extension could not be spawned.
- (BOOL)launchOrResumeInWindowScene:(UIWindowScene *)windowScene error:(NSString *_Nullable *_Nullable)errorMessage;
/// Same as above, but converts NSExceptions raised inside the launch path into a
/// NO return + error message instead of aborting the host process.
- (BOOL)launchOrResumeSafeInWindowScene:(UIWindowScene *)windowScene error:(NSString *_Nullable *_Nullable)errorMessage;

/// Hide the guest window and return to the existing home, keeping the guest process alive.
- (void)returnHome;

/// Kill the guest process and tear down its scene.
- (void)terminateGuest;

@end

/// Loopback port the host uses to receive URL requests from guests (0 when the
/// listener could not start).
uint16_t KGHostURLBridgePort(void);

/// Launch the app named by KAGURA_GUEST_TARGET in the current scene, or switch to it.
BOOL KGGuestHostLaunchCurrentTarget(UIWindowScene *windowScene, NSString *_Nullable *_Nullable errorMessage);
void KGGuestHostReturnHome(void);

/// Opt-in (KAGURA_LAUNCH_TRACE=1) one-line launch trace in tmp/kagura-launch-trace.log.
void KGHostTrace(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

NS_ASSUME_NONNULL_END
