// Escapist — the shell: Escapist's one window, standing in for iOS's own screen while Escapist
// is open. The guest SpringBoard's scene is the bottom layer and covers the whole screen, as iOS's
// home screen does; the app in front is above it and ends above a navigation bar along the bottom
// edge, which goes back a screen in the app in front (◀), goes home with the app left running (●)
// or shows the running apps (▢), as Android's three buttons do. Over the home screen the bar has no
// background of its own (the wallpaper shows through, and SpringBoard keeps its dock above it).
// Escapist's loader is shown like an app (it is one on the home screen).
#import "EKShellViewController.h"
#import "EKSceneViewController.h"
#import "EKSwitcherView.h"
#import "EKWallpaperEditorViewController.h"
#import "../Kernel/EKApps.h"
#import "Loader/EKLoaderViewController.h"
#import <PhotosUI/PhotosUI.h>
#import "../Kernel/EKKernel.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKPaths.h"
#import "../Kernel/EKSigner.h"
#import "../Install/EKInstaller.h"
#include "../../Shared/EKProtocol.h"
#include <signal.h>
#include <notify.h>
#import <objc/message.h>

static const CGFloat kNavBarHeight = EK_NAV_BAR_HEIGHT;

@interface EKShellViewController () <PHPickerViewControllerDelegate, EKSwitcherViewDelegate, UIGestureRecognizerDelegate>
@property (nonatomic, strong) UIView *homeLayer;
@property (nonatomic, strong) UIView *appLayer;
@property (nonatomic, strong) UIView *navBar;
@property (nonatomic, strong, nullable) EKSwitcherView *switcher;
@property (nonatomic, strong) NSMutableDictionary<NSString *, UIView *> *snapshots;   // the last look of apps not in front
@property (nonatomic, copy, nullable) NSString *switcherReturnTo;                      // the app the switcher was opened over
@property (nonatomic) BOOL skipFrontAnimation;
@property (nonatomic, strong) UILabel *homeMessage;
@property (nonatomic, strong, nullable) EKSceneViewController *home;
@property (nonatomic, strong) NSMutableDictionary<NSString *, UIViewController *> *apps;   // bundle id → scene / loader
@property (nonatomic, strong) NSMutableArray<NSString *> *recent;                           // most recent first
@property (nonatomic, copy, nullable) NSString *front;
@property (nonatomic, strong) EKLoaderViewController *loader;
@property (nonatomic) NSUInteger springBoardCrashes;
@property (nonatomic) BOOL startingHome;
@property (nonatomic) NSUInteger homeAttempt;
@property (nonatomic) NSTimeInterval homeStartedAt;
@property (nonatomic) BOOL respringing;
@property (nonatomic) BOOL homeStatusBarHidden;   // SpringBoard asks for it while editing, as iOS does
@end

@implementation EKShellViewController {
    NSUInteger _backAttempt;
    int _backToken;
    // SpringBoard's status bar (Sources/SpringBoard/SBStatusBar.m), shown above everything in place of iOS's
    NSMutableDictionary<NSString *, NSValue *> *_iconRects;
    BOOL _styleSheetVisible;
    UIPanGestureRecognizer *_homePan;
    NSUInteger _panToken, _transitionToken, _launchToken;
    NSString *_pendingApp;
    NSMutableSet<NSString *> *_iconLaunches;
    BOOL _panSwitched;
    CGFloat _pauseAnchor;
    UIView *_sbBar;
    CALayer *_sbBarHost;          // CALayerHost of SpringBoard's context
    BOOL _sbBarHosted;
    CGFloat _iosBarHeight;        // iOS's bar, measured while it was shown
    int _sbBarToken;
    uint64_t _sbBarState;
}

+ (instancetype)shared
{
    static EKShellViewController *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [EKShellViewController new]; });
    return s;
}

- (instancetype)initWithNibName:(NSString *)n bundle:(NSBundle *)b
{
    if ((self = [super initWithNibName:n bundle:b])) {
        _apps = [NSMutableDictionary dictionary];
        _recent = [NSMutableArray array];
        _snapshots = [NSMutableDictionary dictionary];
        __weak EKShellViewController *weakSelf = self;
        [NSNotificationCenter.defaultCenter addObserverForName:EKSceneStatusBarDidChange object:nil queue:NSOperationQueue.mainQueue
                                                    usingBlock:^(NSNotification *n) {
            EKShellViewController *s = weakSelf;
            if (s && n.object == s.frontScene) {
                [s updateStatusBarHost];
                [UIView animateWithDuration:0.2 animations:^{ [s setNeedsStatusBarAppearanceUpdate]; }];
            }
        }];
        notify_register_check(EK_NOTE_STATUSBAR, &_sbBarToken);
    }
    return self;
}

// The app in front decides, as on iOS (its scene's client settings); the home screen and the loader
// keep light text over the wallpaper / dark backgrounds.
- (nullable EKSceneViewController *)frontScene
{
    UIViewController *vc = self.front ? self.apps[self.front] : nil;
    return [vc isKindOfClass:EKSceneViewController.class] ? (EKSceneViewController *)vc : nil;
}
- (UIStatusBarStyle)preferredStatusBarStyle
{
    EKSceneViewController *s = self.frontScene;
    return s ? s.appStatusBarStyle : UIStatusBarStyleLightContent;
}
- (BOOL)prefersStatusBarHidden
{
    if (_sbBarHosted) return YES;   // SpringBoard's own bar is shown instead
    if (self.front == nil) return self.homeStatusBarHidden;
    return self.frontScene.appStatusBarHidden;
}
- (UIStatusBarAnimation)preferredStatusBarUpdateAnimation { return UIStatusBarAnimationFade; }
- (BOOL)prefersHomeIndicatorAutoHidden { return YES; }
- (UIRectEdge)preferredScreenEdgesDeferringSystemGestures { return UIRectEdgeBottom; }

#pragma mark Views

- (void)loadView
{
    UIView *root = [UIView new];
    root.backgroundColor = UIColor.blackColor;
    self.view = root;
    _homeLayer = [UIView new];
    _homeLayer.backgroundColor = [UIColor colorWithRed:0.06 green:0.06 blue:0.09 alpha:1];
    [root addSubview:_homeLayer];
    _homeMessage = [UILabel new];
    _homeMessage.textColor = [UIColor colorWithWhite:1 alpha:0.6];
    _homeMessage.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    _homeMessage.numberOfLines = 0;
    _homeMessage.textAlignment = NSTextAlignmentCenter;
    _homeMessage.text = @"Starting…";
    [_homeLayer addSubview:_homeMessage];
    _appLayer = [UIView new];
    _appLayer.backgroundColor = UIColor.clearColor;
    _appLayer.hidden = YES;
    [root addSubview:_appLayer];
    _navBar = [self makeNavBar];
    [root addSubview:_navBar];
    _sbBar = [UIView new];
    _sbBar.userInteractionEnabled = NO;   // touches go to what is under it, as under iOS's bar
    _sbBar.hidden = YES;
    _sbBarHost = [NSClassFromString(@"CALayerHost") layer];
    if (_sbBarHost) [_sbBar.layer addSublayer:_sbBarHost];
    [root addSubview:_sbBar];
    _loader = [EKLoaderViewController new];
    _iconRects = [NSMutableDictionary dictionary];
    _homePan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(homePan:)];
    _homePan.maximumNumberOfTouches = 1;
    _homePan.delegate = self;
    [root addGestureRecognizer:_homePan];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(homeOptionsChanged:) name:@"EKHomeOptionsChanged" object:nil];
}

- (UIButton *)navButton:(NSString *)symbol action:(SEL)action label:(NSString *)label
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:19 weight:UIImageSymbolWeightSemibold];
    [b setImage:[UIImage systemImageNamed:symbol withConfiguration:cfg] forState:UIControlStateNormal];
    b.tintColor = UIColor.whiteColor;
    // readable on a light wallpaper too, when the bar has no background over the home screen
    b.layer.shadowColor = UIColor.blackColor.CGColor;
    b.layer.shadowOpacity = 0.35;
    b.layer.shadowRadius = 3;
    b.layer.shadowOffset = CGSizeZero;
    b.accessibilityLabel = label;
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (UIView *)makeNavBar
{
    UIView *bar = [UIView new];
    bar.backgroundColor = UIColor.blackColor;
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self navButton:@"arrowtriangle.backward.fill" action:@selector(backTapped) label:@"Back"],
        [self navButton:@"circle.fill" action:@selector(homeTapped) label:@"Home"],
        [self navButton:@"square" action:@selector(switcherTapped) label:@"Switcher"],
    ]];
    stack.axis = UILayoutConstraintAxisHorizontal;
    stack.distribution = UIStackViewDistributionFillEqually;
    stack.tag = 1;
    [bar addSubview:stack];
    return bar;
}

/// Black under an app or the switcher; nothing over the home screen, whose wallpaper goes on under
/// the bar (SpringBoard's dock ends above it).
- (BOOL)gestureOnly
{
    // The loader always retains a way back, including when no home could be started.
    return self.home && ![self.front isEqual:@EK_LOADER_BUNDLE_ID] &&
        [NSUserDefaults.standardUserDefaults boolForKey:@"EKGestureOnly"];
}

- (void)homeOptionsChanged:(NSNotification *)note
{
    [self setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
    [self.view setNeedsLayout];
}

- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)gesture
{
    if (gesture != _homePan) return YES;
    if (_styleSheetVisible && !self.front && !_switcher) return NO;
    CGPoint v = [_homePan velocityInView:self.view];
    CGPoint p = [_homePan locationInView:self.view];
    p.y -= [_homePan translationInView:self.view].y;
    CGFloat zone = MAX(self.view.safeAreaInsets.bottom + 12, kNavBarHeight);
    return !self.presentedViewController && p.y >= self.view.bounds.size.height - zone && v.y < -fabs(v.x);
}

- (void)homePan:(UIPanGestureRecognizer *)pan
{
    CGFloat travel = -[pan translationInView:self.view].y;
    CGFloat velocity = -[pan velocityInView:self.view].y;
    if (pan.state == UIGestureRecognizerStateBegan) { _panSwitched = NO; _pauseAnchor = 0; }
    if (_panSwitched) return;
    if (pan.state == UIGestureRecognizerStateChanged || pan.state == UIGestureRecognizerStateBegan) {
        if (travel < 45 || _switcher) { ++_panToken; _pauseAnchor = 0; return; }
        if (fabs(travel - _pauseAnchor) <= 12) return;
        _pauseAnchor = travel;
        NSUInteger token = ++_panToken;
        CGFloat position = travel;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 220*NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            if (token != self->_panToken || (pan.state != UIGestureRecognizerStateChanged && pan.state != UIGestureRecognizerStateBegan) ||
                fabs(position + [pan translationInView:self.view].y) > 12 || self.presentedViewController) return;
            self->_panSwitched = YES;
            [self showSwitcher];
        });
        return;
    }
    ++_panToken;
    if (pan.state == UIGestureRecognizerStateEnded && (travel > 56 || (travel > 20 && velocity > 550))) [self homeTapped];
}

- (CGAffineTransform)transformForIcon:(NSString *)bid
{
    CGRect r = bid ? [_iconRects[bid] CGRectValue] : CGRectZero;
    CGRect b = self.appLayer.bounds;
    if (UIAccessibilityIsReduceMotionEnabled()) return CGAffineTransformIdentity;
    if (CGRectIsEmpty(r) || CGRectIsEmpty(b) || !CGRectContainsRect(self.view.bounds, r)) return CGAffineTransformMakeScale(0.85,0.85);
    // Match the icon's centre and width, preserving the scene's aspect ratio.
    CGFloat scale = r.size.width / b.size.width;
    return CGAffineTransformMake(scale,0,0,scale,CGRectGetMidX(r)-CGRectGetMidX(b),CGRectGetMidY(r)-CGRectGetMidY(b));
}

- (void)updateNavBarBackground
{
    BOOL overHome = self.front == nil && _switcher == nil && self.home != nil;
    BOOL hidden = self.gestureOnly || (overHome && _styleSheetVisible);
    if (_navBar.hidden != hidden) {
        _navBar.hidden = hidden;
        [self setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
        [self.view setNeedsLayout];
    }
    _navBar.backgroundColor = overHome ? UIColor.clearColor : UIColor.blackColor;
    [self updateStatusBarHost];
}

#pragma mark SpringBoard's status bar

/// iOS's bar's height, kept from while it was shown (it is 0 while hidden).
- (CGFloat)statusBarHeight
{
    CGFloat h = self.view.window.windowScene.statusBarManager.statusBarFrame.size.height;
    if (h > 0 && !_sbBarHosted) _iosBarHeight = h;
    if (_iosBarHeight > 0) return _iosBarHeight;
    return MAX(self.view.safeAreaInsets.top, 20);
}

/// Shows or hides SpringBoard's bar and tells SpringBoard the colour the app in front asks for.
- (void)updateStatusBarHost
{
    if (_sbBar == nil) return;
    CGFloat h = [self statusBarHeight];
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    _sbBar.frame = CGRectMake(0, 0, self.view.bounds.size.width, h);
    _sbBarHost.frame = _sbBar.bounds;
    [CATransaction commit];
    [self.view bringSubviewToFront:_sbBar];
    BOOL hidden;
    uint64_t style = EK_SB_STATE_LIGHT_TEXT;   // the home screen, the loader, the switcher: light text
    EKSceneViewController *scene = self.frontScene;
    if (self.front == nil) hidden = self.homeStatusBarHidden;
    else if (scene == nil) hidden = NO;
    else {
        hidden = scene.appStatusBarHidden;
        UIStatusBarStyle st = scene.appStatusBarStyle;
        BOOL darkMode = self.traitCollection.userInterfaceStyle == UIUserInterfaceStyleDark;
        if (st == UIStatusBarStyleDarkContent || (st == UIStatusBarStyleDefault && !darkMode)) style = EK_SB_STATE_DARK_TEXT;
    }
    BOOL show = _sbBarHosted && !hidden;
    CGFloat alpha = show ? 1 : 0;
    if (show) _sbBar.hidden = NO;
    if (_sbBar.alpha != alpha) {
        [UIView animateWithDuration:0.2 animations:^{ self->_sbBar.alpha = alpha; }
                         completion:^(BOOL done) { if (self->_sbBar.alpha == 0) self->_sbBar.hidden = YES; }];
    } else if (!show) {
        _sbBar.hidden = YES;
    }
    uint64_t state = style | ((uint64_t)llround(h * 4) & 0xffff) << EK_SB_STATE_HEIGHT_SHIFT;
    if (state != _sbBarState && _sbBarToken) {
        _sbBarState = state;
        notify_set_state(_sbBarToken, state);
        notify_post(EK_NOTE_STATUSBAR);
    }
}

- (void)traitCollectionDidChange:(UITraitCollection *)previous
{
    [super traitCollectionDidChange:previous];
    [self updateStatusBarHost];   // an app's default style follows light / dark
}

- (void)setStatusBarContext:(uint32_t)contextID
{
    [self statusBarHeight];   // measure iOS's bar before it goes
    _sbBarState = 0;          // SpringBoard is new: tell it again
    ((void (*)(id, SEL, uint32_t))objc_msgSend)(_sbBarHost, NSSelectorFromString(@"setContextId:"), contextID);
    _sbBarHosted = contextID != 0 && _sbBarHost != nil;
    EKLog(@"status bar: %@", _sbBarHosted ? [NSString stringWithFormat:@"SpringBoard's (context %u) in place of iOS's", contextID]
                                          : @"iOS's");
    _sbBar.alpha = 0;
    _sbBar.hidden = YES;
    [self updateStatusBarHost];
    [self setNeedsStatusBarAppearanceUpdate];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    CGFloat bottom = self.gestureOnly ? 0 : kNavBarHeight;
    _navBar.frame = CGRectMake(0, b.size.height - kNavBarHeight, b.size.width, kNavBarHeight);
    [_navBar viewWithTag:1].frame = _navBar.bounds;
    CGRect content = CGRectMake(0, 0, b.size.width, b.size.height - bottom);
    _homeLayer.frame = b;   // the home screen goes under the bar, as on iOS (see the top)
    _appLayer.bounds = content;
    _appLayer.center = CGPointMake(CGRectGetMidX(content), CGRectGetMidY(content));
    for (UIViewController *vc in self.apps.allValues)
        if ([vc isKindOfClass:EKSceneViewController.class])
            ((EKSceneViewController *)vc).bottomInset = self.gestureOnly ? self.view.safeAreaInsets.bottom : 0;
    _homeMessage.frame = CGRectInset(content, 30, 0);
    for (UIView *v in _homeLayer.subviews) if (v != _homeMessage) v.frame = _homeLayer.bounds;
    [self updateNavBarBackground];
    for (UIView *v in _appLayer.subviews) v.frame = _appLayer.bounds;
    _switcher.frame = content;
}

#pragma mark Start

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    static dispatch_once_t once;
    dispatch_once(&once, ^{ [self start]; });
}

- (void)start
{
    EKKernel *k = EKKernel.shared;
    __weak EKShellViewController *weakSelf = self;
    k.appLaunchHandler = ^(EKProcess *p) { [weakSelf processLaunched:p]; };
    k.appExitHandler = ^(EKProcess *p) { [weakSelf processExited:p]; };
    k.shellActionHandler = ^(NSString *action, NSDictionary *req) { [weakSelf shellAction:action request:req]; };
    [self startHome];
    if (!EKSigner.shared.hasCertificate || !EKInstaller.isInstalled) [self showLoader];
}

- (void)startHome
{
    if (self.home || self.startingHome) return;
    NSUInteger attempt = ++self.homeAttempt;
    self.homeStatusBarHidden = NO;   // a SpringBoard that died while editing does not get it back
    [self setNeedsStatusBarAppearanceUpdate];
    if (!EKSigner.shared.hasCertificate) {
        _homeMessage.text = @"Import a signing certificate to start.";
        return;
    }
    self.startingHome = YES;
    _homeMessage.text = @"Starting SpringBoard…";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL ok = [EKInstaller ensureSpringBoard];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (attempt != self.homeAttempt || self.home) return;
            if (!ok) {
                self.startingHome = NO;
                self.homeMessage.text = @"SpringBoard installation failed. See Logs.";
                [self showLoader];
                return;
            }
            [EKKernel.shared openApplication:@EK_SPRINGBOARD_ID url:nil failure:^(int error) {
                if (attempt != self.homeAttempt || self.home) return;
                self.startingHome = NO;
                self.homeMessage.text = [NSString stringWithFormat:@"SpringBoard launch failed (%d). See Logs.", error];
                [self showLoader];
            }];
        });
    });
}

- (void)certificateChanged
{
    [self.loader refresh];
    [self startHome];
}

#pragma mark Processes

- (void)cancelOpening
{
    ++_launchToken;
    UIViewController *waiting = _pendingApp ? self.apps[_pendingApp] : nil;
    if ([waiting isKindOfClass:EKSceneViewController.class] && ![_pendingApp isEqual:self.front])
        ((EKSceneViewController *)waiting).sceneForeground = NO;
    _pendingApp = nil;
}

- (void)awaitWindow:(EKSceneViewController *)vc token:(NSUInteger)token deadline:(NSTimeInterval)deadline
{
    if (token != _launchToken || self.apps[vc.bundleID] != vc || vc.process.state == EKProcZombie) return;
    BOOL expired = NSProcessInfo.processInfo.systemUptime >= deadline;
    if (vc.hosted && vc.process.firstWindowReady) {
        EKLog(@"launch: %@ pid=%d first window ready", vc.bundleID, vc.process.pid);
        _pendingApp = nil;
        [self bringToFront:vc.bundleID];
        return;
    }
    if (expired) {
        EKLog(@"launch: %@ timeout hosted=%d ready=%d, staying on current screen", vc.bundleID, vc.hosted, vc.process.firstWindowReady);
        [self cancelOpening];
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 32*NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        [self awaitWindow:vc token:token deadline:deadline];
    });
}

- (void)processLaunched:(EKProcess *)p
{
    if ([p.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) {
        if (self.home && self.home.process == p) return;
        if (_sbBarHosted) [self setStatusBarContext:0];   // iOS's bar until the new SpringBoard has one
        [self.home invalidate];
        [self.home.view removeFromSuperview];
        [self.home removeFromParentViewController];
        EKSceneViewController *vc = [[EKSceneViewController alloc] initWithProcess:p];
        vc.bottomInset = 0;
        vc.sceneForeground = YES;
        [self addChildViewController:vc];
        vc.view.frame = _homeLayer.bounds;
        [_homeLayer addSubview:vc.view];
        [vc didMoveToParentViewController:self];
        [_iconRects removeAllObjects];
        self.home = vc;
        self.startingHome = NO;
        self.homeStartedAt = NSProcessInfo.processInfo.systemUptime;
        _homeMessage.hidden = YES;
        self.respringing = NO;
        [self updateNavBarBackground];
        return;
    }
    if (p.bundleID == nil) return;
    BOOL superseded = [_iconLaunches containsObject:p.bundleID] && ![_pendingApp isEqual:p.bundleID];
    [_iconLaunches removeObject:p.bundleID];
    EKSceneViewController *vc = (EKSceneViewController *)self.apps[p.bundleID];
    if (![vc isKindOfClass:EKSceneViewController.class] || vc.process != p) {
        if (vc) [self removeApp:p.bundleID];
        vc = [[EKSceneViewController alloc] initWithProcess:p];
        self.apps[p.bundleID] = vc;
        vc.sceneForeground = !superseded;
        [self addChildViewController:vc];
        vc.view.hidden = YES;
        vc.view.frame = _appLayer.bounds;
        [_appLayer addSubview:vc.view];
        [vc didMoveToParentViewController:self];
    }
    if (superseded) return;
    if (![_pendingApp isEqual:p.bundleID]) [self cancelOpening];
    _pendingApp = p.bundleID;
    vc.sceneForeground = YES;
    [self awaitWindow:vc token:++_launchToken deadline:NSProcessInfo.processInfo.systemUptime + 12];
}

- (void)processExited:(EKProcess *)p
{
    if ([p.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) {
        if (self.home.process != p) return;
        if (_sbBarHosted) [self setStatusBarContext:0];
        [self.home invalidate];
        [self.home.view removeFromSuperview];
        [self.home removeFromParentViewController];
        _styleSheetVisible = NO;
        self.home = nil;
        _homeMessage.hidden = NO;
        [self updateNavBarBackground];
        if (self.respringing) {
            self.respringing = NO;
            _homeMessage.text = @"Respring…";
            [self startHome];
            return;
        }
        // A stable session breaks the crash loop, even if it eventually exits.
        if (NSProcessInfo.processInfo.systemUptime - self.homeStartedAt >= 60) self.springBoardCrashes = 0;
        self.springBoardCrashes += 1;
        if (self.springBoardCrashes >= 3) {
            _homeMessage.text = @"The SpringBoard keeps stopping. Open Logs from the loader.";
            [self showLoader];
            return;
        }
        _homeMessage.text = @"SpringBoard stopped; starting it again…";
        NSUInteger attempt = self.homeAttempt;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            if (attempt == self.homeAttempt) [self startHome];
        });
        return;
    }
    EKSceneViewController *vc = (EKSceneViewController *)self.apps[p.bundleID];
    if ([vc isKindOfClass:EKSceneViewController.class] && vc.process == p) {
        if ([_pendingApp isEqual:p.bundleID]) [self cancelOpening];
        [self removeApp:p.bundleID];
    }
}

- (void)removeApp:(NSString *)bundleID
{
    UIViewController *vc = self.apps[bundleID];
    if (vc == nil) return;
    if ([vc isKindOfClass:EKSceneViewController.class]) [(EKSceneViewController *)vc invalidate];
    [vc willMoveToParentViewController:nil];
    [vc.view removeFromSuperview];
    [vc removeFromParentViewController];
    [self.apps removeObjectForKey:bundleID];
    [self.recent removeObject:bundleID];
    [self.snapshots removeObjectForKey:bundleID];
    if ([self.switcherReturnTo isEqualToString:bundleID]) self.switcherReturnTo = nil;
    [_switcher removeItem:bundleID];
    if ([self.front isEqualToString:bundleID]) {
        self.front = nil;
        [self showHomeAnimated:YES];
    }
}

- (void)bringToFront:(NSString *)bundleID
{
    UIViewController *vc = self.apps[bundleID];
    if (vc == nil) return;
    [self cancelOpening];
    [self hideSwitcher];
    if (self.front && ![self.front isEqualToString:bundleID]) [self keepSnapshotOf:self.front];
    for (NSString *other in self.apps) {
        if ([other isEqualToString:bundleID]) continue;
        UIViewController *o = self.apps[other];
        o.view.hidden = YES;
        if ([o isKindOfClass:EKSceneViewController.class]) ((EKSceneViewController *)o).sceneForeground = NO;
    }
    vc.view.hidden = NO;
    [_appLayer bringSubviewToFront:vc.view];
    if ([vc isKindOfClass:EKSceneViewController.class]) ((EKSceneViewController *)vc).sceneForeground = YES;
    [self.recent removeObject:bundleID];
    [self.recent insertObject:bundleID atIndex:0];
    self.front = bundleID;
    [self setNeedsStatusBarAppearanceUpdate];
    [self updateNavBarBackground];
    ++_transitionToken;
    BOOL wasHidden = _appLayer.hidden || _appLayer.alpha == 0;
    _appLayer.hidden = NO;
    if (self.skipFrontAnimation) {
        // the switcher's card has already grown into the app
        self.skipFrontAnimation = NO;
        _appLayer.transform = CGAffineTransformIdentity;
        _appLayer.alpha = 1;
    } else if (wasHidden) {
        _appLayer.transform = [self transformForIcon:bundleID];
        _appLayer.alpha = 0;
        [UIView animateWithDuration:UIAccessibilityIsReduceMotionEnabled() ? 0.15 : 0.4 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:0 options:UIViewAnimationOptionBeginFromCurrentState animations:^{
            self.appLayer.transform = CGAffineTransformIdentity;
            self.appLayer.alpha = 1;
        } completion:nil];
    }
}

- (void)showHomeAnimated:(BOOL)animated
{
    [self cancelOpening];
    [self hideSwitcher];
    NSString *front = self.front;
    if (animated && front.length && !_appLayer.hidden) notify_post([@EK_NOTE_HOME_ZOOM stringByAppendingString:front].UTF8String);
    if (front) [self keepSnapshotOf:front];
    UIViewController *vc = front ? self.apps[front] : nil;
    if ([vc isKindOfClass:EKSceneViewController.class]) ((EKSceneViewController *)vc).sceneForeground = NO;
    self.front = nil;
    [self setNeedsStatusBarAppearanceUpdate];
    [self updateNavBarBackground];
    NSUInteger token = ++_transitionToken;
    if (!animated || _appLayer.hidden) {
        _appLayer.hidden = YES;
        _appLayer.transform = CGAffineTransformIdentity;
        _appLayer.alpha = 1;
        return;
    }
    [UIView animateWithDuration:UIAccessibilityIsReduceMotionEnabled() ? 0.15 : 0.34 delay:0
        usingSpringWithDamping:0.94 initialSpringVelocity:0 options:UIViewAnimationOptionBeginFromCurrentState animations:^{
        self.appLayer.transform = [self transformForIcon:front];
        self.appLayer.alpha = 0;
    } completion:^(BOOL f) {
        if (token != self->_transitionToken) return;
        self.appLayer.hidden = YES;
        self.appLayer.transform = CGAffineTransformIdentity;
        self.appLayer.alpha = 1;
    }];
}

#pragma mark Loader

- (void)showLoader
{
    NSString *bid = @EK_LOADER_BUNDLE_ID;
    if (self.apps[bid] == nil) {
        self.apps[bid] = self.loader;
        [self addChildViewController:self.loader];
        self.loader.view.frame = _appLayer.bounds;
        [_appLayer addSubview:self.loader.view];
        [self.loader didMoveToParentViewController:self];
    }
    [self.loader refresh];
    [self bringToFront:bid];
}

#pragma mark Navigation bar

// ◀: the app in front goes back a screen (it is asked; EKAppSupport answers when it did). With
// nothing to go back from, or no answer, it goes to the background and the home screen shows.
- (void)backTapped
{
    [self cancelOpening];
    if (_switcher) { [self leaveSwitcherBack]; return; }
    NSString *front = self.front;
    if (front == nil) return;
    if ([front isEqualToString:@EK_LOADER_BUNDLE_ID]) {
        [self showHomeAnimated:YES];
        return;
    }
    NSUInteger attempt = ++_backAttempt;
    NSString *handled = [@EK_NOTE_BACK_HANDLED stringByAppendingString:front];
    if (_backToken) notify_cancel(_backToken);
    _backToken = 0;
    __weak EKShellViewController *weakSelf = self;
    int token = 0;
    if (notify_register_dispatch(handled.UTF8String, &token, dispatch_get_main_queue(), ^(int t) {
            EKShellViewController *s = weakSelf;
            if (s && attempt == s->_backAttempt) s->_backAttempt++; // answered: no going home
        }) == NOTIFY_STATUS_OK)
        _backToken = token;
    notify_post([@EK_NOTE_BACK stringByAppendingString:front].UTF8String);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        EKShellViewController *s = weakSelf;
        if (!s || attempt != s->_backAttempt) return;
        if ([s.front isEqualToString:front]) [s showHomeAnimated:YES];
    });
}

// ●: home; the app keeps running in the background.
- (void)homeTapped
{
    [self cancelOpening];
    if (_switcher) [self hideSwitcher];
    if (self.front) [self showHomeAnimated:YES];
}

- (void)closeApp:(NSString *)bundleID
{
    if ([bundleID isEqualToString:@EK_LOADER_BUNDLE_ID]) {
        [self removeApp:bundleID];
        return;
    }
    EKSceneViewController *vc = (EKSceneViewController *)self.apps[bundleID];
    if (![vc isKindOfClass:EKSceneViewController.class]) return;
    pid_t pid = vc.process.pid;
    [EKKernel.shared kill:pid signal:SIGTERM];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (self.apps[bundleID] == vc) [EKKernel.shared kill:pid signal:SIGKILL];
    });
    if ([self.front isEqualToString:bundleID]) [self showHomeAnimated:YES];
}

- (void)switcherTapped
{
    if (_switcher) { [self leaveSwitcherBack]; return; }
    [self showSwitcher];
}

/// The app's screen as it is now, kept for its card in the switcher (an app that is not in front is
/// hidden, and a hidden view gives no picture).
- (void)keepSnapshotOf:(NSString *)bundleID
{
    UIViewController *vc = self.apps[bundleID];
    if (vc == nil || vc.view.hidden || _appLayer.hidden) return;
    UIView *snap = [vc isKindOfClass:EKSceneViewController.class] ? [(EKSceneViewController *)vc snapshot] : [vc.view snapshotViewAfterScreenUpdates:NO];
    if (snap) self.snapshots[bundleID] = snap;
}

/// The app's own icon, from its bundle (Escapist's for the loader).
static UIImage *EKAppIcon(NSString *bundleID)
{
    NSBundle *bundle = nil;
    if ([bundleID isEqualToString:@EK_LOADER_BUNDLE_ID]) bundle = NSBundle.mainBundle;
    else {
        EKApp *app = [EKApps.shared appWithID:bundleID];
        if (app.path) bundle = [NSBundle bundleWithPath:app.path];
    }
    if (bundle == nil) return nil;
    NSDictionary *info = bundle.infoDictionary;
    NSDictionary *primary = info[@"CFBundleIcons"][@"CFBundlePrimaryIcon"];
    NSMutableArray *names = [NSMutableArray array];
    if ([primary isKindOfClass:NSDictionary.class]) {
        if ([primary[@"CFBundleIconName"] isKindOfClass:NSString.class]) [names addObject:primary[@"CFBundleIconName"]];
        for (id n in [primary[@"CFBundleIconFiles"] reverseObjectEnumerator]) if ([n isKindOfClass:NSString.class]) [names addObject:n];
    }
    for (id n in [info[@"CFBundleIconFiles"] reverseObjectEnumerator]) if ([n isKindOfClass:NSString.class]) [names addObject:n];
    [names addObjectsFromArray:@[ @"AppIcon60x60", @"AppIcon", @"Icon" ]];
    for (NSString *n in names) {
        // UIKit can throw on an app's asset catalog ("Need an imageRef", e.g. an Icon Composer icon);
        // here that would take Escapist itself down, with every guest
        UIImage *i = nil;
        @try { i = [UIImage imageNamed:n inBundle:bundle compatibleWithTraitCollection:nil]; }
        @catch (NSException *e) { EKLog(@"switcher: icon %@ of %@ could not be read (%@)", n, bundleID, e.reason); break; }
        if (i) return i;
    }
    return nil;
}

- (void)showSwitcher
{
    [self cancelOpening];
    if (_switcher) return;
    NSString *front = self.front;
    if (front) [self keepSnapshotOf:front];
    NSMutableArray<EKSwitcherItem *> *items = [NSMutableArray array];
    for (NSString *bid in self.recent) {
        UIViewController *vc = self.apps[bid];
        if (vc == nil) continue;
        EKSwitcherItem *item = [EKSwitcherItem new];
        item.bundleID = bid;
        if ([bid isEqualToString:@EK_LOADER_BUNDLE_ID]) item.title = @"Escapist";
        else item.title = [EKApps.shared appWithID:bid].name ?: ([vc isKindOfClass:EKSceneViewController.class] ? ((EKSceneViewController *)vc).process.name : bid);
        item.icon = EKAppIcon(bid);
        item.snapshot = self.snapshots[bid];
        [items addObject:item];
    }
    // in the switcher no app is in front (as on iOS); ◀ goes back to the one it was opened over
    self.switcherReturnTo = front;
    if (front) {
        UIViewController *vc = self.apps[front];
        if ([vc isKindOfClass:EKSceneViewController.class]) ((EKSceneViewController *)vc).sceneForeground = NO;
        self.front = nil;
        _appLayer.hidden = YES;
        _appLayer.transform = CGAffineTransformIdentity;
        _appLayer.alpha = 1;
    }
    CGRect content = CGRectMake(0, 0, self.view.bounds.size.width, self.view.bounds.size.height - (self.gestureOnly ? 0 : kNavBarHeight));
    EKSwitcherView *sw = [[EKSwitcherView alloc] initWithFrame:content appSize:content.size items:items];
    sw.delegate = self;
    [self.view insertSubview:sw belowSubview:_navBar];
    _switcher = sw;
    [self setNeedsStatusBarAppearanceUpdate];
    [self updateNavBarBackground];
    if (items.count == 0) {
        UILabel *l = [[UILabel alloc] initWithFrame:sw.bounds];
        l.text = @"No apps open";
        l.textColor = [UIColor colorWithWhite:1 alpha:0.7];
        l.textAlignment = NSTextAlignmentCenter;
        l.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [sw addSubview:l];
    }
    [sw presentFromApp:front != nil];
}

- (void)hideSwitcher
{
    EKSwitcherView *sw = _switcher;
    if (sw == nil) return;
    _switcher = nil;
    self.switcherReturnTo = nil;
    [self updateNavBarBackground];
    [sw dismissWithCompletion:nil];
}

/// ◀ or ▢ in the switcher: back to the app it was opened over, or home.
- (void)leaveSwitcherBack
{
    NSString *back = self.switcherReturnTo;
    if (back && self.apps[back]) [self bringToFront:back];
    else [self showHomeAnimated:YES];
}

- (void)switcher:(EKSwitcherView *)switcher openApp:(NSString *)bundleID
{
    if (_switcher == switcher) _switcher = nil;
    self.switcherReturnTo = nil;
    self.skipFrontAnimation = YES;
    [self bringToFront:bundleID];
    self.skipFrontAnimation = NO;
}

- (void)switcher:(EKSwitcherView *)switcher closeApp:(NSString *)bundleID
{
    [self.snapshots removeObjectForKey:bundleID];
    if ([self.switcherReturnTo isEqualToString:bundleID]) self.switcherReturnTo = nil;
    [self closeApp:bundleID];
}

- (void)switcherWantsDismiss:(EKSwitcherView *)switcher
{
    [self showHomeAnimated:YES];
}

#pragma mark Kernel requests

- (void)shellAction:(NSString *)action request:(NSDictionary *)request
{
    if ([action isEqualToString:@"origin"] && [request[@"caller"] isEqual:@EK_SPRINGBOARD_ID]) {
        NSString *bid = request[@"app"];
        if (!bid.length) return;
        if (![bid isEqual:@EK_LOADER_BUNDLE_ID]) {
            if (![_pendingApp isEqual:bid]) [self cancelOpening];
            _pendingApp = bid;
            if (!_iconLaunches) _iconLaunches = [NSMutableSet set];
            [_iconLaunches addObject:bid];
        }
        CGRect r = CGRectFromString(request[@"rect"] ?: @"");
        if (!CGRectIsEmpty(r) && CGRectContainsRect(self.view.bounds, r)) _iconRects[bid] = [NSValue valueWithCGRect:r];
        else [_iconRects removeObjectForKey:bid];
    }
    else if ([action isEqualToString:@"style-sheet"] && [request[@"caller"] isEqual:@EK_SPRINGBOARD_ID]) {
        _styleSheetVisible = [request[@"visible"] boolValue];
        [self updateNavBarBackground];
    }
    else if ([action isEqualToString:@"loader"]) [self showLoader];
    else if ([action isEqualToString:@"home"]) [self showHomeAnimated:YES];
    else if ([action isEqualToString:@"switcher"]) [self showSwitcher];
    else if ([action isEqualToString:@"respring"]) [self respring];
    else if ([action isEqualToString:@"wallpaper"]) [self pickWallpaper];
    else if ([action isEqualToString:@"statusbar"]) {
        self.homeStatusBarHidden = [request[@"hidden"] boolValue];
        [self updateStatusBarHost];
        [UIView animateWithDuration:0.25 animations:^{ [self setNeedsStatusBarAppearanceUpdate]; }];
    }
    else if ([action isEqualToString:@"statusbar-context"]) {
        if (![request[@"caller"] isEqual:@EK_SPRINGBOARD_ID]) return;
        [self setStatusBarContext:[request[@"id"] unsignedIntValue]];
    }
}

#pragma mark Wallpaper

- (void)pickWallpaper
{
    if (self.presentedViewController) return;
    PHPickerConfiguration *cfg = [PHPickerConfiguration new];
    cfg.filter = [PHPickerFilter imagesFilter];
    cfg.selectionLimit = 1;
    PHPickerViewController *p = [[PHPickerViewController alloc] initWithConfiguration:cfg];
    p.delegate = self;
    [self presentViewController:p animated:YES completion:nil];
}

- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results
{
    NSItemProvider *item = results.firstObject.itemProvider;
    // Move and Scale comes once the picker is gone (the picture used to be cropped to the middle, with
    // no say in it)
    [picker dismissViewControllerAnimated:YES completion:^{
        if (![item canLoadObjectOfClass:UIImage.class]) return;
        [item loadObjectOfClass:UIImage.class completionHandler:^(id<NSItemProviderReading> obj, NSError *error) {
            UIImage *img = (UIImage *)obj;
            if (![img isKindOfClass:UIImage.class]) { EKLog(@"wallpaper: the picture could not be read: %@", error); return; }
            dispatch_async(dispatch_get_main_queue(), ^{ [self adjustWallpaper:img]; });
        }];
    }];
}

- (void)adjustWallpaper:(UIImage *)img
{
    EKWallpaperEditorViewController *editor = [[EKWallpaperEditorViewController alloc] initWithImage:img done:^(UIImage *wallpaper) {
        if (wallpaper == nil) { EKLog(@"wallpaper: cancelled"); return; }
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [self saveWallpaper:wallpaper]; });
    }];
    UIViewController *top = self;
    while (top.presentedViewController) top = top.presentedViewController;
    [top presentViewController:editor animated:YES completion:nil];
}

- (void)saveWallpaper:(UIImage *)img
{
    NSData *jpeg = UIImageJPEGRepresentation(img, 0.92);
    if (jpeg == nil) { EKLog(@"wallpaper: the picture could not be encoded"); return; }
    NSString *dir = [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile/Library/SpringBoard"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    BOOL ok = [jpeg writeToFile:[dir stringByAppendingPathComponent:@"Wallpaper.jpg"] atomically:YES];
    EKLog(@"wallpaper: %@ (%lu bytes)", ok ? @"saved" : @"NOT saved", (unsigned long)jpeg.length);
    // the SpringBoard reloads its wallpaper when told (no respring)
    if (ok) notify_post(EK_NOTE_WALLPAPER);
}

- (void)respring
{
    [self cancelOpening];
    EKProcess *sb = self.home.process;
    self.springBoardCrashes = 0;
    self.homeStatusBarHidden = NO;
    [self setNeedsStatusBarAppearanceUpdate];
    // as on iOS, where restarting SpringBoard ends the apps too: an app that asked for the respring
    // waits to be ended (LumenBoard's "Applying theme — Respringing…" stayed up after the respring)
    for (UIViewController *vc in self.apps.allValues) {
        if (![vc isKindOfClass:EKSceneViewController.class]) continue;   // the loader stays
        EKProcess *p = ((EKSceneViewController *)vc).process;
        if (p) [EKKernel.shared kill:p.pid signal:SIGKILL];
    }
    if (sb == nil) { [self startHome]; return; }
    self.respringing = YES;
    [EKKernel.shared kill:sb.pid signal:SIGKILL];
}

@end
