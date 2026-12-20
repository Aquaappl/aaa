// Escapist — showing a guest app's UI: a FrontBoard scene for the guest's process, hosted in a
// view of Escapist's window (the way LiveContainer's multitasking hosts its app extensions; the
// scene setup follows LiveContainer's AppSceneViewController, AGPL, used with permission of the
// project's owner for this private build).
#import "EKSceneViewController.h"
#import "UIKitPrivate+MultitaskSupport.h"
#import "../Kernel/EKLog.h"
#include <objc/message.h>

#define EKPriv(name) ((Class)objc_lookUpClass(#name))

NSNotificationName const EKSceneStatusBarDidChange = @"EKSceneStatusBarDidChange";

@implementation EKSceneViewController {
    NSTimer *_statusBarTimer;
    BOOL _statusBarLogged;
    _UISceneHostingController *_hosting;
    _UIScenePresenter *_presenter;
    UIView *_content;
    NSString *_sceneID;
    BOOL _invalidated;
    NSUInteger _pidRetries;
}

- (instancetype)initWithProcess:(EKProcess *)process
{
    if ((self = [super initWithNibName:nil bundle:nil])) {
        _process = process;
        _pid = process.realPid;
        _bundleID = process.bundleID ?: @"";
    }
    return self;
}

- (void)loadView
{
    UIView *v = [UIView new];
    v.backgroundColor = UIColor.blackColor;
    v.clipsToBounds = YES;
    self.view = v;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    [self setUpScene];
}

- (void)setUpScene
{
    if (_invalidated) return;
    // A second tap can bring the app forward before the first launch checks in.
    _pid = _process.realPid;
    if (_pid <= 0 && _pidRetries++ < 100) {
        __weak typeof(self) weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [weakSelf setUpScene];
        });
        return;
    }
    if (_pid <= 0) { EKLog(@"scene: %@ has no process", _bundleID); return; }
    RBSProcessPredicate *predicate = [EKPriv(RBSProcessPredicate) predicateMatchingIdentifier:@(_pid)];
    RBSProcessHandle *handle = [EKPriv(RBSProcessHandle) handleForPredicate:predicate error:nil];
    if (handle == nil) { EKLog(@"scene: no process handle for %d", _pid); return; }
    [[EKPriv(FBProcessManager) sharedInstance] registerProcessForAuditToken:handle.auditToken];

    UIApplicationSceneSpecification *spec = [EKPriv(UIApplicationSceneSpecification) specification];
    _UISceneHostingControllerAdvancedConfiguration *config = [[EKPriv(_UISceneHostingControllerAdvancedConfiguration) alloc] initWithProcessIdentity:handle.identity];
    config.sceneSpecification = spec;
    if (@available(iOS 27.0, *)) {} else {
        Class deferring = EKPriv(_UISceneHostingEventDeferringExtension);
        if (deferring && [config respondsToSelector:@selector(setAdditionalExtensions:)]) config.additionalExtensions = [NSOrderedSet orderedSetWithObject:deferring];
    }
    _hosting = [[EKPriv(_UISceneHostingController) alloc] initWithAdvancedConfiguration:config];
    if (_hosting == nil) { EKLog(@"scene: cannot create a hosting controller for %@", _bundleID); return; }
    _content = _hosting.sceneViewController.view;
    @try { _presenter = [_content valueForKey:@"_scenePresenter"]; } @catch (__unused NSException *e) { _presenter = nil; }
    _sceneID = _presenter.identifier;
    FBScene *scene = _presenter.scene;
    __weak EKSceneViewController *weakSelf = self;
    [scene configureParameters:^(FBSMutableSceneParameters *parameters) {
        [parameters updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
            [weakSelf applySettings:settings];
        }];
        [parameters updateClientSettingsWithBlock:^(UIMutableApplicationSceneClientSettings *client) {
            if ([client respondsToSelector:@selector(setInterfaceOrientation:)]) ((void (*)(id, SEL, NSInteger))objc_msgSend)(client, @selector(setInterfaceOrientation:), UIInterfaceOrientationPortrait);
        }];
    }];

    // keyboard focus (iOS 27 needs the deferring component set up by hand)
    @try {
        _UISceneEventDeferringHostComponent *deferring = _hosting._eventDeferringComponent;
        if (@available(iOS 27.0, *)) {
            if (deferring) {
                [deferring setValue:self forKey:@"_firstResponderTrackingSelectionPath"];
                deferring.grantBehavior = 2;
                deferring.selectionRequestBehavior = 2;
            }
        }
    } @catch (NSException *e) {
        EKLog(@"scene: deferring setup: %@", e.reason);
    }
    [self addChildViewController:_hosting.sceneViewController];
    _content.frame = self.view.bounds;
    _content.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:_content];
    [_hosting.sceneViewController didMoveToParentViewController:self];
    EKLog(@"scene: hosting %@ (pid %d)", _bundleID, _pid);
    if ([(id)scene respondsToSelector:@selector(addObserver:)]) ((void (*)(id, SEL, id))objc_msgSend)(scene, @selector(addObserver:), self);
    [self readStatusBar];
}

- (BOOL)hosted { return !_invalidated && _pid > 0 && _content.superview != nil; }

#pragma mark Status bar

// The app's requests reach the scene's client settings (UIApplicationSceneClientSettings: statusBarStyle,
// statusBarHidden). FrontBoard tells its observers; a timer while in front also reads them, in case
// this iOS names the observer methods differently.
- (void)scene:(id)scene didUpdateClientSettingsWithDiff:(id)diff oldClientSettings:(id)old transitionContext:(id)context { [self readStatusBar]; }
- (void)scene:(id)scene didUpdateClientSettings:(id)settings { [self readStatusBar]; }

- (void)readStatusBar
{
    if (!NSThread.isMainThread) { dispatch_async(dispatch_get_main_queue(), ^{ [self readStatusBar]; }); return; }
    id client = nil;
    @try {
        id scene = _presenter.scene;
        if ([scene respondsToSelector:NSSelectorFromString(@"clientSettings")]) client = ((id (*)(id, SEL))objc_msgSend)(scene, NSSelectorFromString(@"clientSettings"));
    } @catch (__unused NSException *e) {}
    if (client == nil) return;
    NSInteger style = 0;
    BOOL hidden = NO;
    SEL styleSel = NSSelectorFromString(@"statusBarStyle"), hiddenSel = NSSelectorFromString(@"statusBarHidden");
    if ([client respondsToSelector:styleSel]) style = ((NSInteger (*)(id, SEL))objc_msgSend)(client, styleSel);
    if ([client respondsToSelector:hiddenSel]) hidden = ((BOOL (*)(id, SEL))objc_msgSend)(client, hiddenSel);
    UIStatusBarStyle s = style == UIStatusBarStyleLightContent ? UIStatusBarStyleLightContent
                       : style == UIStatusBarStyleDarkContent ? UIStatusBarStyleDarkContent : UIStatusBarStyleDefault;
    if (!_statusBarLogged) {
        _statusBarLogged = YES;
        EKLog(@"scene: %@ status bar: style %ld, %@ (%@)", _bundleID, (long)style, hidden ? @"hidden" : @"shown", NSStringFromClass([client class]));
    }
    if (s == _appStatusBarStyle && hidden == _appStatusBarHidden) return;
    _appStatusBarStyle = s;
    _appStatusBarHidden = hidden;
    [NSNotificationCenter.defaultCenter postNotificationName:EKSceneStatusBarDidChange object:self];
}

- (void)applySettings:(UIMutableApplicationSceneSettings *)settings
{
    settings.canShowAlerts = YES;
    settings.displayConfiguration = UIScreen.mainScreen.displayConfiguration;
    settings.foreground = self.sceneForeground;
    [settings setLevel:1];
    settings.persistenceIdentifier = self.bundleID;
    [settings setStatusBarDisabled:YES];
    settings.interfaceOrientation = UIInterfaceOrientationPortrait;
    settings.deviceOrientation = UIDeviceOrientationPortrait;
    CGRect frame = self.view.bounds;
    if (CGRectIsEmpty(frame)) frame = UIScreen.mainScreen.bounds;
    frame.origin = CGPointZero;
    settings.frame = frame;
    UIEdgeInsets safe = self.view.window ? self.view.window.safeAreaInsets : UIEdgeInsetsMake(47, 0, 34, 0);
    safe.bottom = self.bottomInset;
    if (@available(iOS 19.0, *)) settings.safeAreaEdgeInsets = safe;
    settings.safeAreaInsetsPortrait = safe;
    settings.userInterfaceStyle = UITraitCollection.currentTraitCollection.userInterfaceStyle;
}

- (void)updateScene
{
    if (_presenter.scene == nil) return;
    __weak EKSceneViewController *weakSelf = self;
    [_presenter.scene updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
        [weakSelf applySettings:settings];
    }];
}

- (void)setSceneForeground:(BOOL)foreground
{
    if (_sceneForeground == foreground) return;
    _sceneForeground = foreground;
    [self updateScene];
    [_statusBarTimer invalidate];
    _statusBarTimer = nil;
    if (foreground) {
        __weak EKSceneViewController *weakSelf = self;
        _statusBarTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *t) { [weakSelf readStatusBar]; }];
        [self readStatusBar];
    }
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    _content.frame = self.view.bounds;
    static CGSize last;
    if (!CGSizeEqualToSize(last, self.view.bounds.size)) {
        last = self.view.bounds.size;
        [self updateScene];
    }
}

- (void)openURL:(NSString *)urlString
{
    NSURL *url = [NSURL URLWithString:urlString];
    if (url == nil || _presenter.scene == nil) return;
    [_presenter.scene updateSettingsWithTransitionBlock:^UIApplicationSceneTransitionContext *(id settings) {
        UIApplicationSceneTransitionContext *context = [EKPriv(UIApplicationSceneTransitionContext) new];
        context.payload = @{ UIApplicationLaunchOptionsURLKey: urlString };
        context.actions = [NSSet setWithObject:[[EKPriv(UIOpenURLAction) alloc] initWithURL:url]];
        return context;
    }];
}

- (UIView *)snapshot
{
    return [self.view snapshotViewAfterScreenUpdates:NO] ?: [UIView new];
}

- (void)invalidate
{
    if (_invalidated) return;
    _invalidated = YES;
    [_statusBarTimer invalidate];
    _statusBarTimer = nil;
    if (_sceneID) {
        id manager = [EKPriv(FBSceneManager) sharedInstance];
        if ([manager respondsToSelector:@selector(destroyScene:withTransitionContext:)])
            ((void (*)(id, SEL, id, id))objc_msgSend)(manager, @selector(destroyScene:withTransitionContext:), _sceneID, nil);
    }
    [_hosting invalidate];
    [_hosting.sceneViewController willMoveToParentViewController:nil];
    [_hosting.sceneViewController.view removeFromSuperview];
    [_hosting.sceneViewController removeFromParentViewController];
    _hosting = nil;
    _presenter = nil;
}

@end
