#import "KGBootloader.h"
#import "KGBootGate.h"
#import "KGRuntime.h"
#import "KGEnvironmentStore.h"
#import "KGIPAInstaller.h"
#import "KGExtension.h"
#import "KGCSigner.h"
#import "KGLogViewController.h"
#import "KGOnboardingController.h"
#import "KAGURA-Swift.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

static UIFont *KGBootFont(CGFloat size, BOOL light, UIFontTextStyle style) {
    UIFont *font = [UIFont fontWithName:light ? @"MontserratAlternates-Light" : @"MontserratAlternates-Regular" size:size];
    return [[UIFontMetrics metricsForTextStyle:style] scaledFontForFont:font ?: [UIFont systemFontOfSize:size weight:light ? UIFontWeightLight : UIFontWeightRegular]];
}

@interface KGBootloaderController () <UIDocumentPickerDelegate>
@property (nonatomic, copy) void (^continuation)(void);
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic) KGBootGate gate;
@property (nonatomic) CFTimeInterval lastTick;
@property (nonatomic) BOOL showingMenu;
@property (nonatomic) BOOL continued;
@property (nonatomic) BOOL pickingFirmware;
@property (nonatomic) BOOL pickingIPA;
@property (nonatomic, copy) NSString *pickingExtensionID;
@property (nonatomic) BOOL importing;
@end

@implementation KGBootloaderController
- (instancetype)initWithContinue:(void (^)(void))continuation {
    if ((self = [super initWithNibName:nil bundle:nil])) {
        _continuation = [continuation copy];
        self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
        NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
        [nc addObserver:self selector:@selector(resignActive) name:UIApplicationWillResignActiveNotification object:nil];
        [nc addObserver:self selector:@selector(becomeActive) name:UIApplicationDidBecomeActiveNotification object:nil];
    }
    return self;
}
- (BOOL)prefersStatusBarHidden { return YES; }
- (void)loadView {
    self.view = [[UIView alloc] init];
    self.view.backgroundColor = UIColor.blackColor;
    UIButton *logo = [UIButton buttonWithType:UIButtonTypeCustom];
    [logo setTitle:@"KAGURA" forState:UIControlStateNormal];
    [logo setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    logo.titleLabel.font = KGBootFont(38, YES, UIFontTextStyleLargeTitle);
    logo.titleLabel.adjustsFontForContentSizeCategory = YES;
    logo.titleLabel.adjustsFontSizeToFitWidth = YES;
    logo.titleLabel.minimumScaleFactor = 0.5;
    logo.accessibilityLabel = @"KAGURA";
    [logo addTarget:self action:@selector(pressLogo) forControlEvents:UIControlEventTouchDown];
    [logo addTarget:self action:@selector(releaseLogo) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel | UIControlEventTouchDragExit];
    logo.accessibilityCustomActions = @[[[UIAccessibilityCustomAction alloc] initWithName:@"Bootloader" target:self selector:@selector(accessibilityBootloader)]];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:logo];
    NSLayoutConstraint *preferredWidth = [logo.widthAnchor constraintEqualToConstant:440];
    preferredWidth.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        [logo.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [logo.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        preferredWidth,
        [logo.widthAnchor constraintLessThanOrEqualToAnchor:self.view.widthAnchor multiplier:0.78],
        [logo.heightAnchor constraintGreaterThanOrEqualToConstant:80],
    ]];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (self.showingMenu || self.continued || self.timer) return;
    BOOL needsSetup = [KGOnboardingController needsOnboarding];
    if (KGRGetenv("KAGURA_BOOTLOADER") || UIAccessibilityIsVoiceOverRunning() ||
        ([KGEnvironmentStore bootError] && !needsSetup)) { [self showMenu]; return; }
    self.lastTick = CACurrentMediaTime();
    __weak typeof(self) weakSelf = self;
    self.timer = [NSTimer timerWithTimeInterval:0.02 repeats:YES block:^(NSTimer *timer) {
        [weakSelf tick];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
}
- (void)tick {
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) {
        self.lastTick = 0;
        return;
    }
    CFTimeInterval now = CACurrentMediaTime();
    if (!self.lastTick) { self.lastTick = now; return; }
    KGBootGate gate = self.gate;
    KGBootGateAdvance(&gate, now - self.lastTick);
    self.gate = gate;
    self.lastTick = now;
    if (gate.decision == KGBootRecovery) [self showMenu];
    else if (gate.decision == KGBootContinue) [self continueBoot];
}
- (void)pressLogo {
    if (self.showingMenu || self.continued) return;
    [self tick];
    KGBootGate gate = self.gate;
    KGBootGatePress(&gate, 1);
    self.gate = gate;
}
- (void)releaseLogo {
    if (self.showingMenu || self.continued) return;
    [self tick];
    KGBootGate gate = self.gate;
    KGBootGatePress(&gate, 0);
    self.gate = gate;
    if (gate.decision == KGBootContinue) [self continueBoot];
}
- (void)resignActive {
    self.lastTick = 0;
    KGBootGate gate = self.gate;
    KGBootGatePress(&gate, 0);
    self.gate = gate;
}
- (void)becomeActive { self.lastTick = CACurrentMediaTime(); }
- (BOOL)accessibilityBootloader { [self showMenu]; return YES; }
- (void)continueBoot {
    if (self.continued) return;
    if ([KGOnboardingController needsOnboarding]) {
        self.continued = YES;
        [self.timer invalidate]; self.timer = nil;
        void (^continuation)(void) = self.continuation;
        self.continuation = nil;
        if (continuation) continuation();
        return;
    }
    NSString *error = [KGEnvironmentStore bootError];
    if (error) { [self showMenu]; [self showError:error]; return; }
    self.continued = YES;
    [self.timer invalidate]; self.timer = nil;
    void (^continuation)(void) = self.continuation;
    self.continuation = nil;
    if (continuation) continuation();
}
- (UIStackView *)page:(NSString *)title back:(BOOL)back {
    for (UIView *child in self.view.subviews) [child removeFromSuperview];
    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:28],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-28],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:28],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-56],
    ]];
    __weak typeof(self) weakSelf = self;
    if (back) [self action:@"Back" in:stack handler:^{ [weakSelf showMenu]; }];
    UILabel *heading = [[UILabel alloc] init];
    heading.text = title;
    heading.textColor = UIColor.whiteColor;
    heading.font = KGBootFont(34, YES, UIFontTextStyleLargeTitle);
    heading.adjustsFontForContentSizeCategory = YES;
    heading.numberOfLines = 0;
    heading.accessibilityTraits |= UIAccessibilityTraitHeader;
    [stack addArrangedSubview:heading];
    [stack setCustomSpacing:28 afterView:heading];
    return stack;
}
- (void)action:(NSString *)title in:(UIStackView *)stack handler:(void (^)(void))handler {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    UIButtonConfiguration *config = [UIButtonConfiguration plainButtonConfiguration];
    config.title = title;
    config.baseForegroundColor = UIColor.whiteColor;
    config.contentInsets = NSDirectionalEdgeInsetsMake(18, 0, 18, 12);
    config.titleLineBreakMode = NSLineBreakByWordWrapping;
    config.titleTextAttributesTransformer = ^NSDictionary *(NSDictionary *attributes) {
        NSMutableDictionary *result = [attributes mutableCopy];
        result[NSFontAttributeName] = KGBootFont(22, NO, UIFontTextStyleTitle2);
        return result;
    };
    button.configuration = config;
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    button.configurationUpdateHandler = ^(UIButton *b) {
        b.backgroundColor = b.highlighted ? [UIColor colorWithWhite:0.15 alpha:1] : UIColor.clearColor;
        b.layer.borderWidth = b.focused ? 2 : 0;
        b.layer.borderColor = UIColor.whiteColor.CGColor;
    };
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:64].active = YES;
    [button addAction:[UIAction actionWithHandler:^(UIAction *action) { handler(); }]
       forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:button];
}
- (void)presentMenu {
    [self.timer invalidate];
    self.timer = nil;
    [self showMenu];
}

- (void)showSetup {
    [NSUserDefaults.standardUserDefaults setInteger:0 forKey:@"KAGURA_BETA_ONBOARDING_STEP"];
    KGOnboardingController *onboarding = [[KGOnboardingController alloc] initWithContinue:^{
        [self continueBoot];
    }];
    onboarding.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:onboarding animated:YES completion:nil];
}
- (void)showMenu {
    if (self.continued) return;
    self.showingMenu = YES;
    [self.timer invalidate]; self.timer = nil;
    UIStackView *stack = [self page:@"KAGURA\nBootloader" back:NO];
    __weak typeof(self) weakSelf = self;
    [self action:@"Continue" in:stack handler:^{ [weakSelf continueBoot]; }];
    [self action:@"Setup" in:stack handler:^{ [weakSelf showSetup]; }];
    [self action:@"Firmware" in:stack handler:^{ [weakSelf showFirmware]; }];
    [self action:@"Signing" in:stack handler:^{ [weakSelf showSigning]; }];
    [self action:@"Extensions" in:stack handler:^{ [weakSelf showExtensions]; }];
    [self action:@"Install IPA" in:stack handler:^{ [weakSelf pickIPA]; }];
    [self action:@"Logs" in:stack handler:^{ [weakSelf showLogs]; }];
    [self action:@"SSH" in:stack handler:^{ [weakSelf showSSH]; }];
    UILabel *settings = [[UILabel alloc] init];
    settings.text = @"Settings";
    settings.font = KGBootFont(22, NO, UIFontTextStyleTitle2);
    settings.textColor = [UIColor colorWithWhite:0.7 alpha:1];
    settings.adjustsFontForContentSizeCategory = YES;
    settings.accessibilityTraits |= UIAccessibilityTraitNotEnabled;
    [settings.heightAnchor constraintGreaterThanOrEqualToConstant:64].active = YES;
    [stack addArrangedSubview:settings];
    [self action:@"Recovery" in:stack handler:^{ [weakSelf showRecovery]; }];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}
- (void)detail:(NSString *)text in:(UIStackView *)stack {
    UILabel *label = [[UILabel alloc] init];
    label.text = text;
    label.numberOfLines = 0;
    label.textColor = UIColor.whiteColor;
    label.font = KGBootFont(17, NO, UIFontTextStyleBody);
    label.adjustsFontForContentSizeCategory = YES;
    [stack addArrangedSubview:label];
}
- (void)showLogs {
    KGLogViewController *logs = [KGLogViewController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:logs];
    nav.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:nav animated:YES completion:nil];
}
- (void)showSSH {
    UIStackView *stack = [self page:@"SSH" back:YES];
    KGSSHServer *server = [KGSSHServer shared];
    if (server.isRunning) {
        [self detail:[NSString stringWithFormat:@"Listening on port 2222.\n\n%@\nUser: mobile\nPassword: %@\n\nKeep KAGURA in the foreground. The phone and computer must be on the same network.", [KGSSHServer connectionHint], server.password] in:stack];
        __weak typeof(self) weakSelf = self;
        [self action:@"Copy SSH Command" in:stack handler:^{
            UIPasteboard.generalPasteboard.string = [KGSSHServer connectionHint];
            [weakSelf showNotice:@"Copied" message:@"The SSH command is on the clipboard."];
        }];
        [self action:@"Copy Password" in:stack handler:^{
            UIPasteboard.generalPasteboard.string = server.password;
            [weakSelf showNotice:@"Copied" message:@"The password is on the clipboard."];
        }];
        [self action:@"Stop SSH" in:stack handler:^{
            [server stop];
            [NSUserDefaults.standardUserDefaults setBool:NO forKey:@"KAGURA_SSH_ENABLED"];
            [weakSelf showSSH];
        }];
    } else {
        [self detail:@"Start an OpenSSH-compatible server on port 2222. Commands run through the in-process shell; keep KAGURA in the foreground." in:stack];
        __weak typeof(self) weakSelf = self;
        [self action:@"Start SSH" in:stack handler:^{
            BOOL ok = [server start];
            [NSUserDefaults.standardUserDefaults setBool:ok forKey:@"KAGURA_SSH_ENABLED"];
            if (!ok) [weakSelf showError:server.lastError ?: @"Could not start the SSH server."];
            else [weakSelf showSSH];
        }];
    }
    if (server.lastError.length && !server.isRunning)
        [self detail:[NSString stringWithFormat:@"Last error: %@", server.lastError] in:stack];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}

- (void)showFirmware {
    UIStackView *stack = [self page:@"Firmware" back:YES];
    NSDictionary *info = [KGEnvironmentStore firmwareInfo];
    [self detail:info ? [NSString stringWithFormat:@"Version %@", info[@"version"]] : @"Not imported" in:stack];
    __weak typeof(self) weakSelf = self;
    [self action:@"Import ZIP" in:stack handler:^{ [weakSelf pickFirmware:YES]; }];
    if (info) [self action:@"Run Setup" in:stack handler:^{ [weakSelf runSetup]; }];
    if ([KGEnvironmentStore hasImportedFirmware]) [self action:@"Uninstall Firmware" in:stack handler:^{
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Uninstall firmware?"
            message:@"Firmware, guest apps, app data, packages, settings and caches will be permanently deleted. Your signing identity will be kept."
            preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [alert addAction:[UIAlertAction actionWithTitle:@"Uninstall" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
            [weakSelf uninstallFirmware];
        }]];
        [weakSelf presentViewController:alert animated:YES completion:nil];
    }];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}
- (void)uninstallFirmware {
    if (self.importing) return;
    [self busy:@"Uninstalling Firmware"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        BOOL ok = [KGEnvironmentStore uninstallFirmware:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showFirmware];
            if (!ok) [self showError:error.localizedDescription ?: @"Could not uninstall firmware."];
        });
    });
}
- (void)runSetup {
    if (self.importing) return;
    [self busy:@"Setting Up Firmware"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        BOOL ok = [KGEnvironmentStore runSetup:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showFirmware];
            if (!ok) [self showError:error.localizedDescription ?: @"Setup failed."];
        });
    });
}
- (void)showSigning {
    UIStackView *stack = [self page:@"Signing" back:YES];
    NSDictionary *info = [KGEnvironmentStore signingInfo];
    if (info) {
        NSDateFormatter *format = [[NSDateFormatter alloc] init];
        format.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
        format.dateStyle = NSDateFormatterMediumStyle;
        [self detail:[NSString stringWithFormat:@"%@\n%@\nExpires %@", info[@"name"], info[@"team"], [format stringFromDate:info[@"expires"]]] in:stack];
    } else [self detail:@"No imported identity" in:stack];
    __weak typeof(self) weakSelf = self;
    [self action:@"Import p12" in:stack handler:^{ [weakSelf pickFirmware:NO]; }];
    [self action:@"Import from SideStore" in:stack handler:^{ [weakSelf importIdentityFromStoreScheme:@"sidestore"]; }];
    [self action:@"Import from AltStore" in:stack handler:^{ [weakSelf importIdentityFromStoreScheme:@"altstore-classic"]; }];
    if (info) [self action:@"Remove Identity" in:stack handler:^{
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Remove signing identity?" message:nil preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [alert addAction:[UIAlertAction actionWithTitle:@"Remove" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
            NSError *error = nil;
            if (![KGEnvironmentStore removeIdentity:&error]) [weakSelf showError:error.localizedDescription];
            else [weakSelf showSigning];
        }]];
        [weakSelf presentViewController:alert animated:YES completion:nil];
    }];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}

// ---------------------------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------------------------
static UIButton *KGBootSmallButton(NSString *title, void (^handler)(void)) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    button.titleLabel.font = KGBootFont(16, NO, UIFontTextStyleBody);
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    [button addAction:[UIAction actionWithHandler:^(__unused UIAction *action) { handler(); }]
       forControlEvents:UIControlEventTouchUpInside];
    return button;
}
static NSString *KGBootExtensionRoot(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Extensions"];
}
static NSString *KGBootExtensionUserRoot(void) {
    return [KGBootExtensionRoot() stringByAppendingPathComponent:@"user"];
}
static NSArray<NSString *> *KGBootExtensionIDs(NSString *root) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    for (NSString *name in [[fm contentsOfDirectoryAtPath:root error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
        if ([name hasPrefix:@"."]) continue;
        BOOL directory = NO;
        if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:name] isDirectory:&directory] && directory)
            [ids addObject:name];
    }
    return ids;
}
- (NSMutableArray<NSString *> *)extensionOrder {
    NSMutableArray<NSString *> *order = [KGExtensionReadOrder(KGBootExtensionUserRoot()) mutableCopy];
    NSString *bundled = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"];
    NSArray *all = [KGBootExtensionIDs(bundled) arrayByAddingObjectsFromArray:KGBootExtensionIDs(KGBootExtensionUserRoot())];
    for (NSString *identifier in all) if (![order containsObject:identifier]) [order addObject:identifier];
    return order;
}
- (void)moveExtension:(NSString *)identifier delta:(NSInteger)delta {
    NSMutableArray<NSString *> *order = [self extensionOrder];
    NSUInteger index = [order indexOfObject:identifier];
    if (index == NSNotFound) return;
    NSInteger target = (NSInteger)index + delta;
    if (target < 0 || target >= (NSInteger)order.count) return;
    [order exchangeObjectAtIndex:index withObjectAtIndex:(NSUInteger)target];
    NSError *error = nil;
    if (!KGExtensionWriteOrder(KGBootExtensionUserRoot(), order, &error))
        [self showError:error.localizedDescription ?: @"Could not save the load order."];
    else [self showExtensions];
}
- (void)deleteExtension:(NSString *)identifier {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Delete extension?"
        message:identifier preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
        NSString *path = [KGBootExtensionUserRoot() stringByAppendingPathComponent:identifier];
        [NSFileManager.defaultManager removeItemAtPath:path error:nil];
        NSMutableArray<NSString *> *order = [weakSelf extensionOrder];
        [order removeObject:identifier];
        KGExtensionWriteOrder(KGBootExtensionUserRoot(), order, nil);
        [weakSelf showExtensions];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}
- (void)showExtensions {
    if (self.importing) return;
    UIStackView *stack = [self page:@"Extensions" back:YES];
    NSString *bundledRoot = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"];
    NSString *userRoot = KGBootExtensionUserRoot();
    NSArray<NSString *> *systemIDs = KGBootExtensionIDs(bundledRoot);
    NSArray<NSString *> *userIDs = KGBootExtensionIDs(userRoot);
    NSMutableDictionary<NSString *, NSDictionary *> *systemInfo = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSDictionary *> *userInfo = [NSMutableDictionary dictionary];
    for (NSString *identifier in systemIDs)
        systemInfo[identifier] = KGExtensionInspect([bundledRoot stringByAppendingPathComponent:identifier],
                                                     identifier, KGExtensionHostVersion);
    for (NSString *identifier in userIDs)
        userInfo[identifier] = KGExtensionInspect([[userRoot stringByAppendingPathComponent:identifier]
                                                     stringByAppendingPathComponent:@"current"],
                                                   identifier, KGExtensionHostVersion);
    __weak typeof(self) weakSelf = self;
    if (systemIDs.count) {
        UILabel *heading = [UILabel new];
        heading.text = @"System";
        heading.textColor = [UIColor colorWithWhite:0.6 alpha:1];
        heading.font = KGBootFont(20, YES, UIFontTextStyleTitle3);
        [stack addArrangedSubview:heading];
    }
    for (NSString *identifier in systemIDs) {
        NSDictionary *info = systemInfo[identifier];
        NSDictionary *override = userInfo[identifier];
        NSString *title = [NSString stringWithFormat:@"%@  %@", identifier, info[@"version"] ?: @"-"];
        UILabel *label = [UILabel new];
        label.numberOfLines = 0;
        label.textColor = UIColor.whiteColor;
        label.font = KGBootFont(18, NO, UIFontTextStyleBody);
        label.text = title;
        [stack addArrangedSubview:label];
        UILabel *state = [UILabel new];
        state.numberOfLines = 0;
        state.textColor = [UIColor colorWithWhite:0.65 alpha:1];
        state.font = KGBootFont(14, NO, UIFontTextStyleFootnote);
        if (override) {
            BOOL valid = [override[@"valid"] boolValue];
            state.text = valid ? @"System extension · overridden by user copy"
                               : [NSString stringWithFormat:@"System extension · invalid override: %@", override[@"error"] ?: @"-"];
            state.textColor = valid ? UIColor.systemGreenColor : UIColor.systemOrangeColor;
        } else {
            state.text = @"System extension";
        }
        [stack addArrangedSubview:state];
        UIStackView *buttons = [[UIStackView alloc] initWithArrangedSubviews:@[
            KGBootSmallButton(@"↑", ^{ [weakSelf moveExtension:identifier delta:-1]; }),
            KGBootSmallButton(@"↓", ^{ [weakSelf moveExtension:identifier delta:1]; }),
        ]];
        buttons.axis = UILayoutConstraintAxisHorizontal;
        buttons.spacing = 12;
        if (override) {
            [buttons addArrangedSubview:KGBootSmallButton(@"Remove override", ^{ [weakSelf deleteExtension:identifier]; })];
        } else {
            [buttons addArrangedSubview:KGBootSmallButton(@"Override…", ^{ [weakSelf pickExtensionForID:identifier]; })];
        }
        [stack addArrangedSubview:buttons];
    }
    if (userIDs.count) {
        UILabel *heading = [UILabel new];
        heading.text = @"User";
        heading.textColor = [UIColor colorWithWhite:0.6 alpha:1];
        heading.font = KGBootFont(20, YES, UIFontTextStyleTitle3);
        [stack addArrangedSubview:heading];
    }
    for (NSString *identifier in userIDs) {
        if ([systemIDs containsObject:identifier]) continue;  // shown in the System section
        NSDictionary *info = userInfo[identifier];
        UILabel *label = [UILabel new];
        label.numberOfLines = 0;
        label.textColor = UIColor.whiteColor;
        label.font = KGBootFont(18, NO, UIFontTextStyleBody);
        label.text = [NSString stringWithFormat:@"%@  %@", identifier, info[@"version"] ?: @"-"];
        [stack addArrangedSubview:label];
        UILabel *state = [UILabel new];
        state.numberOfLines = 0;
        state.font = KGBootFont(14, NO, UIFontTextStyleFootnote);
        BOOL valid = [info[@"valid"] boolValue];
        state.textColor = valid ? [UIColor colorWithWhite:0.65 alpha:1] : UIColor.systemOrangeColor;
        state.text = valid ? [NSString stringWithFormat:@"User extension · scope %@", info[@"scope"] ?: @"host"]
                           : [NSString stringWithFormat:@"Invalid: %@", info[@"error"] ?: @"-"];
        [stack addArrangedSubview:state];
        UIStackView *buttons = [[UIStackView alloc] initWithArrangedSubviews:@[
            KGBootSmallButton(@"↑", ^{ [weakSelf moveExtension:identifier delta:-1]; }),
            KGBootSmallButton(@"↓", ^{ [weakSelf moveExtension:identifier delta:1]; }),
            KGBootSmallButton(@"Delete", ^{ [weakSelf deleteExtension:identifier]; }),
        ]];
        buttons.axis = UILayoutConstraintAxisHorizontal;
        buttons.spacing = 12;
        [stack addArrangedSubview:buttons];
    }
    [self action:@"Add dylib…" in:stack handler:^{ [weakSelf pickExtensionForID:nil]; }];
    UISwitch *safe = [UISwitch new];
    safe.on = KGExtensionSafeModeEnabled(userRoot);
    [safe addTarget:self action:@selector(safeModeChanged:) forControlEvents:UIControlEventValueChanged];
    UILabel *safeLabel = [UILabel new];
    safeLabel.text = @"Safe mode (skip user extensions)";
    safeLabel.textColor = UIColor.whiteColor;
    safeLabel.font = KGBootFont(16, NO, UIFontTextStyleBody);
    safeLabel.numberOfLines = 0;
    UIStackView *safeRow = [[UIStackView alloc] initWithArrangedSubviews:@[safeLabel, safe]];
    safeRow.axis = UILayoutConstraintAxisHorizontal;
    safeRow.alignment = UIStackViewAlignmentCenter;
    safeRow.spacing = 12;
    [stack addArrangedSubview:safeRow];
    [self detail:@"Extensions load at startup. Restart KAGURA to apply changes. Bundled System extensions cannot be deleted; a user copy with the same id overrides one." in:stack];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}
- (void)safeModeChanged:(UISwitch *)sender {
    KGExtensionSetSafeMode(KGBootExtensionUserRoot(), sender.isOn);
    [self showNotice:@"Safe mode" message:sender.isOn
        ? @"User extensions will be skipped on the next launch."
        : @"User extensions will load on the next launch."];
}
- (void)pickExtensionForID:(NSString *)overrideID {
    if (self.importing) return;
    self.pickingExtensionID = overrideID ?: @"";
    UTType *type = [UTType typeWithFilenameExtension:@"dylib"] ?: UTTypeData;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[type] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)installExtensionAtURL:(NSURL *)url overrideID:(NSString *)overrideID {
    if (self.importing) return;
    [self busy:@"Adding Extension"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        NSMutableString *identifier = [NSMutableString string];
        NSString *source = overrideID.length ? overrideID : url.lastPathComponent.stringByDeletingPathExtension;
        for (NSUInteger i = 0; i < source.length; i++) {
            unichar c = [source characterAtIndex:i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                c == '.' || c == '-' || c == '_') [identifier appendFormat:@"%C", c];
        }
        if (!identifier.length) [identifier setString:@"user-extension"];
        NSString *binaryName = url.lastPathComponent.length ? url.lastPathComponent : @"extension.dylib";
        NSString *base = [KGBootExtensionUserRoot() stringByAppendingPathComponent:identifier];
        NSString *current = [base stringByAppendingPathComponent:@"current"];
        NSString *previous = [base stringByAppendingPathComponent:@"previous"];
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm removeItemAtPath:previous error:nil];
        if ([fm fileExistsAtPath:current]) [fm moveItemAtPath:current toPath:previous error:nil];
        if (![fm createDirectoryAtPath:current withIntermediateDirectories:YES attributes:nil error:&error]) {
            dispatch_async(dispatch_get_main_queue(), ^{ self.importing = NO; [self showExtensions];
                [self showError:error.localizedDescription ?: @"Could not create the extension directory."]; });
            return;
        }
        NSString *binary = [current stringByAppendingPathComponent:binaryName];
        BOOL scoped = [url startAccessingSecurityScopedResource];
        BOOL copied = [fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:binary] error:&error];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!copied) {
            [fm removeItemAtPath:base error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{ self.importing = NO; [self showExtensions];
                [self showError:error.localizedDescription ?: @"Could not copy the dylib."]; });
            return;
        }
        NSDictionary *credentials = [KGEnvironmentStore runtimeSigningCredentials];
        if (!credentials[@"p12"]) {
            [fm removeItemAtPath:base error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{ self.importing = NO; [self showExtensions];
                [self showError:@"Import a signing identity first (Signing)."]; });
            return;
        }
        NSString *processIdentifier = [KGCSigner identifierOfFileAt:NSBundle.mainBundle.executablePath]
            ?: NSBundle.mainBundle.bundleIdentifier;
        NSString *result = [KGCSigner ensureSignedFileAt:binary p12:credentials[@"p12"]
            pass:credentials[@"password"] expectedTeam:nil identifier:processIdentifier force:YES error:&error];
        NSString *hostTeam = [KGCSigner teamIDOfFileAt:NSBundle.mainBundle.executablePath];
        NSString *fileTeam = [KGCSigner teamIDOfFileAt:binary];
        if (!result || (hostTeam.length && fileTeam.length && ![hostTeam isEqual:fileTeam])) {
            [fm removeItemAtPath:base error:nil];
            NSString *message = result ? [NSString stringWithFormat:
                @"The dylib is signed for team %@, but KAGURA is signed for %@.", fileTeam, hostTeam]
                : (error.localizedDescription ?: @"The dylib could not be signed.");
            dispatch_async(dispatch_get_main_queue(), ^{ self.importing = NO; [self showExtensions];
                [self showError:message]; });
            return;
        }
        NSDictionary *manifest = @{
            @"schema": @1, @"id": identifier, @"version": @"0.0.0-user",
            @"minHost": @(KGExtensionHostVersion), @"binary": binaryName,
            @"load": @"eager", @"required": @NO, @"after": @[], @"provides": @[],
            @"scope": @"host",
        };
        NSData *json = [NSJSONSerialization dataWithJSONObject:manifest
            options:NSJSONWritingPrettyPrinted error:&error];
        BOOL written = json && [json writeToFile:[current stringByAppendingPathComponent:@"extension.json"]
            options:NSDataWritingAtomic error:&error];
        if (!written) {
            [fm removeItemAtPath:base error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{ self.importing = NO; [self showExtensions];
                [self showError:error.localizedDescription ?: @"Could not write extension.json."]; });
            return;
        }
        NSMutableArray<NSString *> *order = [self extensionOrder];
        if (![order containsObject:identifier]) [order addObject:identifier];
        KGExtensionWriteOrder(KGBootExtensionUserRoot(), order, nil);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showExtensions];
            [self showNotice:@"Extension added" message:[NSString stringWithFormat:
                @"%@ will load on the next launch.", identifier]];
        });
    });
}

// AltStore (2.2.1+) / SideStore (0.6.2+) certificate share: open the store's
// certificate route with a callback template; the store substitutes its current
// signing certificate and password and opens kagura://certificate, which the
// host URL router imports. Same flow LiveContainer uses.
- (void)importIdentityFromStoreScheme:(NSString *)scheme {
    NSString *template = @"kagura%3A%2F%2Fcertificate%3Fcert%3D%24%28BASE64_CERT%29%26password%3D%24%28PASSWORD%29";
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@://certificate?callback_template=%@", scheme, template]];
    __weak typeof(self) weakSelf = self;
    [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
        if (!success) dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf showError:[NSString stringWithFormat:@"Could not open %@. Install the store app and try again.", scheme]];
        });
    }];
}
- (void)pickIPA {
    if (self.importing) return;
    self.pickingIPA = YES;
    self.pickingFirmware = NO;
    UTType *type = [UTType typeWithFilenameExtension:@"ipa"] ?: UTTypeData;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[type] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)pickFirmware:(BOOL)firmware {
    if (self.importing) return;
    self.pickingIPA = NO;
    self.pickingFirmware = firmware;
    UTType *type = firmware ? UTTypeZIP : [UTType typeWithFilenameExtension:@"p12"];
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[type ?: UTTypeData] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)showError:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Error" message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}
- (void)showNotice:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}
- (void)busy:(NSString *)title {
    self.importing = YES;
    UIStackView *stack = [self page:title back:NO];
    UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
    spinner.color = UIColor.whiteColor;
    [spinner startAnimating];
    [stack addArrangedSubview:spinner];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url || self.importing) return;
    if (self.pickingExtensionID != nil) {
        NSString *overrideID = self.pickingExtensionID;
        self.pickingExtensionID = nil;
        [self installExtensionAtURL:url overrideID:overrideID.length ? overrideID : nil];
        return;
    }
    if (self.pickingIPA) {
        self.pickingIPA = NO;
        [self importIPAURL:url];
        return;
    }
    BOOL firmware = self.pickingFirmware;
    if (firmware) {
        UIAlertController *confirm = [UIAlertController alertControllerWithTitle:@"Import firmware?" message:url.lastPathComponent preferredStyle:UIAlertControllerStyleAlert];
        [confirm addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        __weak typeof(self) weakSelf = self;
        [confirm addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            [weakSelf importFirmwareURL:url];
        }]];
        [self presentViewController:confirm animated:YES completion:nil];
    } else {
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Import p12" message:nil preferredStyle:UIAlertControllerStyleAlert];
        [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
            field.placeholder = @"Password"; field.secureTextEntry = YES;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
        }];
        [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        __weak typeof(self) weakSelf = self;
        __weak UIAlertController *weakAlert = alert;
        [alert addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            NSString *password = weakAlert.textFields.firstObject.text ?: @"";
            weakAlert.textFields.firstObject.text = @"";
            [weakSelf importIdentityURL:url password:password];
        }]];
        [self presentViewController:alert animated:YES completion:nil];
    }
}
- (void)importIPAURL:(NSURL *)url {
    [self busy:@"Installing IPA"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSURL *snapshot = [NSURL fileURLWithPath:[NSTemporaryDirectory()
            stringByAppendingPathComponent:[NSUUID.UUID.UUIDString stringByAppendingString:@".ipa"]]];
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        NSError *error = nil;
        __block NSError *copyError = nil;
        __block BOOL copied = NO;
        [coordinator coordinateReadingItemAtURL:url options:0 error:&error byAccessor:^(NSURL *readingURL) {
            copied = [[NSFileManager defaultManager] copyItemAtURL:readingURL toURL:snapshot error:&copyError];
        }];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!copied && !error) error = copyError;
        BOOL ok = copied && [KGIPAInstaller installIPAAtURL:snapshot error:&error];
        [[NSFileManager defaultManager] removeItemAtURL:snapshot error:nil];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showMenu];
            if (ok) [self showNotice:@"IPA Installed" message:@"Restart KAGURA to show the new app icon."];
            else [self showError:error.localizedDescription ?: @"Could not install the IPA."];
        });
    });
}

- (void)importFirmwareURL:(NSURL *)url {
    [self busy:@"Installing Firmware"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSError *error = nil;
        // Coordinate cloud-provider downloads and copy into a private, fixed snapshot.
        NSURL *snapshot = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:[NSUUID.UUID.UUIDString stringByAppendingString:@".zip"]]];
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        __block BOOL copied = NO;
        __block NSError *copyError = nil;
        [coordinator coordinateReadingItemAtURL:url options:0 error:&error byAccessor:^(NSURL *readingURL) {
            NSNumber *size; [readingURL getResourceValue:&size forKey:NSURLFileSizeKey error:&copyError];
            if (!size || size.unsignedLongLongValue > 1024ULL * 1024 * 1024) return;
            copied = [NSFileManager.defaultManager copyItemAtURL:readingURL toURL:snapshot error:&copyError];
        }];
        if (scoped) [url stopAccessingSecurityScopedResource];
        BOOL ok = copied && [KGEnvironmentStore importFirmware:snapshot error:&error];
        [NSFileManager.defaultManager removeItemAtURL:snapshot error:nil];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showFirmware];
            if (!ok) [self showError:(error ?: copyError).localizedDescription ?: @"Could not read firmware ZIP (maximum 1 GB)."];
        });
    });
}
- (void)importIdentityURL:(NSURL *)url password:(NSString *)password {
    [self busy:@"Importing Identity"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        NSError *error = nil;
        __block NSData *p12;
        [coordinator coordinateReadingItemAtURL:url options:0 error:&error byAccessor:^(NSURL *readingURL) {
            NSNumber *size; [readingURL getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
            if (size && size.unsignedLongLongValue <= 4 * 1024 * 1024) p12 = [NSData dataWithContentsOfURL:readingURL];
        }];
        if (scoped) [url stopAccessingSecurityScopedResource];
        BOOL ok = p12 && [KGEnvironmentStore importIdentity:p12 password:password error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [self showSigning];
            if (!ok) [self showError:error.localizedDescription ?: @"Could not read p12 (maximum 4 MB)."];
        });
    });
}
- (void)showRecovery {
    UIStackView *stack = [self page:@"Recovery" back:YES];
    __weak typeof(self) weakSelf = self;
    [self action:@"Export Setup Log" in:stack handler:^{
        typeof(self) self = weakSelf;
        if (!self) return;
        NSString *path = [KGEnvironmentStore setupLogPath];
        if (![NSFileManager.defaultManager fileExistsAtPath:path]) { [self showError:@"Setup log unavailable."]; return; }
        UIActivityViewController *share = [[UIActivityViewController alloc] initWithActivityItems:@[[NSURL fileURLWithPath:path]] applicationActivities:nil];
        share.popoverPresentationController.sourceView = self.view;
        share.popoverPresentationController.sourceRect = CGRectMake(self.view.bounds.size.width / 2, self.view.bounds.size.height / 2, 1, 1);
        [self presentViewController:share animated:YES completion:nil];
    }];
    [self action:@"Export Logs" in:stack handler:^{
        typeof(self) self = weakSelf;
        if (!self) return;
        NSURL *log = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura.log"]];
        if (![NSFileManager.defaultManager fileExistsAtPath:log.path]) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Log unavailable" message:nil preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:alert animated:YES completion:nil];
            return;
        }
        UIActivityViewController *share = [[UIActivityViewController alloc] initWithActivityItems:@[log] applicationActivities:nil];
        share.popoverPresentationController.sourceView = self.view;
        share.popoverPresentationController.sourceRect = CGRectMake(self.view.bounds.size.width / 2, self.view.bounds.size.height / 2, 1, 1);
        [self presentViewController:share animated:YES completion:nil];
    }];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}
- (void)dealloc {
    [_timer invalidate];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
@end
