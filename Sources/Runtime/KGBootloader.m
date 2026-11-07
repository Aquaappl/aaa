#import "KGBootloader.h"
#import "KGBootGate.h"
#import "KGRuntime.h"
#import "KGEnvironmentStore.h"
#import "KGIPAInstaller.h"
#import "KGExtension.h"
#import "KGLanguage.h"
#import "KGBootTheme.h"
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
@property (nonatomic, strong) UIScrollView *pageScroll;
@property (nonatomic, strong) NSLayoutConstraint *pageBottomConstraint;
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
    self.view.backgroundColor = KGBootTheme.background;
    UIButton *logo = [UIButton buttonWithType:UIButtonTypeCustom];
    [logo setAttributedTitle:[KGBootTheme tracked:@"KAGURA" font:[KGBootTheme displayFont:40]
                                            color:KGBootTheme.text tracking:2.6]
                    forState:UIControlStateNormal];
    logo.titleLabel.adjustsFontForContentSizeCategory = YES;
    logo.titleLabel.adjustsFontSizeToFitWidth = YES;
    logo.titleLabel.minimumScaleFactor = 0.5;
    logo.accessibilityLabel = @"KAGURA";
    [logo addTarget:self action:@selector(pressLogo) forControlEvents:UIControlEventTouchDown];
    [logo addTarget:self action:@selector(releaseLogo) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel | UIControlEventTouchDragExit];
    logo.accessibilityCustomActions = @[[[UIAccessibilityCustomAction alloc] initWithName:@"Bootloader" target:self selector:@selector(accessibilityBootloader)]];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:logo];
    UIView *rule = [UIView new];
    rule.backgroundColor = KGBootTheme.accent;
    rule.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:rule];
    NSLayoutConstraint *preferredWidth = [logo.widthAnchor constraintEqualToConstant:440];
    preferredWidth.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        [logo.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [logo.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        preferredWidth,
        [logo.widthAnchor constraintLessThanOrEqualToAnchor:self.view.widthAnchor multiplier:0.78],
        [logo.heightAnchor constraintGreaterThanOrEqualToConstant:80],
        [rule.centerXAnchor constraintEqualToAnchor:logo.centerXAnchor],
        [rule.topAnchor constraintEqualToAnchor:logo.bottomAnchor constant:2],
        [rule.widthAnchor constraintEqualToConstant:28],
        [rule.heightAnchor constraintEqualToConstant:2],
    ]];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (KGRGetenv("KAGURA_BOOT_CAPTURE")) {
        static int captured;
        if (!captured) {
            captured = 1;
            __weak typeof(self) weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{ [weakSelf captureBootUI]; });
        }
    }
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
    self.pageScroll = nil;
    self.pageBottomConstraint = nil;
    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    [self.view addSubview:scroll];
    self.pageScroll = scroll;
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    NSLayoutConstraint *bottom = [scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor];
    self.pageBottomConstraint = bottom;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        bottom,
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-24],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-48],
    ]];
    __weak typeof(self) weakSelf = self;
    if (back) [self action:KGLocalized(@"Back", @"戻る") in:stack handler:^{ [weakSelf showMenu]; }];
    UILabel *heading = [[UILabel alloc] init];
    heading.text = title;
    heading.textColor = KGBootTheme.text;
    heading.font = [KGBootTheme displayFont:30];
    heading.adjustsFontForContentSizeCategory = YES;
    heading.numberOfLines = 0;
    heading.accessibilityTraits |= UIAccessibilityTraitHeader;
    [stack addArrangedSubview:heading];
    UIStackView *ruleRow = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self accentRule], [UIView new]
    ]];
    ruleRow.axis = UILayoutConstraintAxisHorizontal;
    [stack addArrangedSubview:ruleRow];
    [stack setCustomSpacing:20 afterView:ruleRow];
    return stack;
}
- (UIView *)accentRule {
    UIView *rule = [UIView new];
    rule.backgroundColor = KGBootTheme.accent;
    rule.translatesAutoresizingMaskIntoConstraints = NO;
    [rule.widthAnchor constraintEqualToConstant:26].active = YES;
    [rule.heightAnchor constraintEqualToConstant:2].active = YES;
    return rule;
}
- (void)action:(NSString *)title in:(UIStackView *)stack handler:(void (^)(void))handler {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    UIButtonConfiguration *config = [UIButtonConfiguration plainButtonConfiguration];
    config.title = title;
    config.baseForegroundColor = KGBootTheme.text;
    config.image = [KGBootTheme iconNamed:@"chevron.right"];
    config.imagePlacement = NSDirectionalRectEdgeTrailing;
    config.imagePadding = 10;
    config.contentInsets = NSDirectionalEdgeInsetsMake(15, 2, 15, 2);
    config.titleLineBreakMode = NSLineBreakByWordWrapping;
    config.titleTextAttributesTransformer = ^NSDictionary *(NSDictionary *attributes) {
        NSMutableDictionary *result = [attributes mutableCopy];
        result[NSFontAttributeName] = [KGBootTheme titleFont];
        return result;
    };
    button.configuration = config;
    button.tintColor = KGBootTheme.accent;
    button.contentHorizontalAlignment = UIControlContentHorizontalAlignmentFill;
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    button.configurationUpdateHandler = ^(UIButton *b) {
        b.backgroundColor = b.highlighted ? KGBootTheme.rowHighlight : UIColor.clearColor;
    };
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:54].active = YES;
    [button addAction:[UIAction actionWithHandler:^(__unused UIAction *action) { handler(); }]
       forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:button];
    [stack setCustomSpacing:0 afterView:button];
    UIView *line = [KGBootTheme hairline];
    [stack addArrangedSubview:line];
    [stack setCustomSpacing:8 afterView:line];
}
- (void)section:(NSString *)title in:(UIStackView *)stack {
    if (stack.arrangedSubviews.count) {
        UIView *space = [UIView new];
        [space.heightAnchor constraintEqualToConstant:10].active = YES;
        [stack addArrangedSubview:space];
        [stack setCustomSpacing:0 afterView:space];
    }
    UILabel *label = [UILabel new];
    label.attributedText = [KGBootTheme sectionTitle:title];
    label.numberOfLines = 0;
    label.accessibilityTraits |= UIAccessibilityTraitHeader;
    [stack addArrangedSubview:label];
    [stack setCustomSpacing:4 afterView:label];
}
- (void)menuRow:(NSString *)title subtitle:(NSString *)subtitle icon:(NSString *)icon
             in:(UIStackView *)stack handler:(void (^)(void))handler {
    UIControl *row = [[UIControl alloc] init];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.accessibilityLabel = subtitle.length ? [NSString stringWithFormat:@"%@, %@", title, subtitle] : title;
    row.accessibilityTraits |= UIAccessibilityTraitButton;
    row.backgroundColor = UIColor.clearColor;
    UIImageView *image = [[UIImageView alloc] initWithImage:[KGBootTheme iconNamed:icon]];
    image.tintColor = KGBootTheme.accent;
    image.contentMode = UIViewContentModeScaleAspectFit;
    image.translatesAutoresizingMaskIntoConstraints = NO;
    [image.widthAnchor constraintEqualToConstant:24].active = YES;
    [image.heightAnchor constraintEqualToConstant:24].active = YES;
    UILabel *titleLabel = [UILabel new];
    titleLabel.text = title;
    titleLabel.textColor = KGBootTheme.text;
    titleLabel.font = [KGBootTheme titleFont];
    titleLabel.adjustsFontForContentSizeCategory = YES;
    titleLabel.numberOfLines = 0;
    UILabel *subtitleLabel = [UILabel new];
    subtitleLabel.text = subtitle;
    subtitleLabel.textColor = KGBootTheme.muted;
    subtitleLabel.font = [KGBootTheme subtitleFont];
    subtitleLabel.adjustsFontForContentSizeCategory = YES;
    subtitleLabel.numberOfLines = 0;
    subtitleLabel.hidden = subtitle.length == 0;
    UIStackView *labels = [[UIStackView alloc] initWithArrangedSubviews:@[titleLabel, subtitleLabel]];
    labels.axis = UILayoutConstraintAxisVertical;
    labels.spacing = 1;
    UIImageView *chevron = [[UIImageView alloc] initWithImage:[KGBootTheme iconNamed:@"chevron.right"]];
    chevron.tintColor = KGBootTheme.accent;
    chevron.translatesAutoresizingMaskIntoConstraints = NO;
    [chevron.widthAnchor constraintEqualToConstant:14].active = YES;
    UIStackView *content = [[UIStackView alloc] initWithArrangedSubviews:@[image, labels, [UIView new], chevron]];
    content.axis = UILayoutConstraintAxisHorizontal;
    content.alignment = UIStackViewAlignmentCenter;
    content.spacing = 14;
    content.userInteractionEnabled = NO;
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [row addSubview:content];
    UIView *line = [KGBootTheme hairline];
    [row addSubview:line];
    [NSLayoutConstraint activateConstraints:@[
        [content.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:2],
        [content.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-2],
        [content.topAnchor constraintEqualToAnchor:row.topAnchor constant:12],
        [content.bottomAnchor constraintEqualToAnchor:row.bottomAnchor constant:-12],
        [row.heightAnchor constraintGreaterThanOrEqualToConstant:58],
        [line.leadingAnchor constraintEqualToAnchor:row.leadingAnchor],
        [line.trailingAnchor constraintEqualToAnchor:row.trailingAnchor],
        [line.bottomAnchor constraintEqualToAnchor:row.bottomAnchor],
    ]];
    [row addAction:[UIAction actionWithHandler:^(__unused UIAction *action) { handler(); }]
        forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:row];
    [stack setCustomSpacing:0 afterView:row];
}
- (UIView *)statusStrip {
    UIStackView *strip = [[UIStackView alloc] init];
    strip.axis = UILayoutConstraintAxisVertical;
    strip.spacing = 0;
    NSDictionary *firmware = [KGEnvironmentStore firmwareInfo];
    NSDictionary *signing = [KGEnvironmentStore signingInfo];
    NSString *bundled = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"];
    NSString *user = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Extensions/user"];
    NSArray *extensions = KGExtensionsDiscover(bundled, user, KGExtensionHostVersion, nil);
    NSString *firmwareValue = firmware[@"version"] ?: KGLocalized(@"Not installed", @"未導入");
    NSString *signingValue = signing[@"team"] ?: KGLocalized(@"Not configured", @"未設定");
    NSString *extensionValue = [NSString stringWithFormat:@"%lu", (unsigned long)extensions.count];
    if (KGExtensionSafeModeEnabled(user)) extensionValue = [extensionValue stringByAppendingString:
        KGLocalized(@" · Safe mode", @" · セーフモード")];
    NSArray *rows = @[
        @[KGLocalized(@"Firmware", @"ファームウェア"), firmwareValue, firmware ? @"checkmark.circle" : @"exclamationmark.circle"],
        @[KGLocalized(@"Signing", @"署名ID"), signingValue, signing ? @"checkmark.circle" : @"exclamationmark.circle"],
        @[KGLocalized(@"Extensions", @"拡張機能"), extensionValue, @"square.stack.3d.up"],
    ];
    for (NSArray *row in rows) {
        UILabel *label = [UILabel new];
        label.text = row[0];
        label.textColor = KGBootTheme.muted;
        label.font = [KGBootTheme smallFont];
        UILabel *value = [UILabel new];
        value.text = row[1];
        value.textColor = KGBootTheme.text;
        value.font = [KGBootTheme statusValueFont];
        value.numberOfLines = 0;
        value.lineBreakMode = NSLineBreakByTruncatingMiddle;
        UIImageView *icon = [[UIImageView alloc] initWithImage:[KGBootTheme iconNamed:row[2]]];
        icon.tintColor = [row[2] hasPrefix:@"checkmark"] || [row[2] hasPrefix:@"square"] ? KGBootTheme.text : KGBootTheme.accentText;
        icon.translatesAutoresizingMaskIntoConstraints = NO;
        [icon.widthAnchor constraintEqualToConstant:18].active = YES;
        UIStackView *line = [[UIStackView alloc] initWithArrangedSubviews:@[label, [UIView new], value, icon]];
        line.axis = UILayoutConstraintAxisHorizontal;
        line.alignment = UIStackViewAlignmentCenter;
        line.spacing = 10;
        [line.heightAnchor constraintGreaterThanOrEqualToConstant:38].active = YES;
        [strip addArrangedSubview:line];
    }
    UIView *top = [KGBootTheme hairline];
    UIView *bottom = [KGBootTheme hairline];
    UIStackView *container = [[UIStackView alloc] initWithArrangedSubviews:@[top, strip, bottom]];
    container.axis = UILayoutConstraintAxisVertical;
    container.spacing = 0;
    [container setCustomSpacing:8 afterView:top];
    [container setCustomSpacing:8 afterView:strip];
    return container;
}
- (void)addContinueBar {
    UIView *bar = [UIView new];
    bar.backgroundColor = KGBootTheme.background;
    bar.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:bar];
    UIView *line = [KGBootTheme hairline];
    [bar addSubview:line];
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:KGLocalized(@"Continue", @"続ける") forState:UIControlStateNormal];
    [button setTitleColor:UIColor.blackColor forState:UIControlStateNormal];
    button.titleLabel.font = [KGBootTheme titleFont];
    button.backgroundColor = KGBootTheme.accent;
    button.layer.cornerRadius = 14;
    button.layer.cornerCurve = kCACornerCurveContinuous;
    button.translatesAutoresizingMaskIntoConstraints = NO;
    [button addAction:[UIAction actionWithHandler:^(__unused UIAction *action) {
        [self continueBoot];
    }] forControlEvents:UIControlEventTouchUpInside];
    [bar addSubview:button];
    [NSLayoutConstraint activateConstraints:@[
        [bar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [bar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [bar.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [bar.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-72],
        [line.leadingAnchor constraintEqualToAnchor:bar.leadingAnchor],
        [line.trailingAnchor constraintEqualToAnchor:bar.trailingAnchor],
        [line.topAnchor constraintEqualToAnchor:bar.topAnchor],
        [button.leadingAnchor constraintEqualToAnchor:bar.leadingAnchor constant:24],
        [button.trailingAnchor constraintEqualToAnchor:bar.trailingAnchor constant:-24],
        [button.topAnchor constraintEqualToAnchor:bar.topAnchor constant:8],
        [button.heightAnchor constraintEqualToConstant:52],
    ]];
    if (self.pageBottomConstraint) {
        self.pageBottomConstraint.active = NO;
        [self.pageScroll.bottomAnchor constraintEqualToAnchor:bar.topAnchor].active = YES;
    }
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
    UIStackView *stack = [self page:@"KAGURA" back:NO];
    __weak typeof(self) weakSelf = self;
    UILabel *subtitle = [UILabel new];
    subtitle.attributedText = [KGBootTheme tracked:@"BOOTLOADER" font:[KGBootTheme sectionFont]
                                             color:KGBootTheme.accentText tracking:2.0];
    UIButton *language = [UIButton buttonWithType:UIButtonTypeSystem];
    [language setTitle:(KGLanguageIsJapanese() ? @"EN" : @"日本語") forState:UIControlStateNormal];
    [language setTitleColor:KGBootTheme.accentText forState:UIControlStateNormal];
    language.titleLabel.font = [KGBootTheme smallFont];
    language.layer.borderColor = KGBootTheme.accent.CGColor;
    language.layer.borderWidth = 1;
    language.layer.cornerRadius = 11;
    language.contentEdgeInsets = UIEdgeInsetsMake(5, 10, 5, 10);
    [language addAction:[UIAction actionWithHandler:^(__unused UIAction *action) {
        KGLanguageSet(KGLanguageIsJapanese() ? KGLanguageEnglish : KGLanguageJapanese);
        [weakSelf showMenu];
    }] forControlEvents:UIControlEventTouchUpInside];
    UIStackView *header = [[UIStackView alloc] initWithArrangedSubviews:@[subtitle, [UIView new], language]];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.alignment = UIStackViewAlignmentCenter;
    [stack addArrangedSubview:header];
    [stack setCustomSpacing:18 afterView:header];
    UIView *status = [self statusStrip];
    [stack addArrangedSubview:status];
    [stack setCustomSpacing:24 afterView:status];

    NSDictionary *firmware = [KGEnvironmentStore firmwareInfo];
    NSDictionary *signing = [KGEnvironmentStore signingInfo];
    NSString *bundled = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"];
    NSString *user = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Extensions/user"];
    NSArray *extensions = KGExtensionsDiscover(bundled, user, KGExtensionHostVersion, nil);

    [self section:KGLocalized(@"START", @"開始") in:stack];
    [self menuRow:KGLocalized(@"Setup", @"セットアップ")
         subtitle:KGLocalized(@"Firmware, signing identity and onboarding", @"ファームウェア・署名ID・オンボーディング")
             icon:@"gearshape" in:stack handler:^{ [weakSelf showSetup]; }];

    [self section:KGLocalized(@"ENVIRONMENT", @"環境") in:stack];
    [self menuRow:KGLocalized(@"Firmware", @"ファームウェア")
         subtitle:(firmware[@"version"] ? [NSString stringWithFormat:@"%@ %@", KGLocalized(@"Version", @"バージョン"), firmware[@"version"]]
                                        : KGLocalized(@"Not installed", @"未導入"))
             icon:@"shippingbox" in:stack handler:^{ [weakSelf showFirmware]; }];
    [self menuRow:KGLocalized(@"Signing", @"署名ID")
         subtitle:(signing[@"team"] ?: KGLocalized(@"Not configured", @"未設定"))
             icon:@"checkmark.seal" in:stack handler:^{ [weakSelf showSigning]; }];
    [self menuRow:KGLocalized(@"Extensions", @"拡張機能")
         subtitle:[NSString stringWithFormat:KGLocalized(@"%lu loaded", @"%lu 個読み込み"), (unsigned long)extensions.count]
             icon:@"puzzlepiece.extension" in:stack handler:^{ [weakSelf showExtensions]; }];

    [self section:KGLocalized(@"TOOLS", @"ツール") in:stack];
    [self menuRow:KGLocalized(@"Install IPA", @"IPAをインストール")
         subtitle:KGLocalized(@"Sign and place a local app", @"ローカルのアプリを署名して配置")
             icon:@"square.and.arrow.down" in:stack handler:^{ [weakSelf pickIPA]; }];
    [self menuRow:KGLocalized(@"Logs", @"ログ")
         subtitle:KGLocalized(@"Host, guest and apt output", @"ホスト・ゲスト・apt の出力")
             icon:@"doc.text.magnifyingglass" in:stack handler:^{ [weakSelf showLogs]; }];
    [self menuRow:@"SSH"
         subtitle:KGLocalized(@"Remote shell", @"リモートシェル")
             icon:@"terminal" in:stack handler:^{ [weakSelf showSSH]; }];

    [self section:KGLocalized(@"RECOVERY", @"リカバリ") in:stack];
    [self menuRow:KGLocalized(@"Recovery", @"リカバリ")
         subtitle:KGLocalized(@"Logs, uninstall and repair", @"ログ・アンインストール・修復")
             icon:@"arrow.counterclockwise" in:stack handler:^{ [weakSelf showRecovery]; }];

    [self addContinueBar];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}

- (void)detail:(NSString *)text in:(UIStackView *)stack {
    UILabel *label = [[UILabel alloc] init];
    label.text = text;
    label.numberOfLines = 0;
    label.textColor = KGBootTheme.muted;
    label.font = [KGBootTheme subtitleFont];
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
    button.titleLabel.font = [KGBootTheme titleFont];
    button.tintColor = KGBootTheme.accentText;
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
        heading.attributedText = [KGBootTheme sectionTitle:heading.text];
        [stack addArrangedSubview:heading];
    }
    for (NSString *identifier in systemIDs) {
        NSDictionary *info = systemInfo[identifier];
        NSDictionary *override = userInfo[identifier];
        NSString *title = [NSString stringWithFormat:@"%@  %@", identifier, info[@"version"] ?: @"-"];
        UILabel *label = [UILabel new];
        label.numberOfLines = 0;
        label.textColor = UIColor.whiteColor;
        label.font = [KGBootTheme titleFont];
        label.text = title;
        [stack addArrangedSubview:label];
        UILabel *state = [UILabel new];
        state.numberOfLines = 0;
        state.textColor = [UIColor colorWithWhite:0.65 alpha:1];
        state.font = [KGBootTheme subtitleFont];
        if (override) {
            BOOL valid = [override[@"valid"] boolValue];
            state.text = valid ? @"System extension · overridden by user copy"
                               : [NSString stringWithFormat:@"System extension · invalid override: %@", override[@"error"] ?: @"-"];
            state.textColor = valid ? KGBootTheme.text : KGBootTheme.accentText;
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
        heading.attributedText = [KGBootTheme sectionTitle:heading.text];
        [stack addArrangedSubview:heading];
    }
    for (NSString *identifier in userIDs) {
        if ([systemIDs containsObject:identifier]) continue;  // shown in the System section
        NSDictionary *info = userInfo[identifier];
        UILabel *label = [UILabel new];
        label.numberOfLines = 0;
        label.textColor = UIColor.whiteColor;
        label.font = [KGBootTheme titleFont];
        label.text = [NSString stringWithFormat:@"%@  %@", identifier, info[@"version"] ?: @"-"];
        [stack addArrangedSubview:label];
        UILabel *state = [UILabel new];
        state.numberOfLines = 0;
        state.font = [KGBootTheme subtitleFont];
        BOOL valid = [info[@"valid"] boolValue];
        state.textColor = valid ? KGBootTheme.muted : KGBootTheme.accentText;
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
    safe.onTintColor = KGBootTheme.accent;
    [safe addTarget:self action:@selector(safeModeChanged:) forControlEvents:UIControlEventValueChanged];
    UILabel *safeLabel = [UILabel new];
    safeLabel.text = @"Safe mode (skip user extensions)";
    safeLabel.textColor = UIColor.whiteColor;
    safeLabel.font = [KGBootTheme titleFont];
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
- (void)captureBootUI {
    UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
    format.opaque = NO;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:self.view.bounds.size format:format];
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        [self.view.layer renderInContext:context.CGContext];
    }];
    NSData *png = UIImagePNGRepresentation(image);
    [png writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"boot-ui.png"] atomically:YES];
}
- (void)dealloc {
    [_timer invalidate];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
@end
