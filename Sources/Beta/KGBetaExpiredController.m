#import "KGBetaExpiredController.h"
#import "KGBetaConfig.h"
#import "KGBetaPolicy.h"
#import "KGTelemetry.h"
#import "KGBootloader.h"

static UIFont *KGBetaExpiredFont(CGFloat size, UIFontWeight weight) {
    UIFont *font = [UIFont fontWithName:weight >= UIFontWeightSemibold
        ? @"MontserratAlternates-Regular" : @"MontserratAlternates-Light" size:size];
    if (!font) font = [UIFont systemFontOfSize:size weight:weight];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleBody] scaledFontForFont:font];
}

static UILabel *KGBetaExpiredLabel(NSString *text, CGFloat size, UIFontWeight weight, UIColor *color) {
    UILabel *label = [UILabel new];
    label.text = text;
    label.numberOfLines = 0;
    label.textColor = color ?: UIColor.whiteColor;
    label.font = KGBetaExpiredFont(size, weight);
    label.adjustsFontForContentSizeCategory = YES;
    return label;
}

static UIButton *KGBetaExpiredButton(NSString *title, UIColor *background, id target, SEL action) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    button.titleLabel.font = KGBetaExpiredFont(16, UIFontWeightSemibold);
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    button.backgroundColor = background;
    button.layer.cornerRadius = 14;
    button.contentEdgeInsets = UIEdgeInsetsMake(14, 18, 14, 18);
    [button addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:50].active = YES;
    return button;
}

@implementation KGBetaExpiredController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 16;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [stack.centerYAnchor constraintEqualToAnchor:safe.centerYAnchor],
    ]];

    KGBetaState state = [KGBetaPolicy state];
    BOOL tampered = state == KGBetaStateTampered;
    NSString *title = tampered
        ? KGBetaText(@"日時を確認できません", @"Clock check failed")
        : KGBetaText(@"β期間が終了しました", @"Beta expired");
    NSString *body = tampered
        ? KGBetaText(@"端末の日時が巻き戻されたため、βを続行できません。設定 → 一般 → 日付と時刻 で「自動設定」を有効にして、KAGURA を再起動してください。",
                     @"The device clock moved backwards, so the beta cannot continue. Enable Set Automatically in Settings → General → Date & Time, then relaunch KAGURA.")
        : KGBetaText(@"このビルドのβ期間は終了しました。新しいビルドをインストールしてください。",
                     @"This build's beta period has ended. Install a newer build.");
    [stack addArrangedSubview:KGBetaExpiredLabel(@"KAGURA", 34, UIFontWeightSemibold, UIColor.whiteColor)];
    [stack addArrangedSubview:KGBetaExpiredLabel(title, 22, UIFontWeightSemibold, UIColor.systemOrangeColor)];
    [stack addArrangedSubview:KGBetaExpiredLabel(body, 16, UIFontWeightRegular,
                                                 [UIColor colorWithWhite:0.86 alpha:1])];
    [stack addArrangedSubview:KGBetaExpiredLabel(
        [NSString stringWithFormat:KGBetaText(@"終了日: %@", @"Ended: %@"),
            [NSDateFormatter localizedStringFromDate:[KGBetaPolicy expirationDate]
                                           dateStyle:NSDateFormatterLongStyle
                                           timeStyle:NSDateFormatterShortStyle]],
        13, UIFontWeightRegular, [UIColor colorWithWhite:0.55 alpha:1])];
    if (KGBETA_FIRMWARE_URL.length) {
        [stack addArrangedSubview:KGBetaExpiredButton(KGBetaText(@"Discordを開く", @"Open Discord"),
            UIColor.systemIndigoColor, self, @selector(openDiscord))];
    }
    [stack addArrangedSubview:KGBetaExpiredButton(KGBetaText(@"Bootloader", @"Bootloader"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(openBootloader))];
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}

- (void)openDiscord {
    NSURL *url = [NSURL URLWithString:KGBETA_FIRMWARE_URL];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

- (void)openBootloader {
    KGBootloaderController *boot = [[KGBootloaderController alloc] initWithContinue:^{}];
    [boot presentMenu];
    boot.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:boot animated:YES completion:nil];
}

@end
