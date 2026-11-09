#import "KGOnboardingController.h"
#import "KGLogViewController.h"
#import "KGBetaConfig.h"
#import "KGBetaPolicy.h"
#import "KGTelemetry.h"
#import "KGEnvironmentStore.h"
#import "KGAppScheme.h"
#import "KGFirmwareDownload.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <stdlib.h>

static NSString *const KGOnboardingDoneKey = @"KAGURA_BETA_ONBOARDING_DONE";
static NSString *const KGOnboardingStepKey = @"KAGURA_BETA_ONBOARDING_STEP";
static NSString *const KGConsentKey = @"KAGURA_BETA_TELEMETRY_CONSENT";

static UIFont *KGBetaFont(CGFloat size, UIFontWeight weight) {
    UIFont *font = [UIFont fontWithName:weight >= UIFontWeightSemibold
        ? @"MontserratAlternates-Regular" : @"MontserratAlternates-Light" size:size];
    if (!font) font = [UIFont systemFontOfSize:size weight:weight];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleBody] scaledFontForFont:font];
}

static UILabel *KGBetaLabel(NSString *text, CGFloat size, UIFontWeight weight, UIColor *color) {
    UILabel *label = [UILabel new];
    label.text = text;
    label.numberOfLines = 0;
    label.textColor = color ?: UIColor.whiteColor;
    label.font = KGBetaFont(size, weight);
    label.adjustsFontForContentSizeCategory = YES;
    return label;
}

static UIButton *KGBetaButton(NSString *title, UIColor *background, id target, SEL action) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    [button setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    button.titleLabel.font = KGBetaFont(16, UIFontWeightSemibold);
    button.titleLabel.adjustsFontForContentSizeCategory = YES;
    button.backgroundColor = background;
    button.layer.cornerRadius = 14;
    button.contentEdgeInsets = UIEdgeInsetsMake(14, 18, 14, 18);
    [button addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:50].active = YES;
    return button;
}

static NSString *KGBetaExpiryText(void) {
    NSDate *date = [KGBetaPolicy expirationDate];
    if (!date) return @"-";
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.locale = [NSLocale localeWithLocaleIdentifier:KGBetaIsJapanese() ? @"ja_JP" : @"en_US"];
    formatter.dateStyle = NSDateFormatterLongStyle;
    formatter.timeStyle = NSDateFormatterShortStyle;
    return [formatter stringFromDate:date];
}

@interface KGOnboardingController () <UIDocumentPickerDelegate>
@property (nonatomic, copy) void (^continuation)(void);
@property (nonatomic) NSInteger step;
@property (nonatomic) BOOL pickingFirmware;
@property (nonatomic) BOOL importing;
@property (nonatomic) BOOL downloading;
@property (nonatomic, strong) UIScrollView *scroll;
@property (nonatomic, strong) UIStackView *stack;
@property (nonatomic, strong) UILabel *progressLabel;
@end

@implementation KGOnboardingController

+ (BOOL)needsOnboarding {
#if DEBUG
    if (getenv("KAGURA_BETA_SKIP_ONBOARDING")) return NO;
#endif
    if (![KGBETA_CHANNEL isEqualToString:@"closed-beta"]) return NO;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if (![defaults boolForKey:KGOnboardingDoneKey]) return YES;
    NSString *error = [KGEnvironmentStore bootError];
    return error.length > 0;
}

+ (void)markCompleted {
    [NSUserDefaults.standardUserDefaults setBool:YES forKey:KGOnboardingDoneKey];
    [NSUserDefaults.standardUserDefaults setInteger:4 forKey:KGOnboardingStepKey];
    [NSUserDefaults.standardUserDefaults synchronize];
}

- (instancetype)initWithContinue:(void (^)(void))continuation {
    if ((self = [super initWithNibName:nil bundle:nil])) {
        _continuation = [continuation copy];
        _step = [[NSUserDefaults.standardUserDefaults objectForKey:KGOnboardingStepKey] integerValue];
#if DEBUG
        const char *forcedStep = getenv("KAGURA_BETA_ONBOARDING_STEP");
        if (forcedStep) _step = atoi(forcedStep);
#endif
        if (_step < 0 || _step > 4) _step = 0;
        self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
        [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(becameActive)
                                                     name:UIApplicationDidBecomeActiveNotification object:nil];
    }
    return self;
}

- (void)dealloc { [[NSNotificationCenter defaultCenter] removeObserver:self]; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.scroll = [UIScrollView new];
    self.scroll.translatesAutoresizingMaskIntoConstraints = NO;
    self.scroll.alwaysBounceVertical = YES;
    [self.view addSubview:self.scroll];
    self.stack = [UIStackView new];
    self.stack.axis = UILayoutConstraintAxisVertical;
    self.stack.spacing = 14;
    self.stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.scroll addSubview:self.stack];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.scroll.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [self.scroll.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [self.scroll.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
        [self.stack.topAnchor constraintEqualToAnchor:self.scroll.contentLayoutGuide.topAnchor constant:24],
        [self.stack.bottomAnchor constraintEqualToAnchor:self.scroll.contentLayoutGuide.bottomAnchor constant:-32],
        [self.stack.centerXAnchor constraintEqualToAnchor:self.scroll.frameLayoutGuide.centerXAnchor],
        [self.stack.widthAnchor constraintEqualToAnchor:self.scroll.frameLayoutGuide.widthAnchor constant:-48],
    ]];
    [self renderStep];
}

- (void)becameActive {
    if (self.step == 3) [self renderStep];
}

- (void)setStep:(NSInteger)step {
    _step = step;
    [NSUserDefaults.standardUserDefaults setInteger:step forKey:KGOnboardingStepKey];
    [NSUserDefaults.standardUserDefaults synchronize];
    [self renderStep];
}

- (void)clearStack {
    for (UIView *view in self.stack.arrangedSubviews) {
        [self.stack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
}

- (void)addTitle:(NSString *)title subtitle:(NSString *)subtitle {
    [self.stack addArrangedSubview:KGBetaLabel(title, 30, UIFontWeightSemibold, UIColor.whiteColor)];
    if (subtitle.length)
        [self.stack addArrangedSubview:KGBetaLabel(subtitle, 17, UIFontWeightRegular,
                                                   [UIColor colorWithWhite:0.72 alpha:1])];
}

- (void)renderStep {
    [self clearStack];
    NSString *progress = [NSString stringWithFormat:@"STEP %ld / 5", (long)(self.step + 1)];
    [self.stack addArrangedSubview:KGBetaLabel(progress, 12, UIFontWeightSemibold,
                                               [UIColor colorWithWhite:0.5 alpha:1])];
    switch (self.step) {
        case 0: [self renderWelcome]; break;
        case 1: [self renderConsent]; break;
        case 2: [self renderFirmware]; break;
        case 3: [self renderSigning]; break;
        default: [self renderDone]; break;
    }
    UIAccessibilityPostNotification(UIAccessibilityScreenChangedNotification, nil);
}

- (void)renderWelcome {
    [self addTitle:KGBetaText(@"KAGURA クローズドβ", @"KAGURA Closed Beta")
          subtitle:KGBetaText(@"ようこそ。このβは診断情報の送信と引き換えに、開発中の KAGURA を一足先に試せます。",
                              @"Welcome. This beta lets you try KAGURA early in exchange for diagnostics.")];
    NSString *body = KGBetaText(
        [NSString stringWithFormat:
            @"βの終了日: %@\n残り %ld 日\n\n"
             "・KAGURA はサンドボックス内で SpringBoard をホストする実験的な環境です。\n"
             "・動作の保証はありません。大切なデータのバックアップを取ってください。\n"
             "・診断情報の送信はβ参加の条件です。\n"
             "・期限を過ぎるとホーム画面は起動しません。",
            KGBetaExpiryText(), (long)[KGBetaPolicy daysRemaining]],
        [NSString stringWithFormat:
            @"Beta ends: %@\n%ld days remaining\n\n"
             "• KAGURA hosts SpringBoard inside a sandbox. It is experimental.\n"
             "• There is no stability guarantee. Back up important data.\n"
             "• Sending diagnostics is a condition of participation.\n"
             "• The home screen will not start after the expiry date.",
            KGBetaExpiryText(), (long)[KGBetaPolicy daysRemaining]]);
    [self.stack addArrangedSubview:KGBetaLabel(body, 16, UIFontWeightRegular, UIColor.whiteColor)];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"次へ", @"Continue"),
        UIColor.systemBlueColor, self, @selector(nextStep))];
}

- (void)renderConsent {
    [self addTitle:KGBetaText(@"診断情報の送信", @"Diagnostics")
          subtitle:KGBetaText(@"βの改善のために、匿名の利用状況とクラッシュ情報を送信します。",
                              @"We send anonymous usage and crash information to improve the beta.")];
    NSString *body = KGBetaText(
        @"送信するもの:\n"
         "・アプリのバージョン / ビルド番号\n"
         "・iOS のバージョン / 端末モデル\n"
         "・firmware のバージョン\n"
         "・オンボーディング、firmware 導入、アプリ起動、フォルダ操作などのイベント\n"
         "・クラッシュ時のシグナルと簡単な情報\n"
         "・導入済み tweak の bundle ID とバージョン\n\n"
         "送信しないもの:\n"
         "・氏名、Apple ID、入力内容、クリップボード、広告ID、位置情報\n\n"
         "同意しない場合、このβは利用できません。",
        @"What we send:\n"
         "• App version / build\n"
         "• iOS version / device model\n"
         "• Firmware version\n"
         "• Events such as onboarding, firmware import, app launches and folder use\n"
         "• Crash signal and a short summary\n"
         "• Installed tweak bundle IDs and versions\n\n"
         "What we never send:\n"
         "• Name, Apple ID, typed content, clipboard, advertising ID, location\n\n"
         "If you do not agree, you cannot use this beta.");
    [self.stack addArrangedSubview:KGBetaLabel(body, 15, UIFontWeightRegular,
                                               [UIColor colorWithWhite:0.86 alpha:1])];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"同意して続ける", @"Agree and continue"),
        UIColor.systemGreenColor, self, @selector(acceptConsent))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"同意しない", @"Do not agree"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(declineConsent))];
}

- (void)renderFirmware {
    [self addTitle:KGBetaText(@"Firmware", @"Firmware")
          subtitle:KGBetaText(@"Procursus bootstrap を含む KAGURA firmware ZIP を導入します。",
                              @"Install the KAGURA firmware ZIP, including the Procursus bootstrap.")];
    NSDictionary *info = [KGEnvironmentStore firmwareInfo];
    NSString *status = info ? [NSString stringWithFormat:KGBetaText(@"インストール済み: %@", @"Installed: %@"),
                               info[@"version"] ?: @"?"] : KGBetaText(@"未導入", @"Not installed");
    [self.stack addArrangedSubview:KGBetaLabel(status, 16, UIFontWeightSemibold,
                                               info ? UIColor.systemGreenColor : UIColor.systemOrangeColor)];
    [self.stack addArrangedSubview:KGBetaLabel(KGBetaText(
        @"1. Discord のβチャンネル、または URL から KAGURA-firmware-*.zip を取得します。\n"
         "2. 「ZIPを選択」でファイルを選ぶか、「URLからダウンロード」に URL を入力します。\n"
         "3. 完了まで数分かかることがあります。",
        @"1. Get KAGURA-firmware-*.zip from the beta Discord, or from a URL.\n"
         "2. Tap “Choose ZIP”, or “Download from URL” and paste the URL.\n"
         "3. Import can take a few minutes."), 15, UIFontWeightRegular,
        [UIColor colorWithWhite:0.86 alpha:1])];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"ログを見る", @"View logs"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(showLogs))];
    if (self.importing) {
        UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        spinner.color = UIColor.whiteColor;
        [spinner startAnimating];
        [self.stack addArrangedSubview:spinner];
        NSString *busyText = self.downloading ? KGBetaText(@"ダウンロード中…", @"Downloading…")
                                             : KGBetaText(@"導入中…", @"Importing…");
        [self.stack addArrangedSubview:KGBetaLabel(busyText, 15,
                                                   UIFontWeightRegular, UIColor.whiteColor)];
        return;
    }
    if (KGBETA_FIRMWARE_URL.length)
        [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"Discordを開く", @"Open Discord"),
            UIColor.systemIndigoColor, self, @selector(openFirmwareURL))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"ZIPを選択", @"Choose ZIP"),
        UIColor.systemBlueColor, self, @selector(pickFirmware))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"URLからダウンロード", @"Download from URL"),
        UIColor.systemTealColor, self, @selector(promptFirmwareURL))];
    BOOL ready = info != nil && ![[KGEnvironmentStore bootError] hasPrefix:@"Firmware"];
    if (ready)
        [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"次へ", @"Continue"),
            UIColor.systemGreenColor, self, @selector(nextStep))];
    NSString *error = [KGEnvironmentStore bootError];
    if (error.length && [error hasPrefix:@"Firmware"])
        [self.stack addArrangedSubview:KGBetaLabel(error, 13, UIFontWeightRegular, UIColor.systemOrangeColor)];
}

- (void)renderSigning {
    [self addTitle:KGBetaText(@"署名ID", @"Signing identity")
          subtitle:KGBetaText(@"AltStore / SideStore の証明書、または .p12 をインポートします。",
                              @"Import an AltStore / SideStore certificate or a .p12 file.")];
    NSDictionary *info = [KGEnvironmentStore signingInfo];
    NSString *status = info ? [NSString stringWithFormat:@"%@ / %@", info[@"name"] ?: @"?", info[@"team"] ?: @"?"]
                            : KGBetaText(@"未設定", @"Not configured");
    [self.stack addArrangedSubview:KGBetaLabel(status, 16, UIFontWeightSemibold,
                                               info ? UIColor.systemGreenColor : UIColor.systemOrangeColor)];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"p12をインポート", @"Import p12"),
        UIColor.systemBlueColor, self, @selector(pickIdentity))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"SideStoreからインポート", @"Import from SideStore"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(importFromSideStore))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"AltStoreからインポート", @"Import from AltStore"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(importFromAltStore))];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"ログを見る", @"View logs"),
        [UIColor colorWithWhite:0.24 alpha:1], self, @selector(showLogs))];
    BOOL signingReady = [KGEnvironmentStore hasImportedIdentity] || [KGEnvironmentStore bootError] == nil;
    if (signingReady)
        [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"次へ", @"Continue"),
            UIColor.systemGreenColor, self, @selector(nextStep))];
}

- (void)renderDone {
    [self addTitle:KGBetaText(@"準備完了", @"Ready")
          subtitle:KGBetaText(@"KAGURA のホーム画面を起動します。", @"Starting the KAGURA home screen.")];
    NSString *body = KGBetaText(
        [NSString stringWithFormat:@"β終了日: %@\n残り %ld 日\n診断情報: 送信します",
            KGBetaExpiryText(), (long)[KGBetaPolicy daysRemaining]],
        [NSString stringWithFormat:@"Beta ends: %@\n%ld days remaining\nDiagnostics: enabled",
            KGBetaExpiryText(), (long)[KGBetaPolicy daysRemaining]]);
    [self.stack addArrangedSubview:KGBetaLabel(body, 15, UIFontWeightRegular,
                                               [UIColor colorWithWhite:0.86 alpha:1])];
    NSString *error = [KGEnvironmentStore bootError];
    if (error.length) {
        [self.stack addArrangedSubview:KGBetaLabel(
            KGBetaText([NSString stringWithFormat:@"まだ準備ができていません: %@", error],
                       [NSString stringWithFormat:@"Setup is not complete: %@", error]),
            14, UIFontWeightRegular, UIColor.systemOrangeColor)];
        [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"最初からやり直す", @"Restart setup"),
            [UIColor colorWithWhite:0.24 alpha:1], self, @selector(restartSetup))];
        return;
    }
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"KAGURAをはじめる", @"Start KAGURA"),
        UIColor.systemGreenColor, self, @selector(finish))];
}

- (void)nextStep {
    if (self.step < 4) self.step = self.step + 1;
}

- (void)restartSetup {
    self.step = 0;
}

- (void)acceptConsent {
    [KGTelemetry setConsent:YES];
    self.step = 2;
}

- (void)declineConsent {
    [KGTelemetry setConsent:NO];
    [self clearStack];
    [self addTitle:KGBetaText(@"βには参加できません", @"Beta unavailable")
          subtitle:KGBetaText(@"診断情報の送信に同意しない場合、このβは利用できません。",
                              @"This beta requires diagnostics consent.")];
    [self.stack addArrangedSubview:KGBetaLabel(KGBetaText(
        @"アプリを削除するか、同意画面に戻ってください。",
        @"Delete the app, or return to the consent screen."), 15, UIFontWeightRegular,
        [UIColor colorWithWhite:0.86 alpha:1])];
    [self.stack addArrangedSubview:KGBetaButton(KGBetaText(@"同意画面に戻る", @"Back to consent"),
        UIColor.systemBlueColor, self, @selector(backToConsent))];
}

- (void)backToConsent { self.step = 1; }

- (void)openFirmwareURL {
    NSURL *url = [NSURL URLWithString:KGBETA_FIRMWARE_URL];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

- (void)showLogs {
    KGLogViewController *logs = [KGLogViewController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:logs];
    nav.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:nav animated:YES completion:nil];
}

- (void)pickFirmware {
    if (self.importing) return;
    self.pickingFirmware = YES;
    UTType *type = [UTType typeWithFilenameExtension:@"zip"] ?: UTTypeZIP;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[type] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)promptFirmwareURL {
    if (self.importing) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:
        KGBetaText(@"ファームウェアのURL", @"Firmware URL")
        message:KGBetaText(@"KAGURA-firmware-*.zip の URL を入力してください。",
                           @"Enter the URL of a KAGURA firmware ZIP.")
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = @"https://example.com/KAGURA-firmware.zip";
        field.keyboardType = UIKeyboardTypeURL;
        field.autocapitalizationType = UITextAutocapitalizationTypeNone;
        field.autocorrectionType = UITextAutocorrectionTypeNo;
        field.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:KGBetaText(@"キャンセル", @"Cancel")
        style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    __weak UIAlertController *weakAlert = alert;
    [alert addAction:[UIAlertAction actionWithTitle:KGBetaText(@"ダウンロード", @"Download")
        style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSString *text = [weakAlert.textFields.firstObject.text
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSURL *url = text.length ? [NSURL URLWithString:text] : nil;
        if (![KGFirmwareDownload isSupportedURL:url]) {
            [weakSelf alert:KGBetaText(@"URLが正しくありません", @"Invalid URL")
                    message:KGBetaText(@"http:// または https:// の URL を入力してください。",
                                       @"Enter an http:// or https:// URL without credentials.")];
            return;
        }
        [weakSelf downloadFirmwareFromURL:url];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)downloadFirmwareFromURL:(NSURL *)url {
    self.downloading = YES;
    self.importing = YES;
    [self renderStep];
    __weak typeof(self) weakSelf = self;
    [KGFirmwareDownload downloadFromURL:url completion:^(NSURL *fileURL, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) self = weakSelf;
            if (!self) {
                if (fileURL) [NSFileManager.defaultManager removeItemAtURL:fileURL error:nil];
                return;
            }
            if (!fileURL) {
                self.downloading = NO;
                self.importing = NO;
                [self renderStep];
                [self alert:KGBetaText(@"ダウンロード失敗", @"Download failed")
                    message:error.localizedDescription ?: KGBetaText(@"URLを確認してください。", @"Check the URL.")];
                return;
            }
            self.downloading = NO;
            [self importFirmwareAtURL:fileURL];
        });
    }];
}

- (void)pickIdentity {
    if (self.importing) return;
    self.pickingFirmware = NO;
    // Let the import path validate the file. Keychain exports can carry a UTI
    // the p12 type does not match, which makes the picker hide the file.
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (NSURL *)copyToStaging:(NSURL *)url {
    BOOL access = [url startAccessingSecurityScopedResource];
    NSString *name = url.lastPathComponent.length ? url.lastPathComponent : @"import.bin";
    NSString *destination = [NSTemporaryDirectory() stringByAppendingPathComponent:name];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm removeItemAtPath:destination error:nil];
    NSError *error = nil;
    BOOL ok = [fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:destination] error:&error];
    if (access) [url stopAccessingSecurityScopedResource];
    if (!ok) {
        [self alert:KGBetaText(@"読み込み失敗", @"Import failed") message:error.localizedDescription];
        return nil;
    }
    return [NSURL fileURLWithPath:destination];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSURL *local = [self copyToStaging:url];
    if (!local) return;
    if (self.pickingFirmware) [self importFirmwareAtURL:local];
    else [self promptPasswordForIdentity:local];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    self.pickingFirmware = NO;
}

- (void)importFirmwareAtURL:(NSURL *)url {
    self.importing = YES;
    [self renderStep];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        BOOL ok = [KGEnvironmentStore importFirmware:url error:&error];
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [KGTelemetry logEvent:@"firmware_import" props:@{
                @"ok": @(ok), @"error": error.localizedDescription ?: @"" }];
            [KGBetaPolicy writeStatus];
            if (ok) self.step = 3;
            else [self renderStep];
            if (!ok) [self alert:KGBetaText(@"Firmware 導入失敗", @"Firmware import failed")
                          message:error.localizedDescription ?: KGBetaText(@"ZIPを確認してください。", @"Check the ZIP.")];
        });
    });
}

- (void)promptPasswordForIdentity:(NSURL *)url {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:KGBetaText(@"p12のパスワード", @"p12 password")
        message:KGBetaText(@"証明書のパスワードを入力してください。", @"Enter the certificate password.")
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) { field.secureTextEntry = YES; }];
    [alert addAction:[UIAlertAction actionWithTitle:KGBetaText(@"キャンセル", @"Cancel") style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:KGBetaText(@"インポート", @"Import") style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) {
            [weakSelf importIdentityAtURL:url password:alert.textFields.firstObject.text ?: @""];
        }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)importIdentityAtURL:(NSURL *)url password:(NSString *)password {
    self.importing = YES;
    [self renderStep];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSData *data = [NSData dataWithContentsOfURL:url];
        NSError *error = nil;
        BOOL ok = data && [KGEnvironmentStore importIdentity:data password:password
                                            method:@"manual_p12" report:NULL error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.importing = NO;
            [KGBetaPolicy writeStatus];
            if (ok) self.step = 4;
            else [self renderStep];
            if (!ok) [self alert:KGBetaText(@"署名IDのインポート失敗", @"Identity import failed")
                          message:error.localizedDescription ?: KGBetaText(@"p12とパスワードを確認してください。", @"Check the p12 and password.")];
        });
    });
}

- (void)importFromSideStore { [self importFromStore:@"sidestore"]; }
- (void)importFromAltStore { [self importFromStore:@"altstore-classic"]; }

- (void)importFromStore:(NSString *)scheme {
    NSString *source = [scheme hasPrefix:@"altstore"] ? @"altstore" : scheme;
    // The callback template is assembled from a literal so the percent-encoding
    // stays readable and matches the kagura scheme registered in AppInfo.plist.
    NSString *callbackScheme = KGAppURLScheme();
    NSString *template = [NSString stringWithFormat:
        @"%@%%3A%%2F%%2Fcertificate%%3Fcert%%3D%%24%%28BASE64_CERT%%29"
         "%%26password%%3D%%24%%28PASSWORD%%29%%26source%%3D%@", callbackScheme, source];
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@://certificate?callback_template=%@", scheme, template]];
    __weak typeof(self) weakSelf = self;
    [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
        if (success) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf alert:KGBetaText(@"ストアを開けません", @"Could not open the store")
                     message:KGBetaText(@"AltStore / SideStore をインストールしてから再試行してください。",
                                       @"Install AltStore / SideStore and try again.")];
        });
    }];
}

- (void)finish {
    [KGOnboardingController markCompleted];
    [KGTelemetry logEvent:@"onboarding_done"];
    [KGBetaPolicy writeStatus];
    [KGTelemetry flush];
    void (^continuation)(void) = self.continuation;
    self.continuation = nil;
    [self dismissViewControllerAnimated:YES completion:continuation];
}

- (void)alert:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:KGBetaText(@"OK", @"OK") style:UIAlertActionStyleDefault handler:nil]];
    [self presentAlertWhenReady:alert attempts:8];
}
- (void)presentAlertWhenReady:(UIAlertController *)alert attempts:(int)attempts {
    UIViewController *presenter = self;
    while (presenter.presentedViewController &&
           !presenter.presentedViewController.isBeingDismissed &&
           ![presenter.presentedViewController isKindOfClass:UIAlertController.class])
        presenter = presenter.presentedViewController;
    if (presenter.presentedViewController) {
        if (attempts > 0)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [self presentAlertWhenReady:alert attempts:attempts - 1];
            });
        return;
    }
    [presenter presentViewController:alert animated:YES completion:nil];
}

@end
