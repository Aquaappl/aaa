#import "KGLogViewController.h"

static const NSUInteger KGLogTailBytes = 200 * 1024;

static NSArray<NSDictionary<NSString *, NSString *> *> *KGLogSources(void) {
    NSString *home = NSHomeDirectory();
    NSString *tmp = NSTemporaryDirectory() ?: [home stringByAppendingPathComponent:@"tmp"];
    NSString *bindfs = [home stringByAppendingPathComponent:@"Documents/bindfs"];
    return @[
        @{@"title": @"Host", @"path": [tmp stringByAppendingPathComponent:@"kagura.log"]},
        @{@"title": @"Exec", @"path": [bindfs stringByAppendingPathComponent:@"eblog.txt"]},
        @{@"title": @"Setup", @"path": [home stringByAppendingPathComponent:@"Library/Application Support/KAGURA/setup.log"]},
        @{@"title": @"Postinst", @"path": [bindfs stringByAppendingPathComponent:@"var/jb/var/log/kagura-postinst.log"]},
        @{@"title": @"Apt", @"path": [bindfs stringByAppendingPathComponent:@"var/jb/var/log/apt/term.log"]},
        @{@"title": @"Guest out", @"path": [tmp stringByAppendingPathComponent:@"apex-apt-run.log"]},
    ];
}

static NSString *KGReadTail(NSString *path) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *attrs = [fm attributesOfItemAtPath:path error:nil];
    if (!attrs) return [NSString stringWithFormat:@"(no log yet)\n%@\n", path];
    unsigned long long size = [attrs[NSFileSize] unsignedLongLongValue];
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!handle) return [NSString stringWithFormat:@"(cannot open)\n%@\n", path];
    unsigned long long want = MIN(size, (unsigned long long)KGLogTailBytes);
    NSString *text = nil;
    @try {
        if (size > want) [handle seekToFileOffset:size - want];
        NSData *data = [handle readDataToEndOfFile];
        text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (!text) text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
    } @catch (__unused NSException *e) {
        text = nil;
    } @finally {
        [handle closeFile];
    }
    if (!text) text = [NSString stringWithFormat:@"(read failed)\n%@\n", path];
    // Binary package payloads and control bytes can land in diagnostic logs.
    // Keep printable ASCII, newlines/tabs, and all multi-byte text.
    NSMutableCharacterSet *readable = [NSMutableCharacterSet new];
    [readable addCharactersInRange:NSMakeRange(0x20, 0x7F - 0x20)];
    [readable addCharactersInString:@"\n\r\t"];
    [readable addCharactersInRange:NSMakeRange(0xA0, 0x10FFFF - 0xA0)];
    text = [[text componentsSeparatedByCharactersInSet:readable.invertedSet]
        componentsJoinedByString:@""];
    NSArray<NSString *> *lines = [text componentsSeparatedByString:@"\n"];
    if (lines.count > 2000) {
        text = [[lines subarrayWithRange:NSMakeRange(lines.count - 2000, 2000)]
            componentsJoinedByString:@"\n"];
    }
    if (size > want) text = [@"…(older lines truncated)…\n" stringByAppendingString:text];
    return text;
}

@interface KGLogViewController ()
@property (nonatomic, copy) NSArray<NSDictionary<NSString *, NSString *> *> *sources;
@property (nonatomic, strong) UISegmentedControl *sourceControl;
@property (nonatomic, strong) UITextView *textView;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UISwitch *followSwitch;
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic, copy) NSString *lastText;
@end

@implementation KGLogViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Logs";
    self.view.backgroundColor = UIColor.blackColor;
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    self.sources = KGLogSources();

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self action:@selector(done)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemAction target:self action:@selector(share)];

    self.sourceControl = [[UISegmentedControl alloc] initWithItems:
        [self.sources valueForKey:@"title"]];
    self.sourceControl.selectedSegmentIndex = 0;
    self.sourceControl.selectedSegmentTintColor = UIColor.systemBlueColor;
    self.sourceControl.accessibilityLabel = @"Log source";
    [self.sourceControl setTitleTextAttributes:@{NSFontAttributeName: [UIFont systemFontOfSize:11]}
                                      forState:UIControlStateNormal];
    [self.sourceControl addTarget:self action:@selector(sourceChanged)
                 forControlEvents:UIControlEventValueChanged];

    self.statusLabel = [UILabel new];
    self.statusLabel.textColor = [UIColor colorWithWhite:0.6 alpha:1];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.statusLabel.numberOfLines = 1;
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;

    self.followSwitch = [UISwitch new];
    self.followSwitch.on = YES;
    self.followSwitch.accessibilityLabel = @"Follow log tail";
    UILabel *followLabel = [UILabel new];
    followLabel.text = @"Follow";
    followLabel.textColor = UIColor.whiteColor;
    followLabel.font = [UIFont systemFontOfSize:13];

    UIButton *copy = [UIButton buttonWithType:UIButtonTypeSystem];
    [copy setTitle:@"Copy" forState:UIControlStateNormal];
    copy.titleLabel.font = [UIFont systemFontOfSize:13];
    [copy addTarget:self action:@selector(copyAll) forControlEvents:UIControlEventTouchUpInside];
    UIButton *reload = [UIButton buttonWithType:UIButtonTypeSystem];
    [reload setTitle:@"Reload" forState:UIControlStateNormal];
    reload.titleLabel.font = [UIFont systemFontOfSize:13];
    [reload addTarget:self action:@selector(reloadLog) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *controls = [[UIStackView alloc] initWithArrangedSubviews:
        @[copy, reload, [UIView new], followLabel, self.followSwitch]];
    controls.axis = UILayoutConstraintAxisHorizontal;
    controls.spacing = 8;
    controls.alignment = UIStackViewAlignmentCenter;

    self.textView = [UITextView new];
    self.textView.backgroundColor = UIColor.blackColor;
    self.textView.textColor = [UIColor colorWithWhite:0.9 alpha:1];
    self.textView.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
    self.textView.editable = NO;
    self.textView.selectable = YES;
    self.textView.alwaysBounceVertical = YES;
    self.textView.textContainerInset = UIEdgeInsetsMake(6, 4, 6, 4);
    self.textView.accessibilityLabel = @"Log";
    [self.textView setContentCompressionResistancePriority:UILayoutPriorityDefaultLow
                                                 forAxis:UILayoutConstraintAxisVertical];
    [self.textView.heightAnchor constraintGreaterThanOrEqualToConstant:180].active = YES;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:
        @[self.sourceControl, self.statusLabel, controls, self.textView]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 8;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:safe.topAnchor constant:10],
        [stack.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [stack.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [stack.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-10],
    ]];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self reloadLog];
    [self.timer invalidate];
    __weak typeof(self) weakSelf = self;
    self.timer = [NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(__unused NSTimer *timer) {
        [weakSelf reloadLog];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.timer forMode:NSRunLoopCommonModes];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.timer invalidate];
    self.timer = nil;
}

- (void)done {
    UIViewController *target = self.navigationController ?: self;
    [target dismissViewControllerAnimated:YES completion:nil];
}

- (void)sourceChanged {
    self.lastText = nil;
    [self reloadLog];
}

- (void)reloadLog {
    NSInteger index = self.sourceControl.selectedSegmentIndex;
    if (index < 0 || (NSUInteger)index >= self.sources.count) return;
    NSDictionary<NSString *, NSString *> *source = self.sources[(NSUInteger)index];
    NSString *path = source[@"path"];
    NSString *text = KGReadTail(path);
    self.statusLabel.text = [NSString stringWithFormat:@"%@ · %@",
        source[@"title"], path.lastPathComponent];
    if ([text isEqualToString:self.lastText ?: @""]) return;

    CGPoint offset = self.textView.contentOffset;
    CGSize size = self.textView.contentSize;
    CGFloat bottom = offset.y + self.textView.bounds.size.height;
    BOOL atBottom = size.height <= self.textView.bounds.size.height + 24 ||
                    bottom >= size.height - 24;
    self.textView.text = text;
    self.lastText = text;
    if (self.followSwitch.isOn || atBottom) {
        if (self.textView.text.length)
            [self.textView scrollRangeToVisible:NSMakeRange(self.textView.text.length - 1, 1)];
    } else {
        self.textView.contentOffset = offset;
    }
}

- (void)copyAll {
    UIPasteboard.generalPasteboard.string = self.textView.text ?: @"";
    UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, @"Log copied");
}

- (void)share {
    NSMutableString *report = [NSMutableString string];
    [report appendFormat:@"KAGURA logs\nGenerated: %@\n\n", [NSDate date]];
    for (NSDictionary<NSString *, NSString *> *source in self.sources) {
        [report appendFormat:@"===== %@ (%@) =====\n", source[@"title"], source[@"path"]];
        [report appendString:KGReadTail(source[@"path"])];
        [report appendString:@"\n\n"];
    }
    NSString *destination = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-logs.txt"];
    if (![report writeToFile:destination atomically:YES encoding:NSUTF8StringEncoding error:nil]) {
        UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, @"Could not prepare logs");
        return;
    }
    UIActivityViewController *share = [[UIActivityViewController alloc]
        initWithActivityItems:@[[NSURL fileURLWithPath:destination]] applicationActivities:nil];
    share.popoverPresentationController.sourceView = self.view;
    share.popoverPresentationController.sourceRect = self.view.bounds;
    [self presentViewController:share animated:YES completion:nil];
}

@end
