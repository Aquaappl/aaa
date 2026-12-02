//
//  KGStatusBar.m
//  KAGURA
//
//  Replica status bar for the SpringBoard home: time (left), cellular bars, Wi-Fi and battery
//  (right), all fed from real device state:
//    - time    : NSDateFormatter with the short time style (follows the 12/24-hour setting)
//    - battery : UIDevice battery monitoring (level, charging state)
//    - network : getifaddrs() interface list (Wi-Fi / cellular in use)
//
//  The system status bar is hidden on the home window by KGStatusBarHostVC.
//

#import "KGStatusBar.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <os/log.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <mach-o/dyld.h>

static void KGStatusLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGStatus] %{public}@", message);
}

// ---------------------------------------------------------------------------------------------
// Host view controller: no system status bar (the replica draws it)
// ---------------------------------------------------------------------------------------------
@implementation KGStatusBarHostVC
- (BOOL)prefersStatusBarHidden { return YES; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (BOOL)prefersHomeIndicatorAutoHidden { return NO; }
@end

// ---------------------------------------------------------------------------------------------
// Drawn pieces
// ---------------------------------------------------------------------------------------------
@interface KGBatteryView : UIView
@property (nonatomic, assign) CGFloat level;                        // 0..1
@property (nonatomic, assign) UIDeviceBatteryState batteryState;
@property (nonatomic, assign) BOOL showPercent;
@property (nonatomic, copy) NSString *percentText;
@end

@implementation KGBatteryView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    self.backgroundColor = [UIColor clearColor];
    self.opaque = NO;
    self.contentMode = UIViewContentModeRedraw;
    return self;
}
- (void)setLevel:(CGFloat)level { _level = level; [self setNeedsDisplay]; }
- (void)setBatteryState:(UIDeviceBatteryState)s { _batteryState = s; [self setNeedsDisplay]; }
- (void)setPercentText:(NSString *)t { _percentText = [t copy]; [self setNeedsDisplay]; }

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    CGFloat h = self.bounds.size.height;
    CGFloat bodyW = 25.0;
    CGFloat bodyH = 12.5;
    CGFloat bodyY = (h - bodyH) / 2.0;
    CGFloat radius = 3.6;
    UIColor *outline = [UIColor colorWithWhite:1.0 alpha:0.55];

    // body
    UIBezierPath *body = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(0.5, bodyY + 0.5, bodyW - 1, bodyH - 1)
                                                        cornerRadius:radius];
    body.lineWidth = 1.0;
    [outline setStroke];
    [body stroke];

    // nub
    UIBezierPath *nub = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(bodyW + 0.5, bodyY + bodyH * 0.32, 2.0, bodyH * 0.36)
                                                       cornerRadius:1.0];
    [[UIColor colorWithWhite:1.0 alpha:0.55] setFill];
    [nub fill];

    // fill
    CGFloat inset = 2.0;
    CGFloat fillW = (bodyW - inset * 2) * MAX(0.0, MIN(1.0, self.level));
    if (fillW > 0.5) {
        UIColor *fill = [UIColor whiteColor];
        if (self.batteryState == UIDeviceBatteryStateCharging || self.batteryState == UIDeviceBatteryStateFull) {
            fill = [UIColor colorWithRed:0.30 green:0.85 blue:0.40 alpha:1.0];
        } else if (self.level <= 0.2) {
            fill = [UIColor colorWithRed:1.00 green:0.35 blue:0.30 alpha:1.0];
        }
        [fill setFill];
        UIBezierPath *f = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(inset, bodyY + inset, fillW, bodyH - inset * 2)
                                                         cornerRadius:1.6];
        [f fill];
    }

    // charging bolt
    if (self.batteryState == UIDeviceBatteryStateCharging) {
        CGFloat cx = bodyW / 2.0;
        UIBezierPath *bolt = [UIBezierPath bezierPath];
        [bolt moveToPoint:CGPointMake(cx + 2.2, bodyY + 1.4)];
        [bolt addLineToPoint:CGPointMake(cx - 2.6, bodyY + bodyH * 0.55)];
        [bolt addLineToPoint:CGPointMake(cx - 0.2, bodyY + bodyH * 0.55)];
        [bolt addLineToPoint:CGPointMake(cx - 2.2, bodyY + bodyH - 1.4)];
        [bolt addLineToPoint:CGPointMake(cx + 2.6, bodyY + bodyH * 0.45)];
        [bolt addLineToPoint:CGPointMake(cx + 0.2, bodyY + bodyH * 0.45)];
        [bolt closePath];
        [[UIColor colorWithWhite:0.08 alpha:0.85] setFill];
        [bolt fill];
    }

    // percentage (only when the caller wants it; iOS keeps it in Settings, we show it for clarity)
    if (self.showPercent && self.percentText.length) {
        NSDictionary *attrs = @{
            NSFontAttributeName: [UIFont systemFontOfSize:11.5 weight:UIFontWeightSemibold],
            NSForegroundColorAttributeName: [UIColor colorWithWhite:1.0 alpha:0.92],
        };
        CGSize size = [self.percentText sizeWithAttributes:attrs];
        CGFloat x = bodyW + 6.0;
        [self.percentText drawAtPoint:CGPointMake(x, (h - size.height) / 2.0) withAttributes:attrs];
    }
    (void)ctx;
}

// The view is wider than the battery body when the percentage is shown.
- (CGSize)intrinsicContentSize {
    CGFloat w = 25.0 + 2.0;
    if (self.showPercent && self.percentText.length) {
        NSDictionary *attrs = @{ NSFontAttributeName: [UIFont systemFontOfSize:11.5 weight:UIFontWeightSemibold] };
        w += 6.0 + [self.percentText sizeWithAttributes:attrs].width;
    }
    return CGSizeMake(w, 14.0);
}
@end

// ---------------------------------------------------------------------------------------------
@interface KGSignalView : UIView
@property (nonatomic, assign) NSInteger bars;   // 1..4
@property (nonatomic, assign) BOOL active;
@end

@implementation KGSignalView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    self.backgroundColor = [UIColor clearColor];
    self.opaque = NO;
    return self;
}
- (void)setBars:(NSInteger)bars { _bars = bars; [self setNeedsDisplay]; }
- (void)setActive:(BOOL)active { _active = active; [self setNeedsDisplay]; }
- (void)drawRect:(CGRect)rect {
    CGFloat w = self.bounds.size.width, h = self.bounds.size.height;
    CGFloat gap = 2.0;
    CGFloat barW = (w - gap * 3.0) / 4.0;
    for (NSInteger i = 0; i < 4; i++) {
        CGFloat barH = h * (0.36 + 0.2 * i);
        CGRect r = CGRectMake(i * (barW + gap), h - barH, barW, barH);
        UIBezierPath *p = [UIBezierPath bezierPathWithRoundedRect:r cornerRadius:barW / 2.4];
        BOOL filled = self.active && (i < MAX(1, self.bars));
        UIColor *c = filled ? [UIColor colorWithWhite:1.0 alpha:0.95] : [UIColor colorWithWhite:1.0 alpha:0.35];
        [c setFill];
        [p fill];
    }
}
@end

// ---------------------------------------------------------------------------------------------
@interface KGWiFiView : UIView
@property (nonatomic, assign) BOOL active;
@end

@implementation KGWiFiView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    self.backgroundColor = [UIColor clearColor];
    self.opaque = NO;
    return self;
}
- (void)setActive:(BOOL)active { _active = active; [self setNeedsDisplay]; }
- (void)drawRect:(CGRect)rect {
    CGFloat w = self.bounds.size.width, h = self.bounds.size.height;
    UIColor *c = [UIColor colorWithWhite:1.0 alpha:self.active ? 0.95 : 0.35];
    [c setStroke];
    [c setFill];
    CGPoint center = CGPointMake(w / 2.0, h * 0.86);
    CGFloat radii[3] = { h * 0.24, h * 0.46, h * 0.68 };
    for (int i = 0; i < 3; i++) {
        CGFloat r = radii[i];
        UIBezierPath *arc = [UIBezierPath bezierPathWithArcCenter:center radius:r
                                                          startAngle:M_PI * 1.25 endAngle:M_PI * 1.75
                                                           clockwise:YES];
        arc.lineWidth = 2.0;
        arc.lineCapStyle = kCGLineCapRound;
        [arc stroke];
    }
    CGFloat dot = 3.4;
    UIBezierPath *d = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(center.x - dot / 2.0, center.y - dot / 2.0, dot, dot)];
    [d fill];
}
@end

// ---------------------------------------------------------------------------------------------
// The bar
// ---------------------------------------------------------------------------------------------
@interface KGReplicaStatusBar ()
@property (nonatomic, strong) UILabel *timeLabel;
@property (nonatomic, strong) KGSignalView *signal;
@property (nonatomic, strong) KGWiFiView *wifi;
@property (nonatomic, strong) KGBatteryView *battery;
@property (nonatomic, strong) NSDateFormatter *timeFormatter;
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic, assign) BOOL onWiFi;
@property (nonatomic, assign) BOOL onCellular;
@end

@implementation KGReplicaStatusBar

+ (instancetype)installInView:(UIView *)hostView {
    if (!hostView) return nil;
    KGReplicaStatusBar *bar = [[KGReplicaStatusBar alloc] initWithFrame:CGRectMake(0, 0, hostView.bounds.size.width, 56)];
    bar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    bar.backgroundColor = [UIColor clearColor];
    bar.userInteractionEnabled = NO;      // never steal touches from the home screen
    [hostView addSubview:bar];
    [bar refresh];
    [bar startUpdates];
    KGStatusLog(@"installed (%.0fx%.0f) on %@", bar.bounds.size.width, bar.bounds.size.height, NSStringFromClass([hostView class]));
    return bar;
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    self.backgroundColor = [UIColor clearColor];
    self.clipsToBounds = NO;

    _timeFormatter = [NSDateFormatter new];
    _timeFormatter.dateStyle = NSDateFormatterNoStyle;
    _timeFormatter.timeStyle = NSDateFormatterShortStyle;

    _timeLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    _timeLabel.font = [UIFont systemFontOfSize:17.0 weight:UIFontWeightSemibold];
    _timeLabel.textColor = [UIColor whiteColor];
    _timeLabel.layer.shadowColor = [UIColor blackColor].CGColor;
    _timeLabel.layer.shadowOpacity = 0.35;
    _timeLabel.layer.shadowRadius = 1.0;
    _timeLabel.layer.shadowOffset = CGSizeMake(0, 1);
    [self addSubview:_timeLabel];

    _signal = [[KGSignalView alloc] initWithFrame:CGRectMake(0, 0, 17, 11)];
    _signal.bars = 4;
    [self addSubview:_signal];

    _wifi = [[KGWiFiView alloc] initWithFrame:CGRectMake(0, 0, 17, 12)];
    [self addSubview:_wifi];

    _battery = [[KGBatteryView alloc] initWithFrame:CGRectMake(0, 0, 27, 14)];
    _battery.showPercent = YES;
    [self addSubview:_battery];

    [[UIDevice currentDevice] setBatteryMonitoringEnabled:YES];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh)
                                                 name:UIDeviceBatteryLevelDidChangeNotification object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh)
                                                 name:UIDeviceBatteryStateDidChangeNotification object:nil];

    [self refreshInterfaceState];
    [self layoutItems];
    return self;
}

- (void)dealloc {
    [_timer invalidate];
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

// Wi-Fi / cellular presence from the interface list (POSIX, no Network.framework, no ARC objects):
// an up interface with an IPv4 address means that radio is carrying traffic.
- (void)refreshInterfaceState {
    BOOL wifi = NO, cell = NO;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
            if (strncmp(p->ifa_name, "en", 2) == 0) wifi = YES;
            else if (strncmp(p->ifa_name, "pdp_ip", 6) == 0) cell = YES;
        }
        freeifaddrs(ifa);
    }
    self.onWiFi = wifi;
    self.onCellular = cell;
}

- (void)layoutItems {
    CGFloat w = self.bounds.size.width, h = self.bounds.size.height;
    CGFloat margin = 30.0;
    CGSize timeSize = [_timeLabel sizeThatFits:CGSizeMake(200, h)];
    _timeLabel.frame = CGRectMake(margin, (h - timeSize.height) / 2.0 + 1.0, timeSize.width, timeSize.height);

    CGFloat right = w - margin;
    CGFloat cy = h / 2.0 + 1.0;
    [_battery sizeToFit];
    _battery.frame = CGRectMake(right - _battery.bounds.size.width, cy - 7.0, _battery.bounds.size.width, 14.0);
    right = _battery.frame.origin.x - 6.0;
    _wifi.frame = CGRectMake(right - 17.0, cy - 6.0, 17.0, 12.0);
    right = _wifi.frame.origin.x - 6.0;
    _signal.frame = CGRectMake(right - 17.0, cy - 5.5, 17.0, 11.0);
}

- (void)layoutSubviews {
    [super layoutSubviews];
    [self layoutItems];
}

- (void)startUpdates {
    if (_timer) return;
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(tick) userInfo:nil repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_timer forMode:NSRunLoopCommonModes];
}

- (void)tick {
    [self refresh];
}

- (void)refresh {
    [self refreshInterfaceState];
    NSDate *now = [NSDate date];
    NSString *time = [_timeFormatter stringFromDate:now];
    if (![time isEqualToString:_timeLabel.text]) {
        _timeLabel.text = time;
        [self layoutItems];
    }

    UIDevice *device = [UIDevice currentDevice];
    CGFloat level = device.batteryLevel;   // -1 when unknown
    if (level < 0) level = 1.0;
    _battery.level = level;
    _battery.batteryState = device.batteryState;
    _battery.percentText = [NSString stringWithFormat:@"%d%%", (int)lround(level * 100.0)];
    _battery.showPercent = device.batteryState != UIDeviceBatteryStateUnknown;

    // Cellular bars: no public API for signal strength, so show full bars when cellular carries the
    // traffic (the real SpringBoard reads the telephony status-bar data instead).
    _signal.active = self.onCellular;
    _signal.bars = 4;
    _wifi.active = self.onWiFi;
    [self layoutItems];
}

@end

#pragma mark - Real status bar

// Hosts UIKit's own status bar view with data we build from the device. The
// classes are private but present on iOS 27; every call is feature-checked so a
// missing class degrades to "nothing drawn" instead of a crash.
// getenv is rebound to the guest-scoped hook while a guest runs, so read the
// real process environment directly.
static BOOL KGStatusDebugEnabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        extern char **environ;
        const char *want = "KAGURA_STATUS_DEBUG=";
        size_t wl = strlen(want);
        enabled = 0;
        for (char **e = environ; e && *e; e++)
            if (!strncmp(*e, want, wl)) { enabled = 1; break; }
    }
    return enabled != 0;
}

static void KGStatusDebug(NSString *format, ...) {
    if (!KGStatusDebugEnabled()) return;
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-statusbar-debug.txt"];
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) {
        [data writeToFile:path atomically:NO];
    } else {
        @try { [handle seekToEndOfFile]; [handle writeData:data]; } @catch (__unused NSException *e) {}
        [handle closeFile];
    }
}

@implementation KGSystemStatusBar {
    UIView *_bar;
    BOOL _light;
    BOOL _barPrepared;
    BOOL _styleApplied;
    BOOL _sampledBackground;
    BOOL _forcedOnce;
    NSString *_lastSignature;
    NSTimeInterval _lastBackgroundSample;
    UIView *_legacyBattery;
    UIView *_legacyBatteryHost;
    NSTimer *_timer;
    NSDateFormatter *_timeFormatter;
}

+ (instancetype)installInView:(UIView *)hostView {
    if (!hostView) return nil;
    CGSize screen = UIScreen.mainScreen.bounds.size;
    CGFloat height = 54.0;
    @try {
        UIWindowScene *scene = hostView.window.windowScene ?: (UIWindowScene *)UIApplication.sharedApplication.windows.firstObject.windowScene;
        CGFloat measured = scene.statusBarManager.statusBarFrame.size.height;
        if (measured > 1) height = measured;
    } @catch (__unused NSException *exception) {}
    // Track the host's width rather than the screen's: the host is inset for
    // the always-on bottom bar, and a screen-wide bar drifted sideways against
    // it. FlexibleWidth then follows later host resizes.
    CGFloat width = hostView.bounds.size.width > 1 ? hostView.bounds.size.width : screen.width;
    KGSystemStatusBar *bar = [[KGSystemStatusBar alloc] initWithFrame:
        CGRectMake(0, 0, width, height)];
    bar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    bar.backgroundColor = UIColor.clearColor;
    bar.userInteractionEnabled = NO;      // never steal touches from the home screen
    [hostView addSubview:bar];
    [bar refresh];
    [bar startUpdates];
    return bar;
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    self.backgroundColor = UIColor.clearColor;
    self.clipsToBounds = NO;
    _light = YES;
    _timeFormatter = [NSDateFormatter new];
    _timeFormatter.dateStyle = NSDateFormatterNoStyle;
    _timeFormatter.timeStyle = NSDateFormatterShortStyle;
    [[UIDevice currentDevice] setBatteryMonitoringEnabled:YES];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh)
                                                 name:UIDeviceBatteryLevelDidChangeNotification object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh)
                                                 name:UIDeviceBatteryStateDidChangeNotification object:nil];
    return self;
}

- (void)dealloc {
    [_timer invalidate];
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)startUpdates {
    if (_timer) return;
    // The push itself is change-gated, so ticking every second is cheap and the
    // clock flips on the minute instead of up to 20 seconds late.
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(refresh)
                                           userInfo:nil repeats:YES];
    [[NSRunLoop mainRunLoop] addTimer:_timer forMode:NSRunLoopCommonModes];
}

- (BOOL)prepareBar {
    if (_barPrepared) return _bar != nil;
    _barPrepared = YES;
    Class barClass = NSClassFromString(@"UIStatusBar_Modern");
    SEL initSelector = NSSelectorFromString(@"_initWithFrame:showForegroundView:wantsServer:inProcessStateProvider:");
    if (!barClass || ![barClass instancesRespondToSelector:initSelector]) {
        KGStatusLog(@"UIStatusBar_Modern unavailable; no status bar");
        return NO;
    }
    @try {
        typedef id (*InitFn)(id, SEL, CGRect, BOOL, BOOL, id);
        _bar = ((InitFn)objc_msgSend)([barClass alloc], initSelector, self.bounds, YES, NO, nil);
        _bar.frame = self.bounds;
        _bar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        _bar.userInteractionEnabled = NO;
        [self addSubview:_bar];
        KGStatusLog(@"hosting UIStatusBar_Modern %@", _bar);
    } @catch (NSException *exception) {
        KGStatusLog(@"status bar init failed: %@", exception.reason);
        _bar = nil;
    }
    return _bar != nil;
}

- (void)setLightContent:(BOOL)lightContent {
    if (_light == lightContent) return;
    _light = lightContent;
    [self refresh];
}

- (void)applyStyle {
    // A bar that already drew its items ignores a later style request in some
    // builds, so rebuild it. Style changes are rare (app switch / wallpaper).
    if (_bar) {
        [_bar removeFromSuperview];
        _bar = nil;
        _barPrepared = NO;
        _forcedOnce = NO;
        if (![self prepareBar]) return;
    }
    Class requestClass = NSClassFromString(@"UIStatusBarStyleRequest");
    SEL setSelector = NSSelectorFromString(@"setStyleRequest:animationParameters:");
    SEL initSelector = NSSelectorFromString(@"initWithStyle:legibilityStyle:foregroundColor:");
    if (!requestClass || ![requestClass instancesRespondToSelector:initSelector] ||
        ![_bar respondsToSelector:setSelector]) return;
    @try {
        id request = ((id (*)(id, SEL, NSInteger, NSInteger, id))objc_msgSend)([requestClass alloc],
            initSelector, _light ? 1 : 0, 0, _light ? UIColor.whiteColor : UIColor.blackColor);
        if (request) ((void (*)(id, SEL, id, id))objc_msgSend)(_bar, setSelector, request, nil);
    } @catch (NSException *exception) {
        KGStatusLog(@"status bar style failed: %@", exception.reason);
    }
}

- (void)refreshInterfaceStateWithWiFi:(BOOL *)wifi cellular:(BOOL *)cellular {
    BOOL wifiActive = NO, cellActive = NO;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
            if (strncmp(p->ifa_name, "en", 2) == 0) wifiActive = YES;
            else if (strncmp(p->ifa_name, "pdp_ip", 6) == 0) cellActive = YES;
        }
        freeifaddrs(ifa);
    }
    if (wifi) *wifi = wifiActive;
    if (cellular) *cellular = cellActive;
}

- (id)disabledEntry {
    Class cls = NSClassFromString(@"STStatusBarDataEntry");
    SEL sel = NSSelectorFromString(@"disabledEntry");
    if (!cls || ![cls respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(cls, sel);
}

// Keeps the cellular item visible but with the requested number of bars. The
// item is removed only when there is no SIM at all; "no service" shows 0 bars.
- (id)cellularEntryWithBars:(NSInteger)bars carrier:(NSString *)carrier {
    Class cls = NSClassFromString(@"STStatusBarDataCellularEntry");
    SEL sel = NSSelectorFromString(@"entryWithType:stringValue:crossfadeStringValue:badgeStringValue:wifiCalling:callForwarding:showsSOSWhenDisabled:sosAvailable:isBootstrapCellular:status:lowDataMode:rawValue:displayValue:displayRawValue:");
    if (!cls || ![cls respondsToSelector:sel]) return nil;
    @try {
        return ((id (*)(id, SEL, NSInteger, id, id, id, BOOL, BOOL, BOOL, BOOL, BOOL,
                        NSInteger, BOOL, NSInteger, NSInteger, BOOL))objc_msgSend)(cls, sel,
            4, carrier ?: @"", nil, nil, NO, NO, NO, NO, NO, 1, NO, 0, bars, NO);
    } @catch (__unused NSException *exception) {
        return nil;
    }
}

- (id)timeEntryForDate:(NSDate *)date short:(BOOL)shortTime {
    Class cls = NSClassFromString(@"STStatusBarDataDateTimeEntry");
    SEL selector = NSSelectorFromString(shortTime ? @"entryForShortTimeWithDateValue:"
                                                  : @"entryForTimeWithDateValue:");
    if (!cls || ![cls respondsToSelector:selector]) return nil;
    @try {
        return ((id (*)(id, SEL, id))objc_msgSend)(cls, selector, date);
    } @catch (__unused NSException *exception) { return nil; }
}

- (id)batteryEntry {
    Class cls = NSClassFromString(@"STStatusBarDataBatteryEntry");
    SEL sel = NSSelectorFromString(@"entryWithCapacity:state:saverMode:prominentlyShowsDetailString:detailString:");
    if (!cls || ![cls respondsToSelector:sel]) return nil;
    UIDevice *device = UIDevice.currentDevice;
    // -1 means battery monitoring is unavailable in this process; keep the
    // static entry rather than drawing an empty battery.
    if (device.batteryLevel < 0) return nil;
    NSInteger capacity = (NSInteger)lround(device.batteryLevel * 100.0);
    // The sample entry is a draining battery; its numeric state is the value
    // this class expects for "unplugged". Charging is 1 (adding 1 showed the
    // bolt in a render probe). Using 1 for unplugged made every reading look
    // like it was on the charger.
    static NSInteger drainingState = -1;
    if (drainingState < 0) {
        Class dataClass = NSClassFromString(@"STStatusBarData");
        id sample = [dataClass respondsToSelector:@selector(staticDisplayData)]
            ? ((id (*)(id, SEL))objc_msgSend)(dataClass, @selector(staticDisplayData)) : nil;
        id sampleBattery = sample ? [sample valueForKey:@"mainBatteryEntry"] : nil;
        drainingState = sampleBattery ? ((NSInteger (*)(id, SEL))objc_msgSend)(sampleBattery, @selector(state)) : 0;
    }
    NSInteger state = drainingState;
    switch (device.batteryState) {
        case UIDeviceBatteryStateCharging:
        case UIDeviceBatteryStateFull: state = 1; break;
        default: state = drainingState; break;
    }
    NSString *detail = [NSString stringWithFormat:@"%ld%%", (long)capacity];
    @try {
        return ((id (*)(id, SEL, NSInteger, NSInteger, BOOL, BOOL, id))objc_msgSend)(cls, sel,
            capacity, state, NO, YES, detail);
    } @catch (__unused NSException *exception) { return nil; }
}

// Change detector for the radio items: Wi-Fi presence, SIM, registration.
- (NSString *)radioSignature {
    BOOL wifi = NO, cellular = NO, hasSIM = NO, registered = NO;
    [self refreshInterfaceStateWithWiFi:&wifi cellular:&cellular];
    Class telephony = NSClassFromString(@"CTTelephonyNetworkInfo");
    if (telephony) {
        @try {
            id info = ((id (*)(id, SEL))objc_msgSend)([telephony alloc], @selector(init));
            id providers = [info valueForKey:@"serviceSubscriberCellularProviders"];
            id technologies = [info valueForKey:@"serviceCurrentRadioAccessTechnology"];
            for (id carrier in [providers allValues])
                if ([[carrier valueForKey:@"carrierName"] length]) { hasSIM = YES; break; }
            for (id technology in [technologies allValues])
                if ([technology isKindOfClass:NSString.class] && [technology length]) { registered = YES; break; }
        } @catch (__unused NSException *exception) {}
    }
    return [NSString stringWithFormat:@"%d%d%d%d", wifi, cellular, hasSIM, registered];
}

- (id)statusData {
    Class dataClass = NSClassFromString(@"STStatusBarData");
    SEL staticSel = NSSelectorFromString(@"staticDisplayData");
    if (!dataClass || ![dataClass respondsToSelector:staticSel]) return nil;
    id data = ((id (*)(id, SEL))objc_msgSend)(dataClass, staticSel);
    if (!data) return nil;
    @try {
        id mutable = [data mutableCopy];
        NSDate *now = [NSDate date];
        id time = [self timeEntryForDate:now short:NO];
        id shortTime = [self timeEntryForDate:now short:YES];
        if (time) [mutable setValue:time forKey:@"timeEntry"];
        if (shortTime) [mutable setValue:shortTime forKey:@"shortTimeEntry"];
        id battery = [self batteryEntry];
        if (battery) [mutable setValue:battery forKey:@"mainBatteryEntry"];
        // Drop entries the bar would otherwise draw from the static sample:
        // a stale back-navigation badge, focus/voice-control/alarm indicators
        // and the radio we are not using. Removing is type-safe; substituting a
        // generic disabled entry for a typed entry breaks the whole layout.
        BOOL wifi = NO, cellular = NO;
        BOOL hasSIM = NO, registered = NO;
        NSString *carrierName = nil;
        [self refreshInterfaceStateWithWiFi:&wifi cellular:&cellular];
        Class telephony = NSClassFromString(@"CTTelephonyNetworkInfo");
        if (telephony) {
            @try {
                id info = ((id (*)(id, SEL))objc_msgSend)([telephony alloc], @selector(init));
                id providers = [info valueForKey:@"serviceSubscriberCellularProviders"];
                id technologies = [info valueForKey:@"serviceCurrentRadioAccessTechnology"];
                for (id carrier in [providers allValues]) {
                    NSString *name = [carrier valueForKey:@"carrierName"];
                    if (name.length) { hasSIM = YES; carrierName = name; break; }
                }
                for (id technology in [technologies allValues])
                    if ([technology isKindOfClass:NSString.class] && [technology length]) { registered = YES; break; }
            } @catch (__unused NSException *exception) {}
        }
        NSMutableSet *remove = [NSMutableSet setWithArray:@[
            @"backNavigationEntry", @"forwardNavigationEntry", @"quietModeEntry",
            @"voiceControlEntry", @"alarmEntry", @"locationEntry", @"ttyEntry",
            @"nikeEntry", @"studentEntry", @"assistantEntry", @"sensorActivityEntry"]];
        if (!wifi) [remove addObject:@"wifiEntry"];
        // No SIM: no cellular item. A SIM without service keeps the item but
        // with zero bars, exactly like the real bar, instead of removing it.
        if (!hasSIM) {
            [remove addObject:@"cellularEntry"];
        } else if (!registered) {
            id noService = [self cellularEntryWithBars:0 carrier:carrierName];
            if (noService) [mutable setValue:noService forKey:@"cellularEntry"];
        }
        if ([mutable respondsToSelector:NSSelectorFromString(@"dataByRemovingEntriesForKeys:")]) {
            @try {
                id trimmed = ((id (*)(id, SEL, id))objc_msgSend)(mutable,
                    NSSelectorFromString(@"dataByRemovingEntriesForKeys:"), remove);
                if (trimmed) return trimmed;
            } @catch (NSException *exception) {
                KGStatusLog(@"status data trim failed: %@", exception.reason);
            }
        }
        return mutable;
    } @catch (NSException *exception) {
        KGStatusLog(@"status data failed: %@", exception.reason);
        return data;
    }
}

// Average brightness of the strip behind the bar decides whether the text is
// white or black, the same way the real bar follows the app's background.
// True when the given image's top band is bright enough to need dark text.
- (BOOL)imageIsLight:(CGImageRef)image bandFraction:(CGFloat)fraction {
    if (!image) return NO;
    size_t width = CGImageGetWidth(image), height = CGImageGetHeight(image);
    if (!width || !height) return NO;
    size_t band = (size_t)MAX(1.0, MIN((CGFloat)height, height * fraction));
    CGImageRef cropped = CGImageCreateWithImageInRect(image, CGRectMake(0, 0, width, band));
    if (!cropped) return NO;
    unsigned char pixel[4] = {0, 0, 0, 255};
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    CGContextRef context = CGBitmapContextCreate(pixel, 1, 1, 8, 4, space,
        kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(space);
    if (!context) { CGImageRelease(cropped); return NO; }
    CGContextSetInterpolationQuality(context, kCGInterpolationMedium);
    CGContextDrawImage(context, CGRectMake(0, 0, 1, 1), cropped);
    CGContextRelease(context);
    CGImageRelease(cropped);
    CGFloat r = pixel[0] / 255.0, g = pixel[1] / 255.0, b = pixel[2] / 255.0;
    return (0.2126 * r + 0.7152 * g + 0.0722 * b) > 0.6;
}

// The bar sits on top of the home wallpaper layer or the guest's scene view.
// Sampling the window itself fails for hosted scenes and for the home (its
// hierarchy is not snapshot-able), which left the text white everywhere.
- (BOOL)backgroundIsLight {
    UIView *host = self.superview;
    if (!host) return NO;
    CGFloat band = MAX(1.0, self.bounds.size.height);
    // Home: the wallpaper is a named layer holding the real image.
    for (CALayer *layer in host.layer.sublayers) {
        if (![layer.name isEqualToString:@"KAGURAWallpaper"] &&
            ![layer.name isEqualToString:@"KAGURAPoster"]) continue;
        CGImageRef image = (__bridge CGImageRef)layer.contents;
        if (!image) continue;
        CGFloat fraction = band / MAX(1.0, host.bounds.size.height);
        return [self imageIsLight:image bandFraction:MIN(1.0, fraction)];
    }
    UIView *source = self.samplingView ?: host;
    if (source.bounds.size.width < 1 || source.bounds.size.height < 1) return NO;
    BOOL wasHidden = self.hidden;
    self.hidden = YES;
    __block BOOL captured = NO;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
        initWithSize:CGSizeMake(MIN(320.0, source.bounds.size.width), band)];
    UIImage *strip = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        captured = [source drawViewHierarchyInRect:CGRectMake(0, 0, source.bounds.size.width, band)
                                afterScreenUpdates:NO];
    }];
    self.hidden = wasHidden;
    BOOL light = (captured && strip.CGImage) ? [self imageIsLight:strip.CGImage bandFraction:1.0] : NO;
    KGStatusDebug(@"sample host=%@ source=%@ bounds=%@ view=%@ captured=%d light=%d",
                  NSStringFromClass(host.class), NSStringFromClass(source.class),
                  NSStringFromCGRect(source.bounds), self.samplingView ? @"scene" : @"window",
                  captured, light);
    return light;
}

// BatteryBuddy and similar tweaks hook the legacy `_UIBatteryView`, but the
// modern bar draws `_UIStatusBarBatteryView`. Host a legacy view inside it so
// those hooks have something to decorate.
- (UIView *)batteryViewIn:(UIView *)root {
    for (UIView *view in root.subviews) {
        if ([NSStringFromClass(view.class) isEqualToString:@"_UIStatusBarBatteryView"]) return view;
        UIView *found = [self batteryViewIn:view];
        if (found) return found;
    }
    return nil;
}

- (void)updateLegacyBattery:(UIView *)compat {
    UIDevice *device = UIDevice.currentDevice;
    if (device.batteryLevel >= 0) {
        NSNumber *percent = @(device.batteryLevel * 100.0);
        // _UIBatteryView exposes the level as chargePercent; BatteryBuddy reads
        // that property to pick its happy/neutral/sad face.
        for (NSString *key in @[@"chargePercent", @"_chargePercent"]) {
            @try { [compat setValue:percent forKey:key]; } @catch (__unused NSException *e) {}
        }
    }
    SEL charging = NSSelectorFromString(@"setChargingState:");
    if ([compat respondsToSelector:charging]) {
        NSInteger state = device.batteryState == UIDeviceBatteryStateCharging ? 1 : 0;
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(compat, charging, state);
    }
    for (NSString *selName in @[@"_updatePercentage", @"_updateBatteryFillColor", @"layoutSubviews"]) {
        SEL sel = NSSelectorFromString(selName);
        if ([compat respondsToSelector:sel]) ((void (*)(id, SEL))objc_msgSend)(compat, sel);
    }
    [compat setNeedsLayout];
    [compat layoutIfNeeded];
}

- (void)installLegacyBatteryCompat {
    Class legacy = NSClassFromString(@"_UIBatteryView");
    if (!legacy || !_bar) return;
    UIView *modern = [self batteryViewIn:_bar];
    if (!modern) return;
    static const void *compatKey = &compatKey;
    UIView *compat = objc_getAssociatedObject(modern, compatKey);
    if (compat && compat.superview == modern) { [self updateLegacyBattery:compat]; return; }
    compat = [[legacy alloc] initWithFrame:modern.bounds];
    compat.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    compat.userInteractionEnabled = NO;
    compat.backgroundColor = UIColor.clearColor;
    objc_setAssociatedObject(modern, compatKey, compat, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    // Adding it while the bar is in a window fires didMoveToWindow, which is
    // where these tweaks install their image views.
    [modern addSubview:compat];
    [self updateLegacyBattery:compat];
    _legacyBattery = compat;
    _legacyBatteryHost = modern;
    KGStatusLog(@"legacy battery compat installed in %@", NSStringFromClass(modern.class));
}

// Move the legacy view above the modern battery and hide the modern one: the
// bar then shows exactly one battery, decorated by the tweak when it hooked
// _UIBatteryView.
- (void)promoteLegacyBattery {
    UIView *modern = _legacyBatteryHost;
    UIView *compat = _legacyBattery;
    UIView *superview = modern.superview;
    if (!modern || !compat || !superview) return;
    // Keep the compat view inside the modern battery's own hierarchy and size it
    // to that view. Moving it up to the superview converted a frame the modern
    // bar had not laid out yet, which is how the battery jumped from the right
    // edge to the left.
    if (compat.superview != modern) {
        [compat removeFromSuperview];
        [modern addSubview:compat];
    }
    compat.frame = modern.bounds;
    compat.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    // Hide only the modern artwork, not the container that positions it.
    for (UIView *sub in modern.subviews) sub.hidden = YES;
}

// Diagnostic: record where UIStatusBar_Modern actually placed its items, so a
// misplaced bar can be fixed from measured values instead of guesses.
- (void)logBarGeometry {
    if (!KGStatusDebugEnabled()) return;
    NSMutableString *detail = [NSMutableString string];
    for (UIView *sub in _bar.subviews) {
        [detail appendFormat:@"\n  %@ frame=%@ bounds=%@ hidden=%d", NSStringFromClass(sub.class),
         NSStringFromCGRect(sub.frame), NSStringFromCGRect(sub.bounds), (int)sub.hidden];
        for (UIView *inner in sub.subviews) {
            [detail appendFormat:@"\n    %@ frame=%@ hidden=%d", NSStringFromClass(inner.class),
             NSStringFromCGRect(inner.frame), (int)inner.hidden];
        }
    }
    KGStatusDebug(@"bar self=%@ host=%@ barFrame=%@ barBounds=%@ legacy=%@ legacyFrame=%@%@",
                  NSStringFromCGRect(self.frame),
                  NSStringFromClass(self.superview.class),
                  NSStringFromCGRect(_bar.frame), NSStringFromCGRect(_bar.bounds),
                  NSStringFromClass(_legacyBattery.class),
                  _legacyBattery ? NSStringFromCGRect(_legacyBattery.frame) : @"-",
                  detail);
}

- (void)refresh {
    if (![self prepareBar]) { KGStatusLog(@"status bar: bar unavailable"); return; }
    self.hidden = NO;
    // Do not assign _bar.frame on every tick: UIStatusBar_Modern owns its own
    // layout and a per-second override re-ran its internal layout, scattering
    // the items (clock/battery bouncing, overlapping). Match the host only when
    // it actually differs.
    if (!CGRectEqualToRect(_bar.frame, self.bounds)) _bar.frame = self.bounds;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    // Guests publish their style in the scene, so consult it every tick; the
    // pixel sampler is expensive and only runs on the home or every 5 seconds.
    if (!_sampledBackground || self.styleProvider != nil || now - _lastBackgroundSample > 5.0) {
        _sampledBackground = YES;
        _lastBackgroundSample = now;
        // A hosted guest tells us its own status bar style; pixel sampling of a
        // hosted scene comes back black on iOS 27, which made every app look
        // dark. The home still decides from the wallpaper.
        NSInteger provided = self.styleProvider ? self.styleProvider() : -1;
        BOOL lightContent = provided >= 0 ? (provided == 1) : ![self backgroundIsLight];
        if (lightContent != _light || !_styleApplied) {
            _light = lightContent;
            _styleApplied = YES;
            [self applyStyle];
            KGStatusDebug(@"style provided=%ld light=%d provider=%@", (long)provided,
                          _light, self.styleProvider ? @"yes" : @"no");
        }
    }
    id data = [self statusData];
    if (!data) { KGStatusLog(@"status bar: no data"); return; }
    // Re-sending identical data makes the bar replay its item animations every
    // refresh, so compare first and only push when something changed.
    NSDateFormatter *minute = [[NSDateFormatter alloc] init];
    minute.dateFormat = @"HH:mm";
    NSString *signature = [NSString stringWithFormat:@"%@|%.0f|%ld|%d|%@",
        [minute stringFromDate:[NSDate date]], UIDevice.currentDevice.batteryLevel * 100.0,
        (long)UIDevice.currentDevice.batteryState, (int)_light, [self radioSignature]];
    if (_lastSignature && [signature isEqualToString:_lastSignature]) return;
    _lastSignature = signature;
    @try {
        // The server callback primes the bar's internal action/data state; the
        // forced update then lays the items out in one pass.
        SEL server = NSSelectorFromString(@"statusBarServer:didReceiveStatusBarData:withActions:");
        if ([_bar respondsToSelector:server])
            ((void (*)(id, SEL, id, id, id))objc_msgSend)(_bar, server, nil, data, nil);
        SEL update = NSSelectorFromString(@"_updateWithData:force:");
        if ([_bar respondsToSelector:update])
            ((void (*)(id, SEL, id, BOOL))objc_msgSend)(_bar, update, data, !_forcedOnce);
        _forcedOnce = YES;
        [_bar setNeedsLayout];
        [_bar layoutIfNeeded];
        // Use the modern bar's own battery. Overlaying _UIBatteryView on it made
        // the item jump between the right edge, the left edge and the origin,
        // because its frame was converted while the bar was still laying out.
        // Tweak compatibility is not worth a broken status bar.
        [self logBarGeometry];
        KGStatusLog(@"status bar refresh: frame=%@ subviews=%@ data=%@",
                    NSStringFromCGRect(_bar.frame), _bar.subviews, data);
    } @catch (NSException *exception) {
        KGStatusLog(@"status bar update failed: %@", exception.reason);
    }
}

@end

static void KGStatusProbeClass(NSString *name, NSMutableString *out) {
    Class cls = NSClassFromString(name);
    if (!cls) {
        [out appendFormat:@"class %@ : missing\n", name];
        return;
    }
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    [out appendFormat:@"class %@ : %@ (methods=%u)\n", name,
        NSStringFromClass(class_getSuperclass(cls)), count];
    NSUInteger shown = 0;
    for (unsigned i = 0; i < count && shown < 20; i++) {
        const char *sel = sel_getName(method_getName(methods[i]));
        if (!strstr(sel, "ata") && !strstr(sel, "tatus") && !strstr(sel, "pdate") &&
            !strstr(sel, "tyle") && !strstr(sel, "Bar") && !strstr(sel, "bar") &&
            !strstr(sel, "ntry") && !strstr(sel, "tate")) continue;
        [out appendFormat:@"  -%s\n", sel];
        shown++;
    }
    free(methods);
}

static BOOL KGStatusImageLoaded(NSString *suffix) {
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, suffix.UTF8String)) return YES;
    }
    return NO;
}

NSString *KGStatusBarAvailabilityReport(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"device=%@ iOS=%@\n", UIDevice.currentDevice.model,
        UIDevice.currentDevice.systemVersion];

    NSArray<NSString *> *images = @[
        @"PrivateFrameworks/StatusBar.framework",
        @"PrivateFrameworks/SystemStatusUI.framework",
        @"PrivateFrameworks/SystemStatus.framework",
        @"PrivateFrameworks/SpringBoard.framework",
        @"PrivateFrameworks/SpringBoardUI.framework",
        @"PrivateFrameworks/SpringBoardFoundation.framework",
        @"PrivateFrameworks/FrontBoard.framework",
    ];
    for (NSString *image in images)
        [out appendFormat:@"image %@ : %@\n", image, KGStatusImageLoaded(image) ? @"loaded" : @"not loaded"];
    // Only the UI-only frameworks are safe to load on demand here; SpringBoard's
    // constructors are not something to run from a diagnostic.
    for (NSString *path in @[ @"/System/Library/PrivateFrameworks/StatusBar.framework/StatusBar",
                              @"/System/Library/PrivateFrameworks/SystemStatusUI.framework/SystemStatusUI",
                              @"/System/Library/PrivateFrameworks/SystemStatus.framework/SystemStatus" ]) {
        void *handle = dlopen(path.UTF8String, RTLD_LAZY);
        [out appendFormat:@"dlopen %@ : %s\n", path.lastPathComponent,
            handle ? "ok" : dlerror() ?: "failed"];
    }
    [out appendString:@"\n"];

    NSArray<NSString *> *classes = @[
        @"STUIStatusBar", @"STUIStatusBar_Modern", @"UIStatusBar", @"_UIStatusBar",
        @"UIStatusBar_Modern", @"UIStatusBarForegroundView", @"UIStatusBarStyleAttributes",
        @"STStatusBarData", @"STStatusBarDataEntry", @"STStatusBarDataNetworkEntry",
        @"STStatusBarDataBatteryEntry", @"STStatusBarDataManager", @"STStatusBarDataProvider",
        @"SBStatusBarManager", @"SBStatusBarDataManager", @"SBSStatusBarManager",
        @"SBStatusBarStateAggregator", @"SBStatusBarStyleRequest",
        @"STTelephonyStatusDomain", @"STTelephonyStatusDomainDataProvider",
        @"STFocusStatusDomain", @"STFocusStatusDomainDataProvider",
        @"SBWiFiManager", @"SBTelephonyManager", @"SBSStatusBarViewController",
    ];
    for (NSString *name in classes) KGStatusProbeClass(name, out);

    [out appendString:@"\n-- all classes containing UIStatusBar --\n"];
    {
        unsigned int total2 = 0;
        Class *all2 = objc_copyClassList(&total2);
        NSUInteger listed2 = 0;
        for (unsigned int i = 0; i < total2 && listed2 < 120; i++) {
            const char *name = class_getName(all2[i]);
            if (!name || strncmp(name, "UIStatusBar", 11) != 0) continue;
            [out appendFormat:@"%s\n", name];
            listed2++;
        }
        free(all2);
    }
    [out appendString:@"\n-- all classes containing StatusBar --\n"];
    unsigned int total = 0;
    Class *all = objc_copyClassList(&total);
    NSUInteger listed = 0;
    for (unsigned int i = 0; i < total && listed < 160; i++) {
        const char *name = class_getName(all[i]);
        if (!name || !strstr(name, "StatusBar")) continue;
        [out appendFormat:@"%s\n", name];
        listed++;
    }
    free(all);

    [out appendString:@"\n-- detailed methods --\n"];
    NSArray<NSString *> *detailed = @[
        @"STStatusBarData", @"STStatusBarDataEntry", @"STStatusBarDataIntegerEntry",
        @"STStatusBarDataNetworkEntry", @"STStatusBarDataBatteryEntry",
        @"STStatusBarDataWifiEntry", @"STStatusBarDataCellularEntry",
        @"STStatusBarDataDateEntry", @"STStatusBarDataDateTimeEntry", @"STStatusBarDataBoolEntry",
        @"STUIStatusBar", @"STUIStatusBarStyleAttributes", @"STUIStatusBarStyleRequest",
        @"UIStatusBar_Modern", @"UIStatusBar_Base", @"UIStatusBarStyleAttributes",
    ];
    for (NSString *name in detailed) {
        Class cls = NSClassFromString(name);
        if (!cls) { [out appendFormat:@"class %@ : missing\n", name]; continue; }
        [out appendFormat:@"class %@ : %@\n", name, NSStringFromClass(class_getSuperclass(cls))];
        unsigned mc = 0;
        Method *methods = class_copyMethodList(cls, &mc);
        for (unsigned i = 0; i < mc && i < 90; i++)
            [out appendFormat:@"  -%s\n", sel_getName(method_getName(methods[i]))];
        free(methods);
        Class meta = object_getClass(cls);
        unsigned cc = 0;
        Method *cm = class_copyMethodList(meta, &cc);
        for (unsigned i = 0; i < cc && i < 40; i++)
            [out appendFormat:@"  +%s\n", sel_getName(method_getName(cm[i]))];
        free(cm);
    }

    [out appendString:@"\n"];
    // Can the real view be built and drawn from sample data? This decides whether
    // hosting the system classes is viable at all.
    @try {
        Class dataClass = NSClassFromString(@"STStatusBarData");
        id data = [dataClass respondsToSelector:@selector(staticDisplayData)]
            ? ((id (*)(id, SEL))objc_msgSend)(dataClass, @selector(staticDisplayData)) : nil;
        [out appendFormat:@"staticDisplayData=%@\n", data];
        if (data) {
            for (NSString *key in @[@"timeEntry", @"shortTimeEntry", @"dateEntry", @"mainBatteryEntry",
                                    @"wifiEntry", @"cellularEntry", @"airplaneModeEntry", @"alarmEntry"]) {
                id entry = [data valueForKey:key];
                [out appendFormat:@"  %@ = <%@> %@\n", key, NSStringFromClass([entry class]), entry];
            }
        }
        Class barClass = NSClassFromString(@"STUIStatusBar");
        UIView *bar = [[barClass alloc] initWithFrame:CGRectMake(0, 0, 393, 54)];
        [out appendFormat:@"STUIStatusBar instance=%@ intrinsic=%@\n", bar,
            NSStringFromCGSize(bar.intrinsicContentSize)];
        for (NSString *name in @[@"setStyle:", @"setStyleAttributes:", @"_updateWithData:completionHandler:",
                                 @"setItems:", @"styleAttributes"]) {
            Method method = class_getInstanceMethod(barClass, NSSelectorFromString(name));
            [out appendFormat:@"  %@ encoding=%s\n", name, method ? method_getTypeEncoding(method) : "missing"];
        }
        UIWindowScene *renderScene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { renderScene = window.windowScene; break; }
        UIWindow *renderWindow = nil;
        if (renderScene) {
            renderWindow = [[UIWindow alloc] initWithWindowScene:renderScene];
            renderWindow.frame = CGRectMake(0, 0, 393, 54);
            renderWindow.hidden = NO;
            renderWindow.alpha = 0.01;
            renderWindow.windowLevel = UIWindowLevelAlert + 10;
            bar.frame = renderWindow.bounds;
            [renderWindow addSubview:bar];
            [renderWindow makeKeyAndVisible];
            renderWindow.hidden = NO;
        }
        if ([bar respondsToSelector:NSSelectorFromString(@"setStyle:")])
            ((void (*)(id, SEL, NSInteger))objc_msgSend)(bar, NSSelectorFromString(@"setStyle:"), 1);
        Class attrsClass = NSClassFromString(@"STUIStatusBarStyleAttributes");
        SEL attrsSel = NSSelectorFromString(@"styleAttributesForStatusBar:style:");
        if (attrsClass && [attrsClass respondsToSelector:attrsSel]) {
            id attrs = ((id (*)(id, SEL, id, NSInteger))objc_msgSend)(attrsClass, attrsSel, bar, 1);
            [out appendFormat:@"  styleAttributes=%@\n", attrs];
            if (attrs) ((void (*)(id, SEL, id))objc_msgSend)(bar, NSSelectorFromString(@"setStyleAttributes:"), attrs);
        }
        [out appendString:@"\n-- style request classes --\n"];
        for (NSString *styleName in @[@"UIStatusBarStyleRequest", @"STUIStatusBarStyleRequest",
                                      @"UIStatusBarStyleAttributes", @"STUIStatusBarStyleAttributes"]) {
            Class styleClass = NSClassFromString(styleName);
            if (!styleClass) { [out appendFormat:@"%@ missing\n", styleName]; continue; }
            [out appendFormat:@"%@ : %@\n", styleName, NSStringFromClass(class_getSuperclass(styleClass))];
            unsigned mc = 0;
            Method *methods = class_copyMethodList(styleClass, &mc);
            for (unsigned i = 0; i < mc && i < 40; i++)
                [out appendFormat:@"  -%s\n", sel_getName(method_getName(methods[i]))];
            free(methods);
            Class meta = object_getClass(styleClass);
            unsigned cc2 = 0;
            Method *cm = class_copyMethodList(meta, &cc2);
            for (unsigned i = 0; i < cc2 && i < 20; i++)
                [out appendFormat:@"  +%s\n", sel_getName(method_getName(cm[i]))];
            free(cm);
        }
        if (data && [bar respondsToSelector:NSSelectorFromString(@"_updateWithData:completionHandler:")]) {
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            ((void (*)(id, SEL, id, id))objc_msgSend)(bar, NSSelectorFromString(@"_updateWithData:completionHandler:"),
                                                      data, ^{ dispatch_semaphore_signal(done); });
            dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)));
        }
        [bar setNeedsLayout];
        [bar layoutIfNeeded];
        [out appendFormat:@"  subviews=%lu items=%@ displayStates=%@\n",
            (unsigned long)bar.subviews.count,
            [bar respondsToSelector:NSSelectorFromString(@"items")] ? [bar valueForKey:@"items"] : @"-",
            [bar respondsToSelector:NSSelectorFromString(@"displayItemStates")] ? [bar valueForKey:@"displayItemStates"] : @"-"];
        SEL renderSel = NSSelectorFromString(@"drawViewHierarchyInRect:afterScreenUpdates:");
        __block BOOL drew = NO;
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
            initWithSize:CGSizeMake(393, 54)];
        UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
            CGContextSetFillColorWithColor(context.CGContext, UIColor.blackColor.CGColor);
            CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
            if ([bar respondsToSelector:renderSel])
                drew = ((BOOL (*)(id, SEL, CGRect, BOOL))objc_msgSend)(bar, renderSel,
                    CGRectMake(0, 0, 393, 54), YES);
            if (!drew) [bar.layer renderInContext:context.CGContext];
        }];
        NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-statusbar.png"];
        [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
        [out appendFormat:@"render image=%@ drew=%d png=%@\n",
            NSStringFromCGSize(image.size), drew, png];
        renderWindow.hidden = YES;
    } @catch (NSException *exception) {
        [out appendFormat:@"render probe exception: %@\n", exception.reason];
    }
    // Second attempt: the UIKit status bar classes, which are built to be
    // instantiated by an app rather than by SpringBoard.
    @try {
        id data = ((id (*)(id, SEL))objc_msgSend)(NSClassFromString(@"STStatusBarData"),
                                                  @selector(staticDisplayData));
        UIWindowScene *renderScene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { renderScene = window.windowScene; break; }
        NSArray *names = @[@"UIStatusBar_Modern", @"UIStatusBar"];
        for (NSString *name in names) {
            Class cls = NSClassFromString(name);
            if (!cls) { [out appendFormat:@"%@: missing\n", name]; continue; }
            SEL initSel = NSSelectorFromString(@"_initWithFrame:showForegroundView:wantsServer:inProcessStateProvider:");
            if (![cls instancesRespondToSelector:initSel]) {
                [out appendFormat:@"%@: no init selector\n", name];
                continue;
            }
            typedef id (*InitFn)(id, SEL, CGRect, BOOL, BOOL, id);
            id bar = ((InitFn)objc_msgSend)([cls alloc], initSel, CGRectMake(0, 0, 393, 54), YES, NO, nil);
            [out appendFormat:@"%@ instance=%@\n", name, bar];
            for (NSString *selName in @[@"forceUpdateData:", @"setStyleRequest:animationParameters:",
                                        @"setStyleRequest:", @"setOrientation:"]) {
                Method method = class_getInstanceMethod(cls, NSSelectorFromString(selName));
                [out appendFormat:@"  %@ encoding=%s\n", selName,
                    method ? method_getTypeEncoding(method) : "missing"];
            }
            Class requestClass = NSClassFromString(@"UIStatusBarStyleRequest");
            SEL requestSel = NSSelectorFromString(@"initWithStyle:legacy:legibilityStyle:foregroundColor:");
            if (requestClass && [requestClass instancesRespondToSelector:requestSel]) {
                id request = ((id (*)(id, SEL, NSInteger, BOOL, NSInteger, id))objc_msgSend)
                    ([requestClass alloc], requestSel, 1, NO, 0, UIColor.whiteColor);
                SEL setStyle = NSSelectorFromString(@"setStyleRequest:animationParameters:");
                if (request && [bar respondsToSelector:setStyle])
                    ((void (*)(id, SEL, id, id))objc_msgSend)(bar, setStyle, request, nil);
            }
            SEL receive = NSSelectorFromString(@"statusBarServer:didReceiveStatusBarData:withActions:");
            if ([bar respondsToSelector:receive])
                ((void (*)(id, SEL, id, id, id))objc_msgSend)(bar, receive, nil, data, nil);
            SEL forceData = NSSelectorFromString(@"_updateWithData:force:");
            if ([bar respondsToSelector:forceData]) {
                ((void (*)(id, SEL, id, BOOL))objc_msgSend)(bar, forceData, data, YES);
                [out appendString:@"  _updateWithData:force: called\n"];
            }
            SEL orientationSel = NSSelectorFromString(@"setOrientation:");
            if ([bar respondsToSelector:orientationSel])
                ((void (*)(id, SEL, NSInteger))objc_msgSend)(bar, orientationSel, 1);
            UIWindow *window = nil;
            if (renderScene) {
                window = [[UIWindow alloc] initWithWindowScene:renderScene];
                window.frame = CGRectMake(0, -80, 393, 54);
                window.windowLevel = UIWindowLevelAlert + 10;
                window.alpha = 1.0;
                [window addSubview:(UIView *)bar];
                [window makeKeyAndVisible];
            }
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.4]];
            for (NSString *selName in @[@"forceUpdateData:", @"forceUpdate:", @"forceUpdateData"]) {
                SEL sel = NSSelectorFromString(selName);
                if (![bar respondsToSelector:sel]) continue;
                if ([selName hasSuffix:@":"])
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(bar, sel, YES);
                else
                    ((void (*)(id, SEL))objc_msgSend)(bar, sel);
            }
            [(UIView *)bar setNeedsLayout];
            [(UIView *)bar layoutIfNeeded];
            NSMutableString *subviews = [NSMutableString string];
            for (UIView *child in [(UIView *)bar subviews])
                [subviews appendFormat:@"%@ ", NSStringFromClass(child.class)];
            [out appendFormat:@"  subviews=%lu [%@]\n", (unsigned long)[(UIView *)bar subviews].count, subviews];
            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
                initWithSize:CGSizeMake(393, 54)];
            UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                CGContextSetFillColorWithColor(context.CGContext, UIColor.blackColor.CGColor);
                CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
                [((UIView *)bar).layer renderInContext:context.CGContext];
            }];
            NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"kagura-statusbar-%@.png", [name containsString:@"Modern"] ? @"modern" : @"legacy"]];
            [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
            [out appendFormat:@"  render png=%@\n", png];
            window.hidden = YES;
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"uikit render exception: %@\n", exception.reason];
    }
    @try {
        UIWindowScene *scene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows) {
            if (window.windowScene) { scene = window.windowScene; break; }
        }
        UIStatusBarManager *manager = scene.statusBarManager;
        CGFloat safeTop = 0;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            safeTop = MAX(safeTop, window.safeAreaInsets.top);
        [out appendFormat:@"scene=%@ manager=%@ frame=%@ safeTop=%.1f\n",
            scene, NSStringFromClass(manager.class),
            NSStringFromCGRect(manager.statusBarFrame), safeTop];
        id data = [manager valueForKey:@"_statusBarData"];
        [out appendFormat:@"manager._statusBarData=%@\n", data];
    } @catch (NSException *exception) {
        [out appendFormat:@"scene probe exception: %@\n", exception.reason];
    }
    // Server-backed variant: UIStatusBar_Modern can talk to the real status bar
    // server, which is what feeds the system bar. If it renders here, no data
    // construction is needed at all.
    @try {
        Class cls = NSClassFromString(@"UIStatusBar_Modern");
        SEL initSel = NSSelectorFromString(@"_initWithFrame:showForegroundView:wantsServer:inProcessStateProvider:");
        UIWindowScene *scene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { scene = window.windowScene; break; }
        UIWindow *window = nil;
        if (cls && [cls instancesRespondToSelector:initSel] && scene) {
            typedef id (*InitFn)(id, SEL, CGRect, BOOL, BOOL, id);
            UIView *bar = ((InitFn)objc_msgSend)([cls alloc], initSel,
                CGRectMake(0, 0, 393, 54), YES, YES, nil);
            window = [[UIWindow alloc] initWithWindowScene:scene];
            window.frame = CGRectMake(0, -140, 393, 54);
            window.windowLevel = UIWindowLevelAlert + 10;
            [window addSubview:bar];
            [window makeKeyAndVisible];
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(393, 54)];
            UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                CGContextSetFillColorWithColor(context.CGContext, UIColor.blackColor.CGColor);
                CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
                [bar.layer renderInContext:context.CGContext];
            }];
            NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-statusbar-server.png"];
            [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
            [out appendFormat:@"server bar=%@ subviews=%@ png=%@\n", bar, bar.subviews, png];
            window.hidden = YES;
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"server bar exception: %@\n", exception.reason];
    }
    // Data-mutation variants: find which replacement breaks the rendering.
    @try {
        Class dataClass = NSClassFromString(@"STStatusBarData");
        id base = ((id (*)(id, SEL))objc_msgSend)(dataClass, @selector(staticDisplayData));
        UIWindowScene *scene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { scene = window.windowScene; break; }
        if (base && scene) {
            Class barClass = NSClassFromString(@"UIStatusBar_Modern");
            SEL initSel = NSSelectorFromString(@"_initWithFrame:showForegroundView:wantsServer:inProcessStateProvider:");
            typedef id (*InitFn)(id, SEL, CGRect, BOOL, BOOL, id);
            UIView *bar = ((InitFn)objc_msgSend)([barClass alloc], initSel,
                CGRectMake(0, 0, 393, 54), YES, NO, nil);
            UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
            window.frame = CGRectMake(0, -190, 393, 54);
            window.windowLevel = UIWindowLevelAlert + 10;
            [window addSubview:bar];
            [window makeKeyAndVisible];
            NSArray *names = @[@"copy", @"time", @"battery"];
            for (NSString *name in names) {
                id data = nil;
                if ([name isEqualToString:@"copy"]) data = [base mutableCopy];
                else {
                    data = [base mutableCopy];
                    if ([name isEqualToString:@"time"]) {
                        Class timeClass = NSClassFromString(@"STStatusBarDataDateTimeEntry");
                        NSDate *now = [NSDate date];
                        id t1 = ((id (*)(id, SEL, id))objc_msgSend)(timeClass,
                            NSSelectorFromString(@"entryForTimeWithDateValue:"), now);
                        id t2 = ((id (*)(id, SEL, id))objc_msgSend)(timeClass,
                            NSSelectorFromString(@"entryForShortTimeWithDateValue:"), now);
                        [data setValue:t1 forKey:@"timeEntry"];
                        [data setValue:t2 forKey:@"shortTimeEntry"];
                        [out appendFormat:@"variant time: %@ / %@\n", [data valueForKey:@"timeEntry"], [data valueForKey:@"shortTimeEntry"]];
                    } else {
                        Class batteryClass = NSClassFromString(@"STStatusBarDataBatteryEntry");
                        id entry = ((id (*)(id, SEL, NSInteger, NSInteger, BOOL, BOOL, id))objc_msgSend)
                            (batteryClass, NSSelectorFromString(@"entryWithCapacity:state:saverMode:prominentlyShowsDetailString:detailString:"),
                             73, 1, NO, YES, @"73%");
                        [data setValue:entry forKey:@"mainBatteryEntry"];
                        [out appendFormat:@"variant battery: %@\n", [data valueForKey:@"mainBatteryEntry"]];
                    }
                }
                SEL server = NSSelectorFromString(@"statusBarServer:didReceiveStatusBarData:withActions:");
                ((void (*)(id, SEL, id, id, id))objc_msgSend)(bar, server, nil, data, nil);
                SEL force = NSSelectorFromString(@"_updateWithData:force:");
                ((void (*)(id, SEL, id, BOOL))objc_msgSend)(bar, force, data, YES);
                [bar setNeedsLayout];
                [bar layoutIfNeeded];
                [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
                UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(393, 54)];
                UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                    CGContextSetFillColorWithColor(context.CGContext, UIColor.blackColor.CGColor);
                    CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
                    [bar.layer renderInContext:context.CGContext];
                }];
                NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"kagura-sb-%@.png", name]];
                [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
                [out appendFormat:@"variant %@ png=%@\n", name, png];
            }
            window.hidden = YES;
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"variant exception: %@\n", exception.reason];
    }
    // Light-background check: the same bar on a white host must switch to dark
    // text.
    @try {
        UIWindowScene *scene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { scene = window.windowScene; break; }
        if (scene) {
            UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
            window.frame = CGRectMake(0, -240, 393, 54);
            window.windowLevel = UIWindowLevelAlert + 10;
            window.backgroundColor = UIColor.whiteColor;
            KGSystemStatusBar *bar = [[KGSystemStatusBar alloc] initWithFrame:CGRectMake(0, 0, 393, 54)];
            [window addSubview:bar];
            [window makeKeyAndVisible];
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.5]];
            [bar refresh];
            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(393, 54)];
            UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                CGContextSetFillColorWithColor(context.CGContext, UIColor.whiteColor.CGColor);
                CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
                [bar.layer renderInContext:context.CGContext];
            }];
            NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-statusbar-light.png"];
            [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
            [out appendFormat:@"light bar render png=%@\n", png];
            window.hidden = YES;
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"light bar exception: %@\n", exception.reason];
    }
    // Which classes actually draw the bar? BatteryBuddy hooks _UIBatteryView.
    @try {
        KGSystemStatusBar *bar = [[KGSystemStatusBar alloc] initWithFrame:CGRectMake(0, 0, 393, 54)];
        [bar refresh];
        NSMutableSet *names = [NSMutableSet set];
        NSMutableArray *queue = [NSMutableArray arrayWithObject:bar];
        while (queue.count && names.count < 200) {
            UIView *view = queue.firstObject;
            [queue removeObjectAtIndex:0];
            [names addObject:NSStringFromClass(view.class)];
            [queue addObjectsFromArray:view.subviews];
        }
        [out appendFormat:@"bar classes=%@\n", [[names allObjects] sortedArrayUsingSelector:@selector(compare:)]];
        Class legacy = NSClassFromString(@"_UIBatteryView");
        Class modern = NSClassFromString(@"_UIStatusBarBatteryView");
        if (legacy) {
            unsigned mc = 0;
            Method *methods = class_copyMethodList(legacy, &mc);
            for (unsigned i = 0; i < mc && i < 80; i++) {
                const char *name = sel_getName(method_getName(methods[i]));
                if (!strcasestr(name, "percent") && !strcasestr(name, "battery") &&
                    !strcasestr(name, "charge") && !strcasestr(name, "level") &&
                    !strcasestr(name, "state") && !strcasestr(name, "layout")) continue;
                [out appendFormat:@"  legacy %s %s\n", name,
                    method_getTypeEncoding(methods[i])];
            }
            free(methods);
        }
        [out appendFormat:@"battery classes: legacy=%@ super=%@ modern=%@ super=%@\n",
            legacy, legacy ? NSStringFromClass(class_getSuperclass(legacy)) : @"-",
            modern, modern ? NSStringFromClass(class_getSuperclass(modern)) : @"-"];
    } @catch (NSException *exception) {
        [out appendFormat:@"bar class walk failed: %@\n", exception.reason];
    }
    // Wallpaper classes Frame hooks. Existence/initialisers decide whether the
    // real SpringBoard wallpaper view can be hosted.
    [out appendString:@"\n-- wallpaper classes --\n"];
    for (NSString *name in @[@"SBFWallpaperView", @"SBFStaticWallpaperView", @"SBFVideoWallpaperView",
                             @"SBWallpaperController", @"SBFWallpaperViewController",
                             @"SBFWallpaperConfiguration", @"SBFWallpaperConfigurationManager",
                             @"SBWallpaperEffectView", @"SBFWallpaperParallaxSettings"]) {
        Class cls = NSClassFromString(name);
        if (!cls) { [out appendFormat:@"%@: missing\n", name]; continue; }
        [out appendFormat:@"%@ : %@\n", name, NSStringFromClass(class_getSuperclass(cls))];
        unsigned mc = 0;
        Method *methods = class_copyMethodList(cls, &mc);
        for (unsigned i = 0; i < mc && i < 60; i++) {
            const char *sel = sel_getName(method_getName(methods[i]));
            if (!strcasestr(sel, "init") && !strcasestr(sel, "video") &&
                !strcasestr(sel, "wallpaper") && !strcasestr(sel, "frame") &&
                !strcasestr(sel, "set")) continue;
            [out appendFormat:@"  -%s %s\n", sel, method_getTypeEncoding(methods[i])];
        }
        free(methods);
    }
    // Can a real SBFWallpaperView be created offscreen? Its initialisers live on
    // PBUIWallpaperView, so list those and try a minimal allocation.
    @try {
        Class base = NSClassFromString(@"PBUIWallpaperView");
        if (base) {
            [out appendFormat:@"PBUIWallpaperView : %@\n", NSStringFromClass(class_getSuperclass(base))];
            unsigned mc = 0; Method *methods = class_copyMethodList(base, &mc);
            for (unsigned i = 0; i < mc && i < 60; i++) {
                const char *sel = sel_getName(method_getName(methods[i]));
                if (!strcasestr(sel, "init") && !strcasestr(sel, "wallpaper") &&
                    !strcasestr(sel, "video")) continue;
                [out appendFormat:@"  -%s %s\n", sel, method_getTypeEncoding(methods[i])];
            }
            free(methods);
        }
        Class view = NSClassFromString(@"SBFWallpaperView");
        if (view) {
            id instance = nil;
            SEL sel = NSSelectorFromString(@"initWithFrame:configuration:variant:");
            if ([view instancesRespondToSelector:sel]) {
                instance = ((id (*)(id, SEL, CGRect, id, NSInteger))objc_msgSend)([view alloc], sel,
                    CGRectMake(0, 0, 393, 844), nil, 0);
            } else {
                instance = [[view alloc] initWithFrame:CGRectMake(0, 0, 393, 844)];
            }
            [out appendFormat:@"SBFWallpaperView instance=%@ frame=%@\n", instance,
                instance ? NSStringFromCGRect([(UIView *)instance frame]) : @"-"];
        }
    } @catch (NSException *exception) {
        [out appendFormat:@"wallpaper view probe exception: %@\n", exception.reason];
    }
    // iOS 27 preference-bundle compatibility: does the legacy Preferences stack
    // still exist, and can its framework be loaded?
    [out appendString:@"\n-- preferences framework --\n"];
    for (NSString *name in @[@"PSListController", @"PSSpecifier", @"PSViewController",
                             @"PSEditableListController", @"PSListItemsController",
                             @"PSRootController", @"PSDetailController"]) {
        Class cls = NSClassFromString(name);
        const char *image = cls ? class_getImageName(cls) : NULL;
        [out appendFormat:@"class %@ : %@ image=%s\n", name, cls ? @"present" : @"missing",
            image ?: "-"];
    }
    for (NSString *path in @[ @"/System/Library/PrivateFrameworks/Preferences.framework/Preferences",
                              @"/System/Library/PrivateFrameworks/PreferencesUI.framework/PreferencesUI" ]) {
        BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:path];
        // On iOS 27 these images live only in the dyld cache, so dlopen must be
        // attempted even when no file backs the path.
        void *handle = dlopen(path.UTF8String, RTLD_LAZY);
        [out appendFormat:@"dlopen %@ exists=%d handle=%p err=%s\n", path.lastPathComponent,
            exists, handle, handle ? "-" : (dlerror() ?: "?")];
    }
    // Render the production bar so its layout can be checked off-device.
    @try {
        KGSystemStatusBar *bar = [[KGSystemStatusBar alloc] initWithFrame:CGRectMake(0, 0, 393, 54)];
        UIWindowScene *scene = nil;
        for (UIWindow *window in UIApplication.sharedApplication.windows)
            if (window.windowScene) { scene = window.windowScene; break; }
        UIWindow *window = nil;
        if (scene) {
            window = [[UIWindow alloc] initWithWindowScene:scene];
            window.frame = CGRectMake(0, -90, 393, 54);
            window.windowLevel = UIWindowLevelAlert + 10;
            [window addSubview:bar];
            [window makeKeyAndVisible];
        }
        [bar refresh];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.5]];
        [bar refresh];
        id inner = [bar valueForKey:@"_bar"];
        [out appendFormat:@"real inner=%@ frame=%@ subviews=%@\n", inner,
            inner ? NSStringFromCGRect([(UIView *)inner frame]) : @"-",
            inner ? [(UIView *)inner subviews] : @[]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(393, 54)];
        UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
            CGContextSetFillColorWithColor(context.CGContext, UIColor.blackColor.CGColor);
            CGContextFillRect(context.CGContext, CGRectMake(0, 0, 393, 54));
            [bar.layer renderInContext:context.CGContext];
        }];
        NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-statusbar-real.png"];
        [UIImagePNGRepresentation(image) writeToFile:png atomically:YES];
        [out appendFormat:@"real bar render png=%@ subviews=%@\n", png, bar.subviews];
        window.hidden = YES;
    } @catch (NSException *exception) {
        [out appendFormat:@"real bar render exception: %@\n", exception.reason];
    }
    return out;
}
