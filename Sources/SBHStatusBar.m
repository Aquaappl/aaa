//
//  SBHStatusBar.m
//  SBHost
//
//  Replica status bar for the SpringBoard home: time (left), cellular bars, Wi-Fi and battery
//  (right), all fed from real device state:
//    - time    : NSDateFormatter with the short time style (follows the 12/24-hour setting)
//    - battery : UIDevice battery monitoring (level, charging state)
//    - network : getifaddrs() interface list (Wi-Fi / cellular in use)
//
//  The system status bar is hidden on the home window by SBHStatusBarHostVC.
//

#import "SBHStatusBar.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <os/log.h>

static void SBHStatusLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[SBHStatus] %{public}@", message);
}

// ---------------------------------------------------------------------------------------------
// Host view controller: no system status bar (the replica draws it)
// ---------------------------------------------------------------------------------------------
@implementation SBHStatusBarHostVC
- (BOOL)prefersStatusBarHidden { return YES; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (BOOL)prefersHomeIndicatorAutoHidden { return NO; }
@end

// ---------------------------------------------------------------------------------------------
// Drawn pieces
// ---------------------------------------------------------------------------------------------
@interface SBHBatteryView : UIView
@property (nonatomic, assign) CGFloat level;                        // 0..1
@property (nonatomic, assign) UIDeviceBatteryState batteryState;
@property (nonatomic, assign) BOOL showPercent;
@property (nonatomic, copy) NSString *percentText;
@end

@implementation SBHBatteryView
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
@interface SBHSignalView : UIView
@property (nonatomic, assign) NSInteger bars;   // 1..4
@property (nonatomic, assign) BOOL active;
@end

@implementation SBHSignalView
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
@interface SBHWiFiView : UIView
@property (nonatomic, assign) BOOL active;
@end

@implementation SBHWiFiView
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
@interface SBHReplicaStatusBar ()
@property (nonatomic, strong) UILabel *timeLabel;
@property (nonatomic, strong) SBHSignalView *signal;
@property (nonatomic, strong) SBHWiFiView *wifi;
@property (nonatomic, strong) SBHBatteryView *battery;
@property (nonatomic, strong) NSDateFormatter *timeFormatter;
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic, assign) BOOL onWiFi;
@property (nonatomic, assign) BOOL onCellular;
@end

@implementation SBHReplicaStatusBar

+ (instancetype)installInView:(UIView *)hostView {
    if (!hostView) return nil;
    SBHReplicaStatusBar *bar = [[SBHReplicaStatusBar alloc] initWithFrame:CGRectMake(0, 0, hostView.bounds.size.width, 56)];
    bar.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    bar.backgroundColor = [UIColor clearColor];
    bar.userInteractionEnabled = NO;      // never steal touches from the home screen
    [hostView addSubview:bar];
    [bar refresh];
    [bar startUpdates];
    SBHStatusLog(@"installed (%.0fx%.0f) on %@", bar.bounds.size.width, bar.bounds.size.height, NSStringFromClass([hostView class]));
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

    _signal = [[SBHSignalView alloc] initWithFrame:CGRectMake(0, 0, 17, 11)];
    _signal.bars = 4;
    [self addSubview:_signal];

    _wifi = [[SBHWiFiView alloc] initWithFrame:CGRectMake(0, 0, 17, 12)];
    [self addSubview:_wifi];

    _battery = [[SBHBatteryView alloc] initWithFrame:CGRectMake(0, 0, 27, 14)];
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
