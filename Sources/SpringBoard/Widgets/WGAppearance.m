// The home screen's icon style, and the glass behind widgets.
//
// The style is chosen with iOS's own Customize picker and kept by SBIconStyle (an
// SBHIconImageStyleConfiguration; SpringBoardHome applies it to its icons itself, and
// SBIconStyleDidChangeNotification is posted on a change). A saved selection takes priority over the default
// color trait that UIKit still supplies to some recycled icon views.
//
// Everything a widget's look depends on is SpringBoardHome's own: the icon image appearance the
// configuration gives for the system's light / dark (-iconImageAppearanceWithUserInterfaceStyle:: its
// kind, tint color, glass and glass style), and for clear and tinted icons the color filter
// SpringBoardHome builds for widgets from that tint (+[SBHWidgetIconStyleConfiguration
// _buildColorMatrixFilterForColor:]), applied to the widget's accented rendering. Nothing is
// computed here.
//
//   colored (default) full color, the widget's own background; light or dark with the system
//   dark              full color, dark
//   clear / tinted    WidgetKit's accented mode, no container background, on Liquid Glass in the
//                     appearance's tint, content through SpringBoardHome's color filter
//
// SpringBoardHome's classes are read by name and by what they answer, never assumed, and the
// result is logged when it changes (diagnostic log), so another iOS build can be checked.

#import "WGSpringBoard.h"
#import <dlfcn.h>

NSNotificationName const WGAppearanceDidChangeNotification = @"WGAppearanceDidChange";

#pragma mark - Reading the style

static id WGIconStyleConfiguration(void) {
    return SBIconStyle.shared.configuration;
}

static id WGTraitValue(UITraitCollection *traits) {
    static Class trait;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ trait = NSClassFromString(@"SBHTraitIconTint"); });
    SEL objectForTrait = NSSelectorFromString(@"objectForTrait:"); // iOS 17
    if (!trait || !traits || ![traits respondsToSelector:objectForTrait]) return nil;
    @try {
        return ((id (*)(id, SEL, Class))objc_msgSend)(traits, objectForTrait, trait);
    } @catch (NSException *e) {
        return nil;
    }
}

static NSInteger WGIntegerAnswer(id obj, NSString *selector) {
    SEL sel = NSSelectorFromString(selector);
    if (![obj respondsToSelector:sel]) return -1;
    return ((NSInteger (*)(id, SEL))objc_msgSend)(obj, sel);
}

// SpringBoardHome's own color filter for widgets in a tint, as its 20 numbers (CAColorMatrix).
typedef struct { float m[20]; } WGColorMatrix;
static NSArray<NSNumber *> *WGNativeColorMatrix(UIColor *color) {
    Class style = NSClassFromString(@"SBHWidgetIconStyleConfiguration");
    SEL build = NSSelectorFromString(@"_buildColorMatrixFilterForColor:");
    if (!color || ![style respondsToSelector:build]) return nil;
    @try {
        id filter = ((id (*)(id, SEL, id))objc_msgSend)(style, build, color);
        id value = [filter valueForKey:@"inputColorMatrix"];
        if (![value isKindOfClass:[NSValue class]]) return nil;
        WGColorMatrix cm;
        NSUInteger size = 0;
        NSGetSizeAndAlignment([value objCType], &size, NULL);
        if (size != sizeof cm) return nil;
        [value getValue:&cm size:sizeof cm];
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:20];
        for (int i = 0; i < 20; i++) [out addObject:@(cm.m[i])];
        return out;
    } @catch (NSException *e) {
        return nil;
    }
}

@implementation WGAppearance

+ (instancetype)appearanceForTraits:(UITraitCollection *)traits {
    WGAppearance *a = [WGAppearance new];
    id config = WGIconStyleConfiguration() ?: WGTraitValue(traits);
    BOOL systemDark = traits.userInterfaceStyle == UIUserInterfaceStyleDark;
    SEL appearanceSel = NSSelectorFromString(@"iconImageAppearanceWithUserInterfaceStyle:");
    id appearance = nil;
    @try {
        if ([config respondsToSelector:appearanceSel])
            appearance = ((id (*)(id, SEL, NSInteger))objc_msgSend)(config, appearanceSel, systemDark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight);
    } @catch (NSException *e) {
        appearance = nil;
    }
    NSString *kind = appearance ? NSStringFromClass([appearance class]) : @"";
    BOOL glass = WGCallBool(appearance, @"hasGlass");
    if ([kind rangeOfString:@"Tinted"].location != NSNotFound) a->_mode = WGIconModeTinted;
    else if ([kind rangeOfString:@"Clear"].location != NSNotFound || glass) a->_mode = WGIconModeClear;
    else if (appearance ? WGCallBool(appearance, @"isDark") : systemDark) a->_mode = config ? WGIconModeDark : WGIconModeDefault;
    else a->_mode = WGIconModeDefault;
    // colored icons that are dark only because the system is: the default style
    if (a->_mode == WGIconModeDark && systemDark && [config isEqual:WGCall(NSClassFromString(@"SBHIconImageStyleConfiguration"), @"colorAutomaticStyleConfiguration")])
        a->_mode = WGIconModeDefault;

    switch (a->_mode) {
        case WGIconModeDefault: a->_scheme = systemDark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight; break;
        case WGIconModeDark: a->_scheme = UIUserInterfaceStyleDark; break;
        case WGIconModeClear:
        case WGIconModeTinted: {
            a->_scheme = UIUserInterfaceStyleDark;
            a->_accented = YES;
            NSInteger glassStyle = WGIntegerAnswer(appearance, @"iconGlassUserInterfaceStyle");
            a->_darkGlass = glassStyle == UIUserInterfaceStyleDark || (glassStyle != UIUserInterfaceStyleLight && systemDark);
            break;
        }
    }
    id tint = WGCall(appearance, @"tintColor");
    if ([tint isKindOfClass:[UIColor class]]) a->_tint = tint;
    if (a->_accented) a->_colorMatrix = WGNativeColorMatrix(a->_tint ?: UIColor.whiteColor);

    CGFloat r = 0, g = 0, b = 0, al = 0;
    [a->_tint getRed:&r green:&g blue:&b alpha:&al];
    a->_key = [NSString stringWithFormat:@"%ld|%d|%ld|%.3f,%.3f,%.3f", (long)a->_mode, a->_darkGlass, (long)a->_scheme, r, g, b];

    // each distinct answer once (the icons and the widgets ask with different traits, so a
    // "last one" check logged them alternately, dozens of lines per session)
    static NSMutableSet *logged;
    if (logged == nil) logged = [NSMutableSet set];
    NSString *summary = [NSString stringWithFormat:@"%@ ← %@ / %@ (filter %@)", a, config, appearance, a->_colorMatrix ? @"SpringBoardHome's" : @"none"];
    NSString *kindKey = [NSString stringWithFormat:@"%ld/%d/%d", (long)a.mode, a.darkGlass, a.colorMatrix != nil];
    if (![logged containsObject:kindKey]) {
        [logged addObject:kindKey];
        WGLog(@"Icon style: %@", summary);
    }
    return a;
}

- (NSString *)description {
    NSArray *names = @[ @"colored", @"dark", @"clear", @"tinted" ];
    NSString *s = names[self.mode];
    if (self.accented) s = [s stringByAppendingString:self.darkGlass ? @" (dark glass)" : @" (light glass)"];
    else s = [s stringByAppendingString:self.scheme == UIUserInterfaceStyleDark ? @" (dark)" : @" (light)"];
    CGFloat r = 0, g = 0, b = 0, a = 0;
    if ([self.tint getRed:&r green:&g blue:&b alpha:&a]) s = [s stringByAppendingFormat:@" tint %.2f %.2f %.2f", r, g, b];
    return s;
}

@end

#pragma mark - Change notifications

static void WGPostAppearanceChange(void) {
    static BOOL pending;
    if (pending) return;
    pending = YES;
    // After the other observers (the traits are written before the notification).
    dispatch_async(dispatch_get_main_queue(), ^{
        pending = NO;
        [[NSNotificationCenter defaultCenter] postNotificationName:WGAppearanceDidChangeNotification object:nil];
    });
}

void WGAppearanceInstall(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        [[NSNotificationCenter defaultCenter] addObserverForName:SBIconStyleDidChangeNotification object:nil queue:NSOperationQueue.mainQueue
                                                      usingBlock:^(NSNotification *note) { WGPostAppearanceChange(); }];
    });
}

void WGAppearanceObserve(UIViewController *vc, SEL action) {
    [[NSNotificationCenter defaultCenter] addObserver:vc selector:action name:WGAppearanceDidChangeNotification object:nil];
    // iOS 17's trait registration (before it: traitCollectionDidChange: only).
    SEL registerSel = NSSelectorFromString(@"registerForTraitChanges:withAction:");
    Class style = NSClassFromString(@"UITraitUserInterfaceStyle"), tint = NSClassFromString(@"SBHTraitIconTint");
    if (![vc respondsToSelector:registerSel] || !style) return;
    @try {
        ((id (*)(id, SEL, id, SEL))objc_msgSend)(vc, registerSel, tint ? @[ style, tint ] : @[ style ], action);
    } @catch (NSException *e) {
        ((id (*)(id, SEL, id, SEL))objc_msgSend)(vc, registerSel, @[ style ], action);
    }
}

#pragma mark - The glass

@implementation WGBackdropView {
    UIVisualEffectView *_effect;
    NSString *_key;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.userInteractionEnabled = NO;
        self.clipsToBounds = YES;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.hidden = YES;
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _effect.frame = self.bounds;
}

// Liquid Glass: UIGlassEffect (iOS 26), clear or regular, in the appearance's own tint.
- (void)applyAppearance:(WGAppearance *)appearance cornerRadius:(CGFloat)radius {
    self.layer.cornerRadius = radius;
    _effect.layer.cornerRadius = radius;
    BOOL glass = appearance.mode == WGIconModeClear || appearance.mode == WGIconModeTinted;
    self.hidden = !glass;
    if (!glass) return;
    NSString *key = [appearance.key stringByAppendingFormat:@"|%.1f", radius];
    if ([key isEqualToString:_key]) return;
    _key = key;
    // UIGlassEffectStyle: 0 regular, 1 clear.
    Class glassClass = NSClassFromString(@"UIGlassEffect");
    SEL withStyle = NSSelectorFromString(@"effectWithStyle:");
    if (![glassClass respondsToSelector:withStyle]) return;
    UIVisualEffect *effect = ((id (*)(id, SEL, NSInteger))objc_msgSend)(glassClass, withStyle, appearance.mode == WGIconModeClear ? 1 : 0);
    if (appearance.mode == WGIconModeTinted && appearance.tint) WGSend1(effect, @"setTintColor:", appearance.tint);
    if (!_effect) {
        _effect = [[UIVisualEffectView alloc] initWithEffect:nil];
        _effect.layer.cornerCurve = kCACornerCurveContinuous;
        _effect.layer.cornerRadius = radius;
        [self addSubview:_effect];
    }
    _effect.effect = effect;
    _effect.overrideUserInterfaceStyle = appearance.darkGlass ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    [self setNeedsLayout];
}

@end
