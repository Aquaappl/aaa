#import "KGHomeButton.h"
#import <notify.h>
#import <objc/runtime.h>
#import <stdarg.h>

static void HBTNWrite(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void HBTNWrite(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    char buf[512]; vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-homebutton.log"];
    FILE *fp = fopen(path.UTF8String, "a");
    if (fp) { fprintf(fp, "[home-button] %s\n", buf); fclose(fp); }
    fprintf(stderr, "[home-button] %s\n", buf);
}
#define HBTN_LOG(...) HBTNWrite(__VA_ARGS__)

static NSString *const KGHomeButtonPositionKey = @"KAGURAHomeButtonCenter";
static NSString *const KGHomeButtonReturnNotification = @"jp.amania.kagura.guest.returnHome";

// The button lives in its own tiny window instead of the home view. Home page
// views rebuild their subviews during layout and buried the old in-view button;
// the guest scene also stops rendering when the home window's level is raised.
// A dedicated pass-through window is unaffected by both.
static CGFloat const KGHomeButtonWindowLevel = 2011.0; // above the guest overlay (2010)

static UIWindow *gHomeButtonWindow;
static UIButton *gHomeButtonView;
static NSUInteger gHomeTapGeneration;
void KGHomeButtonActivate(void);
static void KGHomeButtonPulse(UIView *view);
extern void KGGuestUIShowAppSwitcherForTest(void);

static void KGHomeButtonTap(void) {
    static BOOL pending = NO;
    if (pending) {
        pending = NO;
        ++gHomeTapGeneration;
        HBTN_LOG("double tap: app switcher");
        KGHomeButtonPulse(gHomeButtonView);
        KGGuestUIShowAppSwitcherForTest();
        return;
    }
    pending = YES;
    NSUInteger generation = ++gHomeTapGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (generation != gHomeTapGeneration) return;
        pending = NO;
        KGHomeButtonActivate();
    });
}

static CGPoint KGHomeButtonClampedCenter(CGPoint center, CGSize containerSize) {
    CGFloat half = 30.0;
    if (containerSize.width < 1 || containerSize.height < 1)
        containerSize = UIScreen.mainScreen.bounds.size;
    center.x = MAX(half + 8.0, MIN(containerSize.width - half - 8.0, center.x));
    center.y = MAX(half + 60.0, MIN(containerSize.height - half - 40.0, center.y));
    return center;
}

static void KGHomeButtonPersist(CGPoint center) {
    [[NSUserDefaults standardUserDefaults] setObject:NSStringFromCGPoint(center)
                                              forKey:KGHomeButtonPositionKey];
}

static void KGHomeButtonPulse(UIView *view) {
    if (!view) return;
    [UIView animateWithDuration:0.12 animations:^{ view.transform = CGAffineTransformMakeScale(0.86, 0.86); }
        completion:^(BOOL done){ [UIView animateWithDuration:0.18 animations:^{ view.transform = CGAffineTransformIdentity; }]; }];
}

void KGHomeButtonActivate(void) {
    HBTN_LOG("activate");
    KGHomeButtonPulse(gHomeButtonView);
    UIImpactFeedbackGenerator *feedback = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [feedback impactOccurred];
    notify_post(KGHomeButtonReturnNotification.UTF8String);
}

// This host delivers touches to the button but never fires its UIControl or
// gesture targets. Track the button's own touch stream instead: a tap ends on
// the button and activates; a drag moves the button and does not activate.
static IMP o_button_touchesBegan = NULL;
static IMP o_button_touchesMoved = NULL;
static IMP o_button_touchesEnded = NULL;
static BOOL g_button_dragging = NO;
static CGPoint g_button_drag_start;
static CGPoint g_button_center_start;

static void h_button_touchesBegan(UIView *self, SEL _cmd, NSSet<UITouch *> *touches, UIEvent *event) {
    if (o_button_touchesBegan) ((void(*)(id,SEL,id,id))o_button_touchesBegan)(self, _cmd, touches, event);
    g_button_dragging = NO;
    UITouch *touch = touches.anyObject;
    g_button_drag_start = [touch locationInView:self.window];
    g_button_center_start = self.center;
}

static void h_button_touchesMoved(UIView *self, SEL _cmd, NSSet<UITouch *> *touches, UIEvent *event) {
    if (o_button_touchesMoved) ((void(*)(id,SEL,id,id))o_button_touchesMoved)(self, _cmd, touches, event);
    UITouch *touch = touches.anyObject;
    CGPoint now = [touch locationInView:self.window];
    if (!g_button_dragging &&
        hypot(now.x - g_button_drag_start.x, now.y - g_button_drag_start.y) > 10.0) {
        g_button_dragging = YES;
        HBTN_LOG("drag began");
    }
    if (g_button_dragging && gHomeButtonWindow) {
        CGPoint center = g_button_center_start;
        center.x += now.x - g_button_drag_start.x;
        center.y += now.y - g_button_drag_start.y;
        self.center = KGHomeButtonClampedCenter(center, gHomeButtonWindow.bounds.size);
    }
}

static void h_button_touchesEnded(UIView *self, SEL _cmd, NSSet<UITouch *> *touches, UIEvent *event) {
    if (o_button_touchesEnded) ((void(*)(id,SEL,id,id))o_button_touchesEnded)(self, _cmd, touches, event);
    BOOL inside = NO;
    for (UITouch *touch in touches) {
        if (touch.view == self || [self hitTest:[touch locationInView:self] withEvent:event]) { inside = YES; break; }
    }
    if (inside && !g_button_dragging) KGHomeButtonTap();
    if (g_button_dragging) {
        KGHomeButtonPersist(self.center);
        HBTN_LOG("drag ended at %.0f,%.0f", (double)self.center.x, (double)self.center.y);
    }
    g_button_dragging = NO;
}

@interface KGHomeButtonPassThroughWindow : UIWindow
@end
@implementation KGHomeButtonPassThroughWindow
// Touches that land outside the button fall through to the windows below
// (home content or the hosted guest scene); the window itself never intercepts.
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (!hit || hit == self) return nil;
    return hit;
}
@end

void KGHomeButtonInstall(UIWindowScene *scene) {
    (void)scene; // kept for ABI compatibility; installs via KGHomeButtonInstallInView
}

static UIButton *KGHomeButtonMake(void) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    button.frame = CGRectMake(0, 0, 60, 60);
    button.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.62];
    button.layer.cornerRadius = 30.0;
    button.layer.cornerCurve = kCACornerCurveContinuous;
    button.layer.borderWidth = 1.0;
    button.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.18].CGColor;
    button.layer.shadowColor = UIColor.blackColor.CGColor;
    button.layer.shadowOpacity = 0.28;
    button.layer.shadowRadius = 8.0;
    button.layer.shadowOffset = CGSizeMake(0, 3);
    button.isAccessibilityElement = YES;
    button.accessibilityTraits = UIAccessibilityTraitButton;
    button.accessibilityLabel = @"Home";
    button.accessibilityHint = @"One tap returns home. Double tap opens the app switcher.";
    button.userInteractionEnabled = YES;
    button.exclusiveTouch = YES;

    UIImageView *glyph = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"house.fill"]];
    glyph.tintColor = UIColor.whiteColor;
    glyph.contentMode = UIViewContentModeScaleAspectFit;
    glyph.translatesAutoresizingMaskIntoConstraints = NO;
    glyph.userInteractionEnabled = NO;
    [button addSubview:glyph];
    [NSLayoutConstraint activateConstraints:@[
        [glyph.centerXAnchor constraintEqualToAnchor:button.centerXAnchor],
        [glyph.centerYAnchor constraintEqualToAnchor:button.centerYAnchor],
        [glyph.widthAnchor constraintEqualToConstant:24],
        [glyph.heightAnchor constraintEqualToConstant:24],
    ]];

    static Class buttonClass = nil;
    if (!buttonClass) {
        buttonClass = objc_allocateClassPair(UIButton.class, "KGHomeFloatingButton", 0);
        o_button_touchesBegan = method_getImplementation(
            class_getInstanceMethod(UIView.class, @selector(touchesBegan:withEvent:)));
        o_button_touchesMoved = method_getImplementation(
            class_getInstanceMethod(UIView.class, @selector(touchesMoved:withEvent:)));
        o_button_touchesEnded = method_getImplementation(
            class_getInstanceMethod(UIView.class, @selector(touchesEnded:withEvent:)));
        class_addMethod(buttonClass, @selector(touchesBegan:withEvent:), (IMP)h_button_touchesBegan, "v@:@@");
        class_addMethod(buttonClass, @selector(touchesMoved:withEvent:), (IMP)h_button_touchesMoved, "v@:@@");
        class_addMethod(buttonClass, @selector(touchesEnded:withEvent:), (IMP)h_button_touchesEnded, "v@:@@");
        objc_registerClassPair(buttonClass);
    }
    object_setClass(button, buttonClass);
    return button;
}

void KGHomeButtonInstallInView(UIView *container) {
    if (!container) return;
    UIWindow *homeWindow = container.window ?: (UIWindow *)container;
    UIWindowScene *scene = homeWindow.windowScene;
    if (!scene) {
        for (UIScene *connected in UIApplication.sharedApplication.connectedScenes) {
            if ([connected isKindOfClass:UIWindowScene.class]) { scene = (UIWindowScene *)connected; break; }
        }
    }
    if (!scene) { HBTN_LOG("no window scene; not installed"); return; }
    CGSize screenSize = UIScreen.mainScreen.bounds.size;

    if (!gHomeButtonView) gHomeButtonView = KGHomeButtonMake();
    CGPoint center = CGPointMake(screenSize.width - 42.0, screenSize.height - 158.0);
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:KGHomeButtonPositionKey];
    if (saved.length) center = CGPointFromString(saved);
    gHomeButtonView.center = KGHomeButtonClampedCenter(center, screenSize);

    if (!gHomeButtonWindow) {
        gHomeButtonWindow = [[KGHomeButtonPassThroughWindow alloc] initWithWindowScene:scene];
        gHomeButtonWindow.frame = CGRectMake(0, 0, screenSize.width, screenSize.height);
        gHomeButtonWindow.windowLevel = KGHomeButtonWindowLevel;
        gHomeButtonWindow.userInteractionEnabled = YES;
        [gHomeButtonWindow addSubview:gHomeButtonView];
        gHomeButtonWindow.hidden = NO; // visible without becoming key
    } else if (gHomeButtonWindow.windowScene != scene) {
        HBTN_LOG("scene changed; keeping existing window");
    }
    HBTN_LOG("installed window level=%.1f center=%.0f,%.0f scene=%lu",
             (double)gHomeButtonWindow.windowLevel, (double)gHomeButtonView.center.x,
             (double)gHomeButtonView.center.y, (unsigned long)scene.windows.count);
}
