#import "KGHomeButton.h"
#import <notify.h>
#import <objc/runtime.h>

static NSString *const KGHomeButtonPositionKey = @"KAGURAHomeButtonCenter";
static NSString *const KGHomeButtonReturnNotification = @"jp.amania.kagura.guest.returnHome";
static NSString *const KGHomeButtonSwitcherNotification = @"jp.amania.kagura.guest.showSwitcher";

static UIWindow *gHomeButtonWindow;
static UIView *gHomeButtonView;
static UIPanGestureRecognizer *gHomeButtonPan;

static CGPoint KGHomeButtonClampedCenter(CGPoint center) {
    CGSize screen = UIScreen.mainScreen.bounds.size;
    CGFloat half = 30.0;
    center.x = MAX(half + 8.0, MIN(screen.width - half - 8.0, center.x));
    center.y = MAX(half + 60.0, MIN(screen.height - half - 40.0, center.y));
    return center;
}

static void KGHomeButtonPersist(CGPoint center) {
    [[NSUserDefaults standardUserDefaults] setObject:NSStringFromCGPoint(center)
                                              forKey:KGHomeButtonPositionKey];
}

static void KGHomeButtonTap(id self, SEL _cmd, UITapGestureRecognizer *tap) {
    if (tap.state != UIGestureRecognizerStateEnded) return;
    UIImpactFeedbackGenerator *feedback = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [feedback impactOccurred];
    notify_post(KGHomeButtonReturnNotification.UTF8String);
}

static void KGHomeButtonDoubleTap(id self, SEL _cmd, UITapGestureRecognizer *tap) {
    if (tap.state != UIGestureRecognizerStateEnded) return;
    UIImpactFeedbackGenerator *feedback = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
    [feedback impactOccurred];
    notify_post(KGHomeButtonSwitcherNotification.UTF8String);
}

static void KGHomeButtonPan(id self, SEL _cmd, UIPanGestureRecognizer *pan) {
    if (!gHomeButtonWindow) return;
    CGPoint translation = [pan translationInView:gHomeButtonWindow];
    CGPoint center = gHomeButtonWindow.center;
    center.x += translation.x;
    center.y += translation.y;
    gHomeButtonWindow.center = KGHomeButtonClampedCenter(center);
    [pan setTranslation:CGPointZero inView:gHomeButtonWindow];
    if (pan.state == UIGestureRecognizerStateEnded ||
        pan.state == UIGestureRecognizerStateCancelled) {
        KGHomeButtonPersist(gHomeButtonWindow.center);
    }
}

void KGHomeButtonInstall(UIWindowScene *scene) {
    if (gHomeButtonWindow) {
        if (scene && !gHomeButtonWindow.windowScene) gHomeButtonWindow.windowScene = scene;
        return;
    }

    CGSize screen = UIScreen.mainScreen.bounds.size;
    CGRect frame = CGRectMake(0, 0, 60, 60);
    UIWindow *window = [[UIWindow alloc] initWithFrame:frame];
    if (scene) window.windowScene = scene;
    window.windowLevel = UIWindowLevelAlert + 20;
    window.backgroundColor = UIColor.clearColor;
    window.rootViewController = [UIViewController new];
    window.rootViewController.view.backgroundColor = UIColor.clearColor;

    UIView *button = [[UIView alloc] initWithFrame:frame];
    button.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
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
    button.accessibilityHint = @"One tap returns home. Double tap opens running apps.";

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
    [window.rootViewController.view addSubview:button];

    // Use block-free recognizers implemented by a private target.
    Class targetClass = NSClassFromString(@"KGHomeButtonTarget");
    if (!targetClass) {
        targetClass = objc_allocateClassPair(NSObject.class, "KGHomeButtonTarget", 0);
        class_addMethod(targetClass, sel_registerName("tap:"), (IMP)KGHomeButtonTap, "v@:@");
        class_addMethod(targetClass, sel_registerName("doubleTap:"), (IMP)KGHomeButtonDoubleTap, "v@:@");
        objc_registerClassPair(targetClass);
    }
    id target = [targetClass new];
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:target action:sel_registerName("tap:")];
    UITapGestureRecognizer *doubleTap2 = [[UITapGestureRecognizer alloc] initWithTarget:target action:sel_registerName("doubleTap:")];
    doubleTap2.numberOfTapsRequired = 2;
    [tap requireGestureRecognizerToFail:doubleTap2];
    // Pan uses the same relay class.
    class_addMethod(targetClass, sel_registerName("pan:"), (IMP)KGHomeButtonPan, "v@:@");
    UIPanGestureRecognizer *pan2 = [[UIPanGestureRecognizer alloc] initWithTarget:target action:sel_registerName("pan:")];
    pan2.maximumNumberOfTouches = 1;
    [button addGestureRecognizer:tap];
    [button addGestureRecognizer:doubleTap2];
    [button addGestureRecognizer:pan2];

    CGPoint center = CGPointMake(screen.width - 42.0, screen.height - 158.0);
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:KGHomeButtonPositionKey];
    if (saved.length) center = CGPointFromString(saved);
    window.center = KGHomeButtonClampedCenter(center);

    gHomeButtonWindow = window;
    gHomeButtonView = button;
    gHomeButtonPan = pan2;
    window.hidden = NO;
    [window makeKeyAndVisible];
}
