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

static UIView *gHomeButtonView;

// Real-delivery probe on the host window: logs every event and what the
// window's own hit-test resolves during actual touch delivery.
static IMP o_home_sendEvent = NULL;
static void h_home_sendEvent(UIWindow *self, SEL _cmd, UIEvent *event) {
    UITouch *t = event.allTouches.anyObject;
    CGPoint p = t ? [t locationInView:self] : CGPointZero;
    UIView *hit = [self hitTest:p withEvent:event];
    HBTN_LOG("home sendEvent type=%lu at=%.0f,%.0f hit=%s",
             (unsigned long)event.type, (double)p.x, (double)p.y,
             hit ? class_getName(object_getClass(hit)) : "nil");
    if (o_home_sendEvent) ((void(*)(id, SEL, id))o_home_sendEvent)(self, _cmd, event);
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

static void KGHomeButtonTap(id self, SEL _cmd, UIButton *button) {
    HBTN_LOG("touchUpInside");
    KGHomeButtonPulse(gHomeButtonView);
    UIImpactFeedbackGenerator *feedback = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [feedback impactOccurred];
    notify_post(KGHomeButtonReturnNotification.UTF8String);
}

static void KGHomeButtonPan(id self, SEL _cmd, UIPanGestureRecognizer *pan) {
    if (pan.state == UIGestureRecognizerStateBegan) HBTN_LOG("pan began");
    UIView *container = gHomeButtonView.superview;
    if (!container) return;
    CGPoint translation = [pan translationInView:container];
    CGPoint center = gHomeButtonView.center;
    center.x += translation.x;
    center.y += translation.y;
    gHomeButtonView.center = KGHomeButtonClampedCenter(center, container.bounds.size);
    [pan setTranslation:CGPointZero inView:container];
    if (pan.state == UIGestureRecognizerStateEnded ||
        pan.state == UIGestureRecognizerStateCancelled) {
        KGHomeButtonPersist(gHomeButtonView.center);
    }
}

void KGHomeButtonInstall(UIWindowScene *scene) {
    (void)scene; // kept for ABI compatibility; the button installs in-view now
}

void KGHomeButtonInstallInView(UIView *container) {
    if (!container) return;
    if (object_getClass(container) == [UIWindow class]) {
        Class probe = objc_allocateClassPair(UIWindow.class, "KGHomeWindowEventProbe", 0);
        o_home_sendEvent = method_getImplementation(class_getInstanceMethod(UIWindow.class, @selector(sendEvent:)));
        class_addMethod(probe, @selector(sendEvent:), (IMP)h_home_sendEvent, "v@:@");
        objc_registerClassPair(probe);
        object_setClass(container, probe);
        HBTN_LOG("host window sendEvent probe attached");
    }
    if (gHomeButtonView) {
        if (gHomeButtonView.superview != container) [container addSubview:gHomeButtonView];
        [container bringSubviewToFront:gHomeButtonView];
        return;
    }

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
    button.layer.zPosition = 9999; // draw above home content
    button.isAccessibilityElement = YES;
    button.accessibilityTraits = UIAccessibilityTraitButton;
    button.accessibilityLabel = @"Home";
    button.accessibilityHint = @"One tap returns home.";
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

    Class targetClass = NSClassFromString(@"KGHomeButtonTarget");
    if (!targetClass) {
        targetClass = objc_allocateClassPair(NSObject.class, "KGHomeButtonTarget", 0);
        class_addMethod(targetClass, sel_registerName("tap:"), (IMP)KGHomeButtonTap, "v@:@");
        class_addMethod(targetClass, sel_registerName("pan:"), (IMP)KGHomeButtonPan, "v@:@");
        objc_registerClassPair(targetClass);
    }
    id target = [targetClass new];
    [button addTarget:target action:sel_registerName("tap:") forControlEvents:UIControlEventTouchUpInside];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc]
        initWithTarget:target action:sel_registerName("pan:")];
    pan.maximumNumberOfTouches = 1;
    pan.cancelsTouchesInView = NO;
    [button addGestureRecognizer:pan];

    CGPoint center = CGPointMake(container.bounds.size.width - 42.0, container.bounds.size.height - 158.0);
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:KGHomeButtonPositionKey];
    if (saved.length) center = CGPointFromString(saved);
    button.center = KGHomeButtonClampedCenter(center, container.bounds.size);

    // Last subview wins hit-testing; keep it on top for late-added siblings too.
    [container addSubview:button];
    [container bringSubviewToFront:button];
    gHomeButtonView = button;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [gHomeButtonView.superview bringSubviewToFront:gHomeButtonView];
    });

    HBTN_LOG("installed in container=%s center=%.0f,%.0f hitBtn=%d",
             class_getName(object_getClass(container)),
             (double)button.center.x, (double)button.center.y,
             [container hitTest:button.center withEvent:nil] == button);

    // Passive probe: if something later covers the button or detaches it, the
    // window's hit-test result changes over time. Log it without needing taps.
    for (double d = 3; d <= 31; d += 4) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            UIView *c = gHomeButtonView.superview;
            if (!c) { HBTN_LOG("probe t=%.0f button detached", d); return; }
            UIView *hit = [c hitTest:gHomeButtonView.center withEvent:nil];
            HBTN_LOG("probe t=%.0f container=%s subviews=%lu hit=%s enabled=%d hidden=%d alpha=%.2f inWindow=%d key=%d",
                     d, class_getName(object_getClass(c)),
                     (unsigned long)c.subviews.count,
                     hit ? class_getName(object_getClass(hit)) : "nil",
                     (int)gHomeButtonView.userInteractionEnabled,
                     (int)gHomeButtonView.hidden,
                     (double)gHomeButtonView.alpha,
                     gHomeButtonView.window != nil,
                     c == UIApplication.sharedApplication.keyWindow);
        });
    }
}
