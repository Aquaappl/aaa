#import "KGHomeSurfaceAdapter.h"
#import "KGHostHomeSurface.h"
#import <objc/message.h>

extern void CLOG(const char *format, ...);

@implementation KGHomeSurfaceAdapter

+ (instancetype)sharedAdapter {
    static KGHomeSurfaceAdapter *adapter;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ adapter = [self new]; });
    return adapter;
}

- (UIView *)homeView {
    return KGHostHomeSurfaceView();
}

- (id)iconManager {
    return KGHostHomeSurfaceIconManager();
}

- (BOOL)attachToHomeView:(UIView *)view {
    UIView *home = self.homeView;
    if (!view || !home) {
        CLOG("[home-surface] attach skipped: view=%p home=%p", view, home);
        return NO;
    }
    if (view.superview == home) return YES;
    [view removeFromSuperview];
    view.frame = home.bounds;
    view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [home addSubview:view];
    CLOG("[home-surface] attached %s to home", class_getName(object_getClass(view)));
    return YES;
}

- (void)detachView:(UIView *)view {
    if (!view) return;
    if (view.superview) [view removeFromSuperview];
}

@end
