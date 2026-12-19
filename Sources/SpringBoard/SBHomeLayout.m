// Escapist's SpringBoard — room for Escapist's navigation bar on a home screen that is not scaled.
//
// The home screen covers the whole screen, as on iOS, and Escapist's navigation bar lies over its
// bottom edge (EK_NAV_BAR_HEIGHT). SpringBoardHome puts the dock at the bottom of the root folder,
// so the dock would be under the bar. SpringBoardHome's own layout says where the dock goes, and
// that layout is changed here, the way iOS's own layouts differ from one screen to another:
//
//   - the dock is made taller by what the bar needs and its platter (or, for a dock without a
//     platter, its icons) moved up by as much: the platter ends above the bar;
//   - the pages above the dock get that much less height, and SpringBoardHome spaces the rows of a
//     page by the page's height while it sizes widgets from the screen type. With a lower page the
//     rows came closer than the widgets are tall (a widget's name ran into the row below, build
//     252d42181e35). So the page's top and bottom insets are made smaller by the same amount: the
//     rows keep the spacing they have on iOS and the widgets fit their cells.
//
// Before this, the home screen was laid out for the whole screen and shown scaled down to the
// space above the bar, which left margins at the sides of folders and of the App Library.
//
// The layouts come from -[SBHDefaultIconListLayoutProvider makeLayoutForIconLocation:] (iOS 26.1:
// the root folder's dock metrics are in the layout's rootFolderVisualConfiguration, read by
// SBDockView / SBRootFolderView; the page insets are the configuration's portraitLayoutInsets).
// Only the layouts of the root folder (SBIconLocationRoot…) for this device's screen type change.
#import "SpringBoard.h"
#import <objc/message.h>
#import <objc/runtime.h>
#include "../Shared/EKProtocol.h"

#define SBLog(fmt, ...) NSLog(@"SpringBoard: " fmt, ##__VA_ARGS__)

static BOOL SBAnswers(id obj, NSString *sel)
{
    return obj && [obj respondsToSelector:NSSelectorFromString(sel)];
}

static CGFloat SBGetDouble(id obj, NSString *sel)
{
    return ((double (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(sel));
}

static UIEdgeInsets SBGetInsets(id obj, NSString *sel)
{
    return ((UIEdgeInsets (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(sel));
}

/// The status bar's height in SpringBoard's window (the scene's safe area), 0 if not known yet.
static CGFloat SBTopSafeInset(void)
{
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *w in ((UIWindowScene *)scene).windows)
            if (w.safeAreaInsets.top > 0) return w.safeAreaInsets.top;
    }
    return 0;
}

static NSString *SBInsetsString(UIEdgeInsets i)
{
    return [NSString stringWithFormat:@"{%.1f %.1f %.1f %.1f}", i.top, i.left, i.bottom, i.right];
}

/// The layout with room for the bar, or nil to keep SpringBoardHome's.
static id SBLayoutWithRoomForBar(id provider, NSString *location, id layout)
{
    if (![location isKindOfClass:NSString.class] || ![location hasPrefix:@"SBIconLocationRoot"]) return nil;
    // layouts made for other screens (widget metrics for the gallery) stay as they are
    Class Provider = [provider class];
    if (SBAnswers(provider, @"screenType") && [Provider respondsToSelector:NSSelectorFromString(@"currentDeviceScreenType")]) {
        unsigned long long type = ((unsigned long long (*)(id, SEL))objc_msgSend)(provider, NSSelectorFromString(@"screenType"));
        unsigned long long device = ((unsigned long long (*)(id, SEL))objc_msgSend)(Provider, NSSelectorFromString(@"currentDeviceScreenType"));
        if (type != device) return nil;
    }
    if (!SBAnswers(layout, @"layoutConfiguration") || ![layout respondsToSelector:NSSelectorFromString(@"initWithLayoutConfiguration:")]) return nil;
    id config = [((id (*)(id, SEL))objc_msgSend)(layout, NSSelectorFromString(@"layoutConfiguration")) copy];
    id visual = SBAnswers(config, @"rootFolderVisualConfiguration") ? ((id (*)(id, SEL))objc_msgSend)(config, NSSelectorFromString(@"rootFolderVisualConfiguration")) : nil;
    if (!SBAnswers(visual, @"dockViewHeight") || !SBAnswers(visual, @"setDockViewHeight:") || !SBAnswers(visual, @"dockBackgroundViewInsets") ||
        !SBAnswers(visual, @"setDockBackgroundViewInsets:") || !SBAnswers(visual, @"dockListViewInsets") || !SBAnswers(visual, @"setDockListViewInsets:") ||
        !SBAnswers(config, @"portraitLayoutInsets") || !SBAnswers(config, @"setPortraitLayoutInsets:")) {
        static BOOL logged;
        if (!logged) { logged = YES; SBLog(@"layout: SpringBoardHome's layout has no dock metrics here; the dock stays under the bar"); }
        return nil;
    }

    // The dock: its platter (inset dock) ends above the bar; a dock without a platter keeps its
    // background down to the edge and only its icons move up.
    static BOOL gestures;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gestures = [[SBKernel call:EK_OP_SB_INFO request:nil error:NULL][@"gestureOnly"] boolValue]; });
    if (gestures) return nil;
    CGFloat bar = EK_NAV_BAR_HEIGHT;
    CGFloat height = SBGetDouble(visual, @"dockViewHeight");
    UIEdgeInsets background = SBGetInsets(visual, @"dockBackgroundViewInsets");
    UIEdgeInsets list = SBGetInsets(visual, @"dockListViewInsets");
    BOOL inset = SBAnswers(visual, @"dockBackgroundViewCornerRadius") && SBGetDouble(visual, @"dockBackgroundViewCornerRadius") > 0;
    CGFloat below = inset ? background.bottom : list.bottom;   // what is under the dock on iOS
    CGFloat lift = MAX(0, ceil(bar - below));
    if (lift <= 0) return nil;
    ((void (*)(id, SEL, double))objc_msgSend)(visual, NSSelectorFromString(@"setDockViewHeight:"), height + lift);
    if (inset) background.bottom += lift;
    else list.bottom += lift;
    ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(visual, NSSelectorFromString(@"setDockBackgroundViewInsets:"), background);
    ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(visual, NSSelectorFromString(@"setDockListViewInsets:"), list);

    // The pages: the same height comes out of their insets, so the rows keep iOS's spacing. The
    // bottom inset keeps room for the last row's names; the top one stays below the status bar.
    UIEdgeInsets page = SBGetInsets(config, @"portraitLayoutInsets"), original = page;
    BOOL labels = !SBAnswers(config, @"showsLabels") || ((BOOL (*)(id, SEL))objc_msgSend)(config, NSSelectorFromString(@"showsLabels"));
    CGFloat bottomFloor = MIN(page.bottom, labels ? 18 : 4);
    CGFloat safeTop = SBTopSafeInset();
    CGFloat topFloor = safeTop > 0 ? MIN(page.top, safeTop + 8) : MAX(0, page.top - 16);
    CGFloat canBottom = MAX(0, page.bottom - bottomFloor), canTop = MAX(0, page.top - topFloor);
    CGFloat fromBottom = MIN(canBottom, lift / 2);
    CGFloat fromTop = MIN(canTop, lift - fromBottom);
    fromBottom = MIN(canBottom, lift - fromTop);
    page.bottom -= fromBottom;
    page.top -= fromTop;
    ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(config, NSSelectorFromString(@"setPortraitLayoutInsets:"), page);
    CGFloat left = lift - fromBottom - fromTop;

    static NSMutableSet *logged;
    if (logged == nil) logged = [NSMutableSet set];
    if (![logged containsObject:location]) {
        [logged addObject:location];
        SBLog(@"layout %@: dock %.1f → %.1f (%@ inset %.1f, lifted %.1f for the bar %.0f); page insets %@ → %@ (status bar %.1f)%@",
              location, height, height + lift, inset ? @"platter" : @"icons", below, lift, bar, SBInsetsString(original), SBInsetsString(page), safeTop,
              left > 0.5 ? [NSString stringWithFormat:@"; %.1f could not come out of the insets: rows %.1f closer", left, left] : @"");
    }
    return ((id (*)(id, SEL, id))objc_msgSend)([[layout class] alloc], NSSelectorFromString(@"initWithLayoutConfiguration:"), config);
}

static IMP gOrigMakeLayout;

static id SBMakeLayoutForIconLocation(id self, SEL _cmd, NSString *location)
{
    id layout = ((id (*)(id, SEL, id))gOrigMakeLayout)(self, _cmd, location);
    @try {
        id adjusted = SBLayoutWithRoomForBar(self, location, layout);
        if (adjusted) return adjusted;
    } @catch (NSException *e) {
        static BOOL logged;
        if (!logged) { logged = YES; SBLog(@"layout: kept SpringBoardHome's for %@: %@", location, e.reason); }
    }
    return layout;
}

@implementation SBHomeLayout

+ (void)installHooks
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class Provider = NSClassFromString(@"SBHDefaultIconListLayoutProvider");
        Method m = Provider ? class_getInstanceMethod(Provider, NSSelectorFromString(@"makeLayoutForIconLocation:")) : NULL;
        if (m == NULL) {
            SBLog(@"layout: -[SBHDefaultIconListLayoutProvider makeLayoutForIconLocation:] not found; the dock stays under the bar");
            return;
        }
        gOrigMakeLayout = method_setImplementation(m, (IMP)SBMakeLayoutForIconLocation);
    });
}

@end
