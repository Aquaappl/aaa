#import "EKNativeDeck.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKPaths.h"
#import <objc/runtime.h>
#import <dlfcn.h>

// SBFluidSwitcherViewController needs a live scene coordinator. Its deck modifier,
// scroll view and snapshot pages can work on local geometry and ordinary UIViews.
@protocol EKDeckAPI <NSObject>
- (void)_applyPrototypeSettings;
- (double)_switcherCardScale;
- (double)scrollProgressForIndex:(NSUInteger)index;
- (double)leadingOffsetForIndex:(NSUInteger)index displayItemsCount:(NSUInteger)count scrollProgress:(double)progress;
- (double)titleOpacityForIndex:(NSUInteger)index;
- (double)scaleForIndex:(NSUInteger)index;
@end

@protocol EKPageAPI
- (void)setView:(UIView *)view animated:(BOOL)animated;
@end

@interface EKSnapshotContent : UIView
@property NSInteger orientation;
@property (getter=isActive) BOOL active;
@property (getter=isVisible) BOOL visible;
@end
@implementation EKSnapshotContent
- (void)setMaskedCorners:(CACornerMask)mask { self.layer.maskedCorners = mask; }
- (void)setCornerRadius:(CGFloat)radius { self.layer.cornerRadius = radius; }
- (BOOL)contentRequiresGroupOpacity { return NO; }
- (void)invalidate { [self removeFromSuperview]; }
@end

@interface EKNativeDeck ()
@property CGRect bounds;
@property NSUInteger count;
@property double progress;
@property (strong) id settings;
@property (strong) id<EKDeckAPI> modifier;
@property (copy) NSString *marker;
@property Class pageClass, scrollClass;
@property NSUInteger pages;
@end

// Supply only the geometry of this deck to a private subclass. No system class is changed.
static char contextKey;
static EKNativeDeck *Context(id obj) { return objc_getAssociatedObject(obj, &contextKey); }
static CGRect Bounds(id obj, SEL cmd) { return Context(obj).bounds; }
static NSUInteger Count(id obj, SEL cmd) { return Context(obj).count; }
static double Progress(id obj, SEL cmd) { return Context(obj).progress; }
static id Settings(id obj, SEL cmd) { return Context(obj).settings; }
static BOOL RightToLeft(id obj, SEL cmd) { return NO; } // input order is newest on the right

static Class DeckClass(void)
{
    static Class result;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class base = NSClassFromString(@"SBDeckSwitcherModifier");
        if (!base) return;
        Class cls = objc_allocateClassPair(base, "EKLocalDeckModifier", 0);
        if (!cls) return;
        struct { SEL sel; IMP imp; const char *type; } inputs[] = {
            { NSSelectorFromString(@"containerViewBounds"), (IMP)Bounds, "{CGRect={CGPoint=dd}{CGSize=dd}}@:" },
            { NSSelectorFromString(@"switcherViewBounds"), (IMP)Bounds, "{CGRect={CGPoint=dd}{CGSize=dd}}@:" },
            { NSSelectorFromString(@"numberOfItems"), (IMP)Count, "Q@:" },
            { NSSelectorFromString(@"_scrollProgress"), (IMP)Progress, "d@:" },
            { NSSelectorFromString(@"switcherSettings"), (IMP)Settings, "@@:" },
            { NSSelectorFromString(@"isRTLEnabled"), (IMP)RightToLeft, "B@:" },
        };
        for (NSUInteger i = 0; i < sizeof(inputs)/sizeof(inputs[0]); i++)
            class_addMethod(cls, inputs[i].sel, inputs[i].imp, inputs[i].type);
        objc_registerClassPair(cls);
        result = cls;
    });
    return result;
}

@implementation EKNativeDeck
+ (instancetype)beginWithBounds:(CGRect)bounds count:(NSUInteger)count
{
    if (!count || CGRectIsEmpty(bounds)) return nil;
    static BOOL unavailable, checked;
    if (unavailable) return nil;
    // An app update still loads the same system framework. Retry after an OS update.
    NSString *marker = [EKPaths.base stringByAppendingPathComponent:
        [@"DeckStarting-" stringByAppendingString:UIDevice.currentDevice.systemVersion]];
    BOOL interrupted = NO;
    if (!checked) {
        NSFileManager *fm = NSFileManager.defaultManager;
        for (NSString *file in [fm contentsOfDirectoryAtPath:EKPaths.base error:nil]) {
            if (![file hasPrefix:@"SwitcherStarting-"]) continue;
            if (![fm fileExistsAtPath:marker])
                [fm moveItemAtPath:[EKPaths.base stringByAppendingPathComponent:file] toPath:marker error:nil];
            interrupted = YES;
        }
        interrupted |= [fm fileExistsAtPath:marker];
    }
    if (!checked && (interrupted || ![NSData.data writeToFile:marker atomically:YES])) {
        unavailable = YES;
        EKLog(@"switcher: previous start interrupted or marker unavailable, using local cards");
        return nil;
    }
    EKNativeDeck *deck = [self new];
    if (!checked) deck.marker = marker;
    checked = YES;
    deck.bounds = bounds;
    deck.count = count;
    @try {
        static void *framework;
        if (!framework) framework = dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard", RTLD_NOW | RTLD_LOCAL);
        if (!framework) {
            EKLog(@"switcher: SpringBoard unavailable: %s", dlerror() ?: "unknown");
            unavailable = YES;
            [deck finish];
            return nil;
        }
        Class scroll = NSClassFromString(@"SBAppSwitcherScrollView");
        Class page = NSClassFromString(@"SBAppSwitcherPageView");
        if ([scroll isSubclassOfClass:UIScrollView.class]) deck.scrollClass = scroll;
        if ([page isSubclassOfClass:UIView.class] && [page instancesRespondToSelector:@selector(setView:animated:)])
            deck.pageClass = page;
        Class domain = NSClassFromString(@"SBAppSwitcherDomain");
        if ([domain respondsToSelector:NSSelectorFromString(@"rootSettings")])
            deck.settings = [domain valueForKey:@"rootSettings"];
        Class cls = DeckClass();
        if (deck.settings && [cls instancesRespondToSelector:@selector(_applyPrototypeSettings)] &&
            [cls instancesRespondToSelector:@selector(_switcherCardScale)] &&
            [cls instancesRespondToSelector:@selector(scrollProgressForIndex:)] &&
            [cls instancesRespondToSelector:@selector(scaleForIndex:)] &&
            [cls instancesRespondToSelector:@selector(leadingOffsetForIndex:displayItemsCount:scrollProgress:)]) {
            id<EKDeckAPI> mod = [cls new];
            objc_setAssociatedObject(mod, &contextKey, deck, OBJC_ASSOCIATION_ASSIGN);
            deck.modifier = mod;
            [mod _applyPrototypeSettings];
            double size = [mod _switcherCardScale];
            if (!(size > 0 && size <= 1)) deck.modifier = nil;
        }
    } @catch (NSException *e) {
        EKLog(@"switcher: native setup %@", e.reason);
        deck.modifier = nil;
    }
    return deck;
}

- (void)dealloc
{
    if (_modifier) objc_setAssociatedObject(_modifier, &contextKey, nil, OBJC_ASSOCIATION_ASSIGN);
}

- (UIScrollView *)scrollView:(CGRect)frame
{
    @try { return [[_scrollClass alloc] initWithFrame:frame]; }
    @catch (NSException *e) { EKLog(@"switcher: scroll %@", e.reason); _scrollClass = Nil; return nil; }
}

- (UIView *)pageWithContent:(UIView *)content
{
    if (!_pageClass) return nil;
    @try {
        EKSnapshotContent *container = [[EKSnapshotContent alloc] initWithFrame:content.bounds];
        container.visible = YES;
        [container addSubview:content];
        UIView<EKPageAPI> *page = [[_pageClass alloc] initWithFrame:content.bounds];
        page.userInteractionEnabled = NO;
        [page setView:container animated:NO];
        [page layoutIfNeeded];
        if ([container isDescendantOfView:page] && !CGRectIsEmpty(container.bounds)) {
            _pages++;
            return page;
        }
        EKLog(@"switcher: page has no attached snapshot");
    } @catch (NSException *e) { EKLog(@"switcher: snapshot page %@", e.reason); }
    _pageClass = Nil;
    [content removeFromSuperview];
    return nil;
}

- (BOOL)placeIndex:(NSUInteger)index count:(NSUInteger)count focus:(CGFloat)focus
            center:(CGFloat *)x scale:(CGFloat *)scale titleAlpha:(CGFloat *)alpha
{
    if (!_modifier || index >= count || !isfinite(focus)) return NO;
    @try {
        _count = count;
        CGFloat clamped = MIN(MAX(0, focus), count - 1);
        NSUInteger i = (NSUInteger)floor(clamped);
        double start = [_modifier scrollProgressForIndex:i];
        double end = i + 1 < count ? [_modifier scrollProgressForIndex:i+1] : start;
        _progress = start + (end - start) * (clamped - i);
        double s = [_modifier scaleForIndex:index];
        double dx = [_modifier leadingOffsetForIndex:index displayItemsCount:count scrollProgress:_progress];
        if (isfinite(dx) && s > 0 && s <= 1 && isfinite(_progress) &&
            (fabs(focus - index) > 0.01 || fabs(dx) < _bounds.size.width * 0.5)) {
            if ([(id)_modifier respondsToSelector:@selector(titleOpacityForIndex:)]) {
                double value = [_modifier titleOpacityForIndex:index];
                if (value >= 0 && value <= 1) *alpha = value;
            }
            *x = _bounds.size.width / 2 + dx;
            *scale = s;
            return YES;
        }
        EKLog(@"switcher: invalid deck geometry index=%lu progress=%g scale=%g offset=%g", (unsigned long)index, _progress, s, dx);
    } @catch (NSException *e) { EKLog(@"switcher: deck geometry %@", e.reason); }
    _modifier = nil;
    return NO;
}

- (void)finish
{
    if (!_marker) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        EKLog(@"switcher: modifier=%@ scroll=%@ page=%@ snapshots=%lu/%lu", [self.modifier class],
              self.scrollClass, self.pageClass, (unsigned long)self.pages, (unsigned long)self.count);
    });
    [NSFileManager.defaultManager removeItemAtPath:_marker error:nil];
    _marker = nil;
}
@end
