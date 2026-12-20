// Short-lived guest. Only numeric samples cross the pipe, never scenes or snapshots.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import "../Shared/EKDeckSamples.h"

@protocol EKDeckAPI <NSObject>
- (void)_applyPrototypeSettings;
- (double)_switcherCardScale;
- (double)scrollProgressForIndex:(NSUInteger)index;
- (double)leadingOffsetForIndex:(NSUInteger)index displayItemsCount:(NSUInteger)count scrollProgress:(double)progress;
- (double)titleOpacityForIndex:(NSUInteger)index;
- (double)scaleForIndex:(NSUInteger)index;
@end

@interface WGDeck : NSObject
@property CGRect bounds;
@property NSUInteger count;
@property double progress;
@property (strong) id settings;
@property (strong) id<EKDeckAPI> modifier;
@end

// Supply only the geometry of this deck to a private subclass. No system class is changed.
static char contextKey;
static WGDeck *Context(id obj) { return objc_getAssociatedObject(obj, &contextKey); }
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

@implementation WGDeck
+ (instancetype)make:(CGRect)bounds count:(NSUInteger)count
{
    WGDeck *deck = [self new];
    deck.bounds = bounds;
    deck.count = count;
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

    return deck.modifier ? deck : nil;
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
        NSLog(@"switcher: invalid deck geometry index=%lu progress=%g scale=%g offset=%g", (unsigned long)index, _progress, s, dx);
    } @catch (NSException *e) { NSLog(@"switcher: deck geometry %@", e.reason); }
    _modifier = nil;
    return NO;
}

@end

int WGDeckSamples(int argc, char **argv)
{
    if (argc != 5) return 2;
    CGSize size = CGSizeMake(atof(argv[2]), atof(argv[3]));
    NSUInteger count = atoi(argv[4]);
    if (!EKDeckInput(size.width, size.height, count)) return 2;
    @try {
        WGDeck *deck = [WGDeck make:(CGRect){CGPointZero, size} count:count];
        if (!deck) { puts("deck-error: modifier or settings unavailable"); return 3; }
        NSMutableArray *rows = [NSMutableArray array];
        for (NSUInteger step = 0; step <= (count-1)*EKDeckSteps; ++step) {
            CGFloat focus = (CGFloat)step / EKDeckSteps;
            for (NSUInteger i = 0; i < count; ++i) {
                CGFloat x, scale, alpha = -1;
                if (![deck placeIndex:i count:count focus:focus center:&x scale:&scale titleAlpha:&alpha]) {
                    puts("deck-error: modifier rejected geometry");
                    return 4;
                }
                [rows addObject:@[@(x), @(scale), @(alpha)]];
            }
        }
        NSData *data = [NSJSONSerialization dataWithJSONObject:rows options:0 error:nil];
        if (!data) return 5;
        printf("\ndeck-data:%.*s\n", (int)data.length, (const char *)data.bytes);
        return 0;
    } @catch (NSException *e) {
        printf("deck-error: %s\n", e.name.UTF8String);
        return 6;
    }
}
