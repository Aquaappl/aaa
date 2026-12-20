// Escapist's SpringBoard (see SpringBoard.h).
#import "SpringBoard.h"
#import "Widgets/WGSpringBoard.h"
#import <CoreImage/CoreImage.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#include "../Shared/EKProtocol.h"
#include <notify.h>

// Home screen widgets (Widgets/): the apps' WidgetKit extensions, run by EscapistWidgetHost.

#define SBLog(fmt, ...) NSLog(@"SpringBoard: " fmt, ##__VA_ARGS__)

#pragma mark - Calling SpringBoardHome without headers

// SpringBoardHome has no public headers. Classes are looked up by name and messages that may not
// exist in this iOS version are checked first, so a missing one is logged instead of crashing.

static BOOL SBResponds(id obj, NSString *sel)
{
    if (obj == nil) return NO;
    if ([obj respondsToSelector:NSSelectorFromString(sel)]) return YES;
    SBLog(@"%@ does not answer %@", [obj class], sel);
    return NO;
}

static id SBGet(id obj, NSString *sel)
{
    if (!SBResponds(obj, sel)) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(sel));
}

static void SBSetObject(id obj, NSString *sel, id value)
{
    if (SBResponds(obj, sel)) ((void (*)(id, SEL, id))objc_msgSend)(obj, NSSelectorFromString(sel), value);
}

static void SBSetBool(id obj, NSString *sel, BOOL value)
{
    if (SBResponds(obj, sel)) ((void (*)(id, SEL, BOOL))objc_msgSend)(obj, NSSelectorFromString(sel), value);
}

static void SBSetInteger(id obj, NSString *sel, NSInteger value)
{
    if (SBResponds(obj, sel)) ((void (*)(id, SEL, NSInteger))objc_msgSend)(obj, NSSelectorFromString(sel), value);
}

static void SBCall(id obj, NSString *sel)
{
    if (SBResponds(obj, sel)) ((void (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(sel));
}

static BOOL SBAsk(id obj, NSString *sel, id arg)
{
    if (!SBResponds(obj, sel)) return NO;
    return ((BOOL (*)(id, SEL, id))objc_msgSend)(obj, NSSelectorFromString(sel), arg);
}

static Class SBClass(NSString *name)
{
    Class c = NSClassFromString(name);
    if (c == Nil) SBLog(@"class %@ is missing", name);
    return c;
}

#pragma mark - Delegates that answer everything

// SpringBoardHome sends some delegate and data-source messages without asking first. The objects
// below answer the ones they do not implement with zero / nil / NO (types from the protocol when
// the runtime knows it) and log each such message once, so the next build can implement it.

@implementation EKSBAnswering

+ (NSArray<NSString *> *)answeredProtocols { return @[]; }

- (NSMethodSignature *)methodSignatureForSelector:(SEL)sel
{
    NSMethodSignature *s = [super methodSignatureForSelector:sel];
    if (s) return s;
    for (NSString *name in [self.class answeredProtocols]) {
        Protocol *p = objc_getProtocol(name.UTF8String);
        if (p == NULL) continue;
        for (int required = 0; required < 2; required++) {
            struct objc_method_description d = protocol_getMethodDescription(p, sel, required, YES);
            if (d.types) return [NSMethodSignature signatureWithObjCTypes:d.types];
        }
    }
    // unknown: assume object arguments and an object (or nothing) back
    NSUInteger args = 0;
    for (const char *c = sel_getName(sel); *c; c++) if (*c == ':') args++;
    NSMutableString *types = [NSMutableString stringWithString:@"@@:"];
    for (NSUInteger i = 0; i < args; i++) [types appendString:@"@"];
    return [NSMethodSignature signatureWithObjCTypes:types.UTF8String];
}

- (void)forwardInvocation:(NSInvocation *)inv
{
    static NSMutableSet *seen;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seen = [NSMutableSet set]; });
    NSString *key = [NSString stringWithFormat:@"%@ %@", self.class, NSStringFromSelector(inv.selector)];
    @synchronized(seen) {
        if (![seen containsObject:key]) {
            [seen addObject:key];
            SBLog(@"answered %@ with zero (%s)", key, inv.methodSignature.methodReturnType);
        }
    }
    NSUInteger len = inv.methodSignature.methodReturnLength;
    if (len) {
        void *zero = calloc(1, len);
        [inv setReturnValue:zero];
        free(zero);
    }
}

@end

#pragma mark - Kernel

@implementation SBKernel
+ (NSDictionary *)call:(uint32_t)op request:(NSDictionary *)request error:(int *)error
{
    Class k = NSClassFromString(@"EKGuestKernel");
    if (k == Nil) { if (error) *error = 78; return nil; }   // ENOSYS: not running inside Escapist
    NSDictionary *(*send)(id, SEL, uint32_t, NSDictionary *, int *) = (void *)objc_msgSend;
    return send(k, @selector(call:request:error:), op, request, error);
}
@end

#pragma mark - Applications

// Keep all three lookups in the process that owns SBIconView and loads Home tweaks.
@protocol EKLocalHomeResources <NSObject>
- (instancetype)initWithCGImage:(CGImageRef)image scale:(CGFloat)scale orientation:(NSInteger)orientation wallpaperFileURL:(NSURL *)url;
- (instancetype)initWithVariant:(NSInteger)variant type:(NSInteger)type;
- (instancetype)initWithFrame:(CGRect)frame configuration:(id)config variant:(NSInteger)variant cacheGroup:(NSString *)group delegate:(id)delegate options:(NSUInteger)options;
- (id)imageForSize:(CGSize)size scale:(CGFloat)scale;
- (instancetype)initWithAnimationContainer:(id)container targetIcon:(id)icon;
- (void)setFraction:(double)fraction;
- (void)animateToFraction:(double)value afterDelay:(double)delay withCompletion:(void (^)(BOOL))completion;
- (void)prepare;
- (void)cleanup;
@end

static UIImage *SBLocalMask(CGSize size, CGFloat scale)
{
    @try {
        Class cls = NSClassFromString(@"ISShapeCompositorResource");
        if (![cls respondsToSelector:NSSelectorFromString(@"continuousRoundedRectShape")]) return nil;
        id<EKLocalHomeResources> shape = SBGet(cls, @"continuousRoundedRectShape");
        if (![shape respondsToSelector:@selector(imageForSize:scale:)]) return nil;
        id image = [shape imageForSize:size scale:scale];
        if ([image isKindOfClass:UIImage.class]) return image;
        for (NSString *name in @[@"CGImage", @"cgImage"]) {
            SEL sel = NSSelectorFromString(name);
            NSMethodSignature *sig = [image methodSignatureForSelector:sel];
            if (sig && !strcmp(sig.methodReturnType, @encode(CGImageRef))) {
                CGImageRef cg = ((CGImageRef(*)(id,SEL))objc_msgSend)(image,sel);
                if (cg) return [UIImage imageWithCGImage:cg scale:scale orientation:UIImageOrientationUp];
            }
        }
    } @catch (NSException *e) { }
    return nil;
}

// The guest has no system poster or wallpaper store. Supply the user's cropped image
// directly and leave cacheGroup and the file URL nil to keep rendering in memory.
static UIView *SBLocalWallpaper(UIImage *image, CGRect bounds, BOOL blur, BOOL *didBlur)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!NSClassFromString(@"PBUIStaticWallpaperView"))
            dlopen("/System/Library/PrivateFrameworks/PaperBoardUI.framework/PaperBoardUI", RTLD_LAZY | RTLD_LOCAL);
    });
    Class pic = NSClassFromString(@"PBUIWallpaperImage");
    Class cfg = NSClassFromString(@"PBUIWallpaperConfiguration");
    Class view = NSClassFromString(@"PBUIStaticWallpaperView");
    if (!image.CGImage || ![pic instancesRespondToSelector:@selector(initWithCGImage:scale:orientation:wallpaperFileURL:)] ||
        ![cfg instancesRespondToSelector:@selector(initWithVariant:type:)] ||
        ![view instancesRespondToSelector:@selector(initWithFrame:configuration:variant:cacheGroup:delegate:options:)]) return nil;
    id photo = [(id<EKLocalHomeResources>)[pic alloc] initWithCGImage:image.CGImage scale:image.scale orientation:image.imageOrientation wallpaperFileURL:nil];
    if (!photo) return nil;
    id config = [(id<EKLocalHomeResources>)[cfg alloc] initWithVariant:1 type:0];
    [config setValue:photo forKey:@"wallpaperImage"];
    [config setValue:[NSClassFromString(@"PBUIWallpaperOptions") new] forKey:@"wallpaperOptions"];
    if (!config || ![config valueForKey:@"wallpaperImage"]) return nil;
    UIView *wall = (id)[(id<EKLocalHomeResources>)[view alloc] initWithFrame:bounds configuration:config variant:1 cacheGroup:nil delegate:nil options:0];
    if (!wall) return nil;
    wall.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    wall.userInteractionEnabled = NO;
    if ([wall respondsToSelector:NSSelectorFromString(@"setParallaxEnabled:")])
        SBSetBool(wall, @"setParallaxEnabled:", !UIAccessibilityIsReduceMotionEnabled());
    if (blur && [wall respondsToSelector:NSSelectorFromString(@"_blurredImage")]) {
        UIImage *result = SBGet(wall, @"_blurredImage");
        if ([result isKindOfClass:UIImage.class] && result.CGImage) {
            UIImageView *overlay = [[UIImageView alloc] initWithImage:result];
            overlay.frame = wall.bounds;
            overlay.contentMode = UIViewContentModeScaleAspectFill;
            overlay.autoresizingMask = wall.autoresizingMask;
            [wall addSubview:overlay];
            *didBlur = YES;
        }
    }
    return wall;
}

@protocol EKIconSegmenter
- (instancetype)initWithIdiom:(NSUInteger)idiom;
- (CGImageRef)createForegroundImageWithCGImage:(CGImageRef)image feedback:(id __autoreleasing *)feedback CF_RETURNS_RETAINED;
- (CGImageRef)createSolariumTintableImageWithCGImage:(CGImageRef)image feedback:(id __autoreleasing *)feedback CF_RETURNS_RETAINED;
@end

@implementation SBApplication {
    NSBundle *_bundle;
    UIImage *_icon, *_darkIcon, *_glassSource, *_glassIcon;
    BOOL _iconLoaded, _darkIconLoaded, _themed;
}

+ (NSArray<NSString *> *)answeredProtocols { return @[ @"SBLeafIconDataSource", @"SBIconDataSource" ]; }

- (NSBundle *)bundle
{
    if (_bundle == nil && self.path.length) _bundle = [NSBundle bundleWithPath:self.path];
    return _bundle;
}

/// The bundle with the icon: the app's own, or for Escapist's loader entry (no path) Escapist's.
- (NSBundle *)iconBundle
{
    NSBundle *b = self.bundle;
    if (b == nil && self.iconBundlePath.length) b = [NSBundle bundleWithPath:self.iconBundlePath];
    return b;
}

static size_t SBPixels(UIImage *image)
{
    CGImageRef cg = image.CGImage;
    return cg ? MIN(CGImageGetWidth(cg), CGImageGetHeight(cg)) : 0;
}

// UIKit can throw while it reads an app's asset catalog ("Need an imageRef": an icon it has no flat
// image for, such as an Icon Composer icon). Thrown here it took SpringBoard down at every start, so
// one app's icon kept the home screen from coming up. A name that threw once is not asked again.
static UIImage *SBImageNamedSafely(NSBundle *b, NSString *name, UITraitCollection *traits)
{
    static NSMutableSet<NSString *> *failed;
    if (!failed) failed = [NSMutableSet set];
    NSString *key = [NSString stringWithFormat:@"%@/%@/%ld", b.bundlePath, name, (long)traits.userInterfaceStyle];
    if ([failed containsObject:key]) return nil;
    @try {
        return [UIImage imageNamed:name inBundle:b compatibleWithTraitCollection:traits];
    } @catch (NSException *e) {
        [failed addObject:key];
        SBLog(@"icon: %@ in %@ could not be read from the asset catalog (%@: %@); using the bundle's files",
              name, b.bundlePath.lastPathComponent, e.name, e.reason);
        return nil;
    }
}

static UIImage *SBImageFileSafely(NSString *path)
{
    BOOL dir = NO;
    if (![NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&dir] || dir) return nil;
    @try { return [UIImage imageWithContentsOfFile:path]; }
    @catch (NSException *e) { SBLog(@"icon: %@ could not be read (%@)", path.lastPathComponent, e.reason); return nil; }
}

static UIImage *SBLoadImageForTraits(NSBundle *b, NSString *name, UITraitCollection *traits)
{
    if (![name isKindOfClass:NSString.class] || !name.length || ![name.lastPathComponent isEqual:name]) return nil;
    UITraitCollection *requested = [UITraitCollection traitCollectionWithTraitsFromCollections:@[
        traits ?: [UITraitCollection traitCollectionWithUserInterfaceStyle:UIUserInterfaceStyleLight],
        [UITraitCollection traitCollectionWithDisplayScale:UIScreen.mainScreen.scale]]];
    UIImage *best = SBImageNamedSafely(b, name, requested);
    if (traits && best) return best;
    NSString *stem = [name.pathExtension.lowercaseString isEqual:@"png"] ? name.stringByDeletingPathExtension : name;
    for (NSString *suffix in @[ @"@3x~iphone.png", @"@3x.png", @"@2x~iphone.png", @"@2x.png", @".png", @"" ]) {
        UIImage *img = SBImageFileSafely([b.bundlePath stringByAppendingPathComponent:[stem stringByAppendingString:suffix]]);
        if (SBPixels(img) > SBPixels(best)) best = img;
    }
    return best;
}

static UIImage *SBLoadImage(NSBundle *b, NSString *name) { return SBLoadImageForTraits(b, name, nil); }

// Theme icons. Icon theme tweaks hook IconServices, which Escapist's SpringBoard does not draw with
// (see above), so a theme applied with LumenBoard left every icon as it was (build a1613fe16f72).
// LumenBoard writes the icon it chose for each app into IconMap.plist (lowercased bundle id →
// Light / Dark / Tinted image, jailbreak paths); the icons come from there when it has one.
static NSDictionary *SBThemeIconMap(void)
{
    static NSDictionary *map;
    static NSDate *stamp;
    static CFAbsoluteTime checked;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (map && now - checked < 2) return map;
    checked = now;
    NSString *jb = [NSClassFromString(@"EKGuestKernel") performSelector:@selector(jbroot)];
    if (jb.length == 0) return nil;
    NSString *path = [jb stringByAppendingPathComponent:@"var/mobile/Library/LumenBoard/IconMap.plist"];
    NSDate *m = [NSFileManager.defaultManager attributesOfItemAtPath:path error:nil].fileModificationDate;
    if (m == nil) { map = nil; stamp = nil; return nil; }
    if (map && [m isEqualToDate:stamp]) return map;
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:path];
    NSDictionary *icons = [d[@"Icons"] isKindOfClass:NSDictionary.class] ? d[@"Icons"] : nil;
    map = icons ?: @{};
    stamp = m;
    static BOOL logged;
    if (!logged) { logged = YES; SBLog(@"theme icons: LumenBoard's IconMap.plist has %lu app(s)", (unsigned long)map.count); }
    return map;
}

static UIImage *SBThemeIcon(NSString *bundleID, BOOL dark)
{
    if (bundleID.length == 0) return nil;
    NSDictionary *entry = SBThemeIconMap()[bundleID.lowercaseString];
    if (![entry isKindOfClass:NSDictionary.class]) return nil;
    NSString *file = dark && [entry[@"Dark"] isKindOfClass:NSString.class] ? entry[@"Dark"] : entry[@"Light"];
    if (![file isKindOfClass:NSString.class] || file.length == 0) return nil;
    NSString *real = file;
    if ([file hasPrefix:@"/rootfs/"]) real = [file substringFromIndex:7];
    else {
        NSString *jb = [NSClassFromString(@"EKGuestKernel") performSelector:@selector(jbroot)];
        if (jb.length && ![file hasPrefix:jb]) real = [jb stringByAppendingString:file];
    }
    UIImage *img = [UIImage imageWithContentsOfFile:real];
    return img;
}

/// The app's own icon for these traits: the asset catalog's variant for the light / dark appearance
/// (an app that has a dark icon gets it), as the app ships it.
- (UIImage *)iconImageForTraits:(UITraitCollection *)traits
{
    UIImage *base = self.iconImage;
    if (base == nil || traits == nil) return base;
    UIUserInterfaceStyle style = traits.userInterfaceStyle == UIUserInterfaceStyleDark ? UIUserInterfaceStyleDark : UIUserInterfaceStyleLight;
    if (style == UIUserInterfaceStyleLight) return base;
    if (_darkIconLoaded) return _darkIcon ?: base;
    _darkIconLoaded = YES;
    if (_themed) {   // the theme's dark icon, or its light one
        _darkIcon = SBThemeIcon(self.bundleIdentifier, YES);
        return _darkIcon ?: base;
    }
    NSDictionary *primary = self.iconBundle.infoDictionary[@"CFBundleIcons"][@"CFBundlePrimaryIcon"];
    NSString *name = [primary isKindOfClass:NSDictionary.class] ? primary[@"CFBundleIconName"] : nil;
    UIImage *dark = SBLoadImageForTraits(self.iconBundle, name, [UITraitCollection traitCollectionWithUserInterfaceStyle:UIUserInterfaceStyleDark]);
    _darkIcon = dark != base && SBPixels(dark) >= SBPixels(base) ? dark : nil;
    return _darkIcon ?: base;
}

- (UIImage *)iconImage
{
    if (_iconLoaded) return _icon;
    _iconLoaded = YES;
    _icon = SBThemeIcon(self.bundleIdentifier, NO);
    _themed = _icon != nil;
    if (_icon) return _icon;
    NSBundle *b = self.iconBundle;
    if (b == nil) return nil;
    NSDictionary *info = b.infoDictionary;
    NSDictionary *primary = info[@"CFBundleIcons"][@"CFBundlePrimaryIcon"];
    if (![primary isKindOfClass:NSDictionary.class]) primary = nil;
    _icon = SBLoadImage(b, primary[@"CFBundleIconName"]);
    NSMutableOrderedSet *names = [NSMutableOrderedSet orderedSet];
    for (id list in @[primary[@"CFBundleIconFiles"] ?: @[], info[@"CFBundleIconFiles"] ?: @[]])
        if ([list isKindOfClass:NSArray.class]) [names addObjectsFromArray:list];
    if (info[@"CFBundleIconFile"]) [names addObject:info[@"CFBundleIconFile"]];
    if (SBPixels(_icon) < 60 * UIScreen.mainScreen.scale)
        [names addObjectsFromArray:@[@"AppIcon60x60", @"AppIcon", @"Icon", @"icon"]];
    for (id name in names) {
        UIImage *candidate = SBLoadImage(b, name);
        if (SBPixels(candidate) > SBPixels(_icon)) _icon = candidate;
    }
    return _icon;
}

- (void)setPath:(NSString *)path
{
    if (![_path isEqualToString:path]) { _bundle = nil; _icon = nil; _darkIcon = nil; _iconLoaded = NO; _darkIconLoaded = NO; }
    _path = [path copy];
}

// SBLeafIconDataSource

- (NSString *)icon:(id)icon displayNameForLocation:(NSString *)location { return self.displayName; }
// No bundle id or type for the image: SBLeafIcon would hand those to IconServices, which does not
// know Escapist's apps and draws the blank generic tile (build 03008187960e). Nil makes it ask us.
- (NSString *)applicationBundleIdentifierForImageForIcon:(id)icon { return nil; }
/// An app with no icon of its own gets IconServices' generic icon, a plain dark tile here.
/// (Escapist's loader entry has Escapist's icon since 2026-12-06, from iconBundlePath.)
- (NSString *)iconTypeIdentifierForImageForIcon:(id)icon { return self.iconImage ? nil : @"com.apple.application-bundle"; }
- (id)iconServicesIconForImageForIcon:(id)icon { return nil; }   // see the comment above SBApplication
- (NSString *)applicationBundleIdentifierForIcon:(id)icon { return self.bundleIdentifier; }
- (BOOL)iconAllowsLaunch:(id)icon { return YES; }
- (BOOL)iconSupportsUninstall:(id)icon { return NO; }
- (BOOL)iconCanTightenLabel:(id)icon { return YES; }
- (BOOL)iconCanTruncateLabel:(id)icon { return YES; }
- (BOOL)iconShouldIgnoreOtherDataSources:(id)icon { return YES; }
- (BOOL)canGenerateIconsInBackgroundForIcon:(id)icon { return NO; }
- (NSInteger)priorityForIcon:(id)icon { return 0; }
- (NSArray *)iTunesCategoriesOrderedByRelevancyForIcon:(id)icon { return @[]; }
- (id)badgeNumberOrStringForIcon:(id)icon { return self.badge; }
- (NSInteger)progressStateForIcon:(id)icon { return 0; }
- (BOOL)iconIsTimedOut:(id)icon { return NO; }
- (NSString *)uniqueIdentifier { return self.bundleIdentifier; }
- (NSString *)configurationStorageIdentifier { return self.bundleIdentifier; }

- (BOOL)icon:(id)icon launchFromLocation:(NSString *)location context:(id)context
{
    [SBIconController.sharedInstance launchApplication:self];
    return YES;
}

// Only key a near-white matte when the perimeter is uniform and there is
// enough contrast to keep a recognizable mark. Preserve antialiased edges.
static CGImageRef SBWhiteMatte(CGImageRef source) CF_RETURNS_RETAINED
{
    size_t w = CGImageGetWidth(source), h = CGImageGetHeight(source);
    if (w < 16 || h < 16 || w > 512 || h > 512) return NULL;
    CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef ctx = CGBitmapContextCreate(NULL, w, h, 8, w*4, space,
                                            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(space);
    if (!ctx) return NULL;
    CGContextDrawImage(ctx, CGRectMake(0,0,w,h), source);
    uint8_t *pixels = CGBitmapContextGetData(ctx);
    size_t edge = 0, white = 0, ink = 0;
    for (size_t y = 0; y < h; ++y) for (size_t x = 0; x < w; ++x) {
        uint8_t *p = pixels + 4*(y*w+x);
        unsigned a = p[3] - MIN(p[0], MIN(p[1], p[2]));
        if (x == 0 || y == 0 || x+1 == w || y+1 == h) {
            ++edge;
            if (p[3] >= 250 && a <= 10) ++white;
        }
        if (a >= 48) ++ink;
        if (p[3] != 255) { CGContextRelease(ctx); return NULL; }
    }
    CGContextRelease(ctx);
    if (white*100 < edge*95 || ink*100 < w*h || ink*10 >= w*h*9) return NULL;
    CIImage *input = [CIImage imageWithCGImage:source];
    CIImage *mask = [[input imageByApplyingFilter:@"CIColorInvert"] imageByApplyingFilter:@"CIMaskToAlpha"];
    if (!mask) return NULL;
    static CIContext *context;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ context = [CIContext contextWithOptions:nil]; });
    return [context createCGImage:mask fromRect:input.extent];
}

// Process the app's image locally. Resolving a guest bundle ID via the system icon
// agent only yields a placeholder. The native segmentation result already carries alpha.
- (UIImage *)glassArtwork:(UIImage *)base
{
    if (!base.CGImage) return nil;
    if (_glassSource == base) return _glassIcon;
    _glassSource = base;
    _glassIcon = nil;
    @try {
        Class cls = NSClassFromString(@"ISIconSegmentation");
        SEL init = NSSelectorFromString(@"initWithIdiom:");
        SEL make = NSSelectorFromString(@"createSolariumTintableImageWithCGImage:feedback:");
        if (![cls instancesRespondToSelector:init] || ![cls instancesRespondToSelector:make]) return nil;
        static id segmenter;
        if (!segmenter) segmenter = [(id<EKIconSegmenter>)[cls alloc] initWithIdiom:1];
        // Keep temporary segmentation buffers bounded even for a 1024px source asset.
        UIImage *input = base;
        if (MAX(CGImageGetWidth(base.CGImage), CGImageGetHeight(base.CGImage)) > 512) {
            UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat preferredFormat];
            format.scale = 1;
            input = [[[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(512,512) format:format]
                     imageWithActions:^(UIGraphicsImageRendererContext *ctx) { [base drawInRect:CGRectMake(0,0,512,512)]; }];
        }
        if (SBStageFailedBefore(@"iconSegmentation")) {
            static BOOL reportedFailure;
            if (!reportedFailure) { reportedFailure = YES; SBLog(@"icon style: segmentation interrupted twice, keeping originals"); }
            return nil;
        }
        SBStageBegin(@"iconSegmentation");
        CGImageRef image = [(id<EKIconSegmenter>)segmenter createSolariumTintableImageWithCGImage:input.CGImage feedback:NULL];
        if (!image && [segmenter respondsToSelector:@selector(createForegroundImageWithCGImage:feedback:)])
            image = [(id<EKIconSegmenter>)segmenter createForegroundImageWithCGImage:input.CGImage feedback:NULL];
        if (!image && SBPixels(input) < 256) {
            UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat preferredFormat];
            format.scale = 1;
            format.preferredRange = UIGraphicsImageRendererFormatRangeStandard;
            input = [[[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(256,256) format:format]
                     imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
                         CGContextSetInterpolationQuality(ctx.CGContext, kCGInterpolationHigh);
                         [base drawInRect:CGRectMake(0,0,256,256)];
                     }];
            image = [(id<EKIconSegmenter>)segmenter createSolariumTintableImageWithCGImage:input.CGImage feedback:NULL];
            SBLog(@"icon style: normalized segmentation %@ success=%d", self.bundleIdentifier, image != NULL);
        }
        if (!image) {
            image = SBWhiteMatte(input.CGImage);
            SBLog(@"icon style: white matte %@ success=%d", self.bundleIdentifier, image != NULL);
        }
        SBStageEnd(@"iconSegmentation");
        if (image) {
            _glassIcon = [UIImage imageWithCGImage:image scale:input.scale orientation:UIImageOrientationUp];
            CGImageRelease(image);
        }
        static BOOL reported[2];
        BOOL ok = _glassIcon != nil;
        if (!reported[ok]) {
            reported[ok] = YES;
            SBLog(@"icon style: local segmentation %@ for %@", ok ? @"ready" : @"no image, keeping original", self.bundleIdentifier);
        }
    } @catch (NSException *e) {
        SBStageEnd(@"iconSegmentation");
        static BOOL logged;
        if (!logged) { logged = YES; SBLog(@"icon style: segmentation failed %@", e.reason); }
    }
    return _glassIcon;
}

/// The app's icon at the size SpringBoardHome asks for; `masked` clips it to the icon shape.
- (UIImage *)renderIconWithInfo:(SBIconImageInfo)info masked:(BOOL)masked
{
    return [self renderIconWithInfo:info masked:masked traits:nil];
}

- (UIImage *)renderIconWithInfo:(SBIconImageInfo)info masked:(BOOL)masked traits:(UITraitCollection *)traits
{
    CGSize size = info.size;
    if (size.width <= 0 || size.height <= 0) size = CGSizeMake(60, 60);
    UIGraphicsImageRendererFormat *f = [UIGraphicsImageRendererFormat preferredFormat];
    f.scale = MAX(info.scale, UIScreen.mainScreen.scale);
    traits = traits ?: ((SpringBoard *)UIApplication.sharedApplication).window.traitCollection;
    WGAppearance *look = [WGAppearance appearanceForTraits:traits];
    UIImage *glass = look.accented ? [self glassArtwork:self.iconImage] : nil;
    f.opaque = !masked && !glass;
    UIImage *src = glass ?: [self iconImageForTraits:[UITraitCollection traitCollectionWithUserInterfaceStyle:look.scheme]];
    static NSMutableSet *reported;
    if (!reported) reported = [NSMutableSet set];
    NSString *key = [NSString stringWithFormat:@"%@/%ld/%d", self.bundleIdentifier, (long)look.scheme, look.accented];
    if (![reported containsObject:key]) {
        [reported addObject:key];
        SBLog(@"icon pixels: %@ base=%zu source=%zu glass=%d target=%.0fpx", key, SBPixels(self.iconImage), SBPixels(src), glass != nil, size.width*f.scale);
    }
    static dispatch_once_t maskOnce;
    static BOOL disableMask;
    UIImage *shape = nil;
    if (masked) {
        dispatch_once(&maskOnce, ^{
            disableMask = SBStageFailedBefore(@"iconMask");
            if (!disableMask) SBStageBegin(@"iconMask");
        });
        if (!disableMask) shape = SBLocalMask(size, f.scale);
        static dispatch_once_t reportOnce;
        dispatch_once(&reportOnce, ^{
            if (!disableMask) SBStageEnd(@"iconMask");
            SBLog(@"icon mask: %@", shape.CGImage ? @"IconServices" : @"local path");
        });
    }
    CGFloat radius = info.continuousCornerRadius > 0 ? info.continuousCornerRadius : size.width * 0.225;
    return [[[UIGraphicsImageRenderer alloc] initWithSize:size format:f] imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
        CGRect r = { CGPointZero, size };
        CGContextSetInterpolationQuality(ctx.CGContext, kCGInterpolationHigh);
        if (shape.CGImage) CGContextClipToMask(ctx.CGContext, r, shape.CGImage);
        else if (masked) [[UIBezierPath bezierPathWithRoundedRect:r cornerRadius:radius] addClip];
        if (glass) {
            [glass drawInRect:r]; // SBIconImageView supplies the real glass underneath.
            return;
        }
        if (src) {
            // under an icon that leaves its corners or background clear: the base iOS puts there
            [(traits.userInterfaceStyle == UIUserInterfaceStyleDark ? UIColor.blackColor : UIColor.whiteColor) setFill];
            UIRectFill(r);
            [src drawInRect:r];
            return;
        }
        // no icon of its own: a plain dark tile
        [[UIColor colorWithWhite:0.16 alpha:1] setFill];
        UIRectFill(r);
    }];
}

// SBLeafIcon asks for the masked image when it wants the finished icon (without it, it fell back to
// the generic blank tile, build 66985f23a146) and for the unmasked one when it masks itself.
- (UIImage *)icon:(id)icon imageWithInfo:(SBIconImageInfo)info { return [self renderIconWithInfo:info masked:YES]; }
- (UIImage *)icon:(id)icon imageWithInfo:(SBIconImageInfo)info traitCollection:(UITraitCollection *)traits options:(NSUInteger)options
{
    static NSMutableSet *seen;
    if (!seen) seen = [NSMutableSet set];
    NSString *key = [NSString stringWithFormat:@"%ld/%lu/%d", (long)traits.userInterfaceStyle, (unsigned long)options, [WGAppearance appearanceForTraits:traits].accented];
    if (![seen containsObject:key]) {
        [seen addObject:key];
        Class Tint = NSClassFromString(@"SBHTraitIconTint");
        id tint = nil;
        @try {
            if (Tint && [traits respondsToSelector:NSSelectorFromString(@"objectForTrait:")])
                tint = ((id (*)(id, SEL, Class))objc_msgSend)(traits, NSSelectorFromString(@"objectForTrait:"), Tint);
        } @catch (NSException *e) {
        }
        SBLog(@"icon image asked: style %ld options %lu tint %@", (long)traits.userInterfaceStyle, (unsigned long)options, tint);
    }
    return [self renderIconWithInfo:info masked:YES traits:traits];
}
- (UIImage *)icon:(id)icon unmaskedImageWithInfo:(SBIconImageInfo)info { return [self renderIconWithInfo:info masked:NO]; }

- (NSString *)description
{
    return [NSString stringWithFormat:@"<SBApplication %@ %@>", self.bundleIdentifier, self.displayName];
}

@end

@implementation SBApplicationController {
    NSArray<SBApplication *> *_apps;
    NSInteger _generation;
    BOOL _watching;
}

+ (instancetype)sharedInstance
{
    static SBApplicationController *c;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ c = [self new]; });
    return c;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _apps = @[];
        _generation = -1;
    }
    return self;
}

- (NSArray<SBApplication *> *)allApplications { return _apps; }
- (NSArray<SBApplication *> *)runningApplications { return @[]; }

- (SBApplication *)applicationWithBundleIdentifier:(NSString *)bundleIdentifier
{
    for (SBApplication *a in _apps) if ([a.bundleIdentifier isEqualToString:bundleIdentifier]) return a;
    return nil;
}

/// Keeps the existing objects (they are the icons' data sources) and updates them.
- (NSArray<SBApplication *> *)merge:(NSArray *)list
{
    NSMutableArray *out = [NSMutableArray array];
    for (NSDictionary *d in list) {
        if (![d isKindOfClass:NSDictionary.class] || ![d[@"id"] isKindOfClass:NSString.class]) continue;
        SBApplication *a = [self applicationWithBundleIdentifier:d[@"id"]] ?: [SBApplication new];
        a.bundleIdentifier = d[@"id"];
        a.displayName = d[@"name"] ?: d[@"id"];
        a.path = d[@"path"] ?: @"";
        a.iconBundlePath = d[@"iconBundle"];
        a.dataPath = [d[@"data"] length] ? d[@"data"] : nil;
        a.hidden = [d[@"hidden"] boolValue];
        id badge = d[@"badge"];
        if (!(badge == nil && a.badge == nil) && ![badge isEqual:a.badge]) { a.badge = badge; a.badgeChanged = YES; }
        [out addObject:a];
    }
    return out;
}

- (void)startWatching:(void (^)(void))changed
{
    if (_watching) return;
    _watching = YES;
    NSThread *t = [[NSThread alloc] initWithBlock:^{
        for (;;) {
            @autoreleasepool {
                int err = 0;
                __block NSInteger have;
                dispatch_sync(dispatch_get_main_queue(), ^{ have = self->_generation; });
                NSDictionary *r = [SBKernel call:EK_OP_APPS request:@{ @"generation": @(have) } error:&err];
                if (err || r == nil) { [NSThread sleepForTimeInterval:2]; continue; }
                NSInteger gen = [r[@"generation"] integerValue];
                NSArray *list = r[@"apps"];
                dispatch_sync(dispatch_get_main_queue(), ^{
                    self->_generation = gen;
                    self->_apps = [self merge:list];
                    changed();
                    // badges: SpringBoardHome asks the data source again on noteBadgeDidChange
                    for (SBApplicationIcon *icon in SBIconController.sharedInstance.applicationIcons) {
                        if (![icon isKindOfClass:SBApplicationIcon.class] || !icon.application.badgeChanged) continue;
                        SEL note = NSSelectorFromString(@"noteBadgeDidChange");
                        if ([icon respondsToSelector:note]) ((void (*)(id, SEL))objc_msgSend)(icon, note);
                    }
                    for (SBApplication *a in self->_apps) a.badgeChanged = NO;
                });
            }
        }
    }];
    t.name = @"SBApplicationController";
    [t start];
}
@end

@implementation SBApplicationIcon

- (instancetype)initWithApplication:(SBApplication *)application
{
    if ((self = [super initWithLeafIdentifier:application.bundleIdentifier applicationBundleID:application.bundleIdentifier])) {
        _application = application;
        [self addIconDataSource:application];
    }
    return self;
}

@end

#pragma mark - Application info for SBHIconRepository

@interface EKSBApplicationInfoProvider : EKSBAnswering
@end

@implementation EKSBApplicationInfoProvider
+ (NSArray<NSString *> *)answeredProtocols { return @[ @"SBHApplicationInfoProviding" ]; }
// The icons are made by SBIconController (from the kernel's list), not by the repository.
- (NSArray *)applications { return @[]; }
- (NSArray *)applicationPlaceholders { return @[]; }
- (NSArray *)webClips { return @[]; }
- (NSArray *)allApplicationsForIconModel:(id)model { return @[]; }
- (id)iconModel:(id)model applicationWithBundleIdentifier:(NSString *)bundleID { return nil; }
- (void)addApplicationInfoProviderObserver:(id)observer {}
- (void)removeApplicationInfoProviderObserver:(id)observer {}
- (void)uninstallApplicationWithBundleIdentifier:(NSString *)bundleID completion:(void (^)(BOOL))completion
{
    if (completion) completion(NO);
}
@end

#pragma mark - App Library categories

// The App Library's categories come from its provider's source. iOS's source asks the proactive
// App Directory service, which knows iOS's apps and not Escapist's; with it the provider stayed
// without a map even after overrideCategoryMapForTesting: (build 14b18fd94beb: "provider map 0
// categories", the library empty). This source answers with Escapist's own map (made from the
// apps' LSApplicationCategoryType, SBIconController updateLibraryCategories), so the provider and
// the library go through their own refreshes as on iOS.
@interface EKSBLibraryCategorySource : EKSBAnswering
@property (atomic, strong, nullable) id map;   // SBHLibraryCategoryMap
@end

@implementation EKSBLibraryCategorySource
+ (NSArray<NSString *> *)answeredProtocols { return @[ @"SBHLibraryCategoryMapProviderSource" ]; }
- (void)requestLibraryCategoryMapWithOptions:(unsigned long long)options existingLibraryCategoryMap:(id)existing
              forbiddenApplicationIdentifiers:(id)forbidden sessionId:(unsigned long long)session queue:(dispatch_queue_t)queue
                                   completion:(void (^)(id map, NSError *error))completion
{
    id map = self.map ?: [NSClassFromString(@"SBHLibraryMutableCategoryMap") new];
    if (completion) dispatch_async(queue ?: dispatch_get_main_queue(), ^{ completion(map, nil); });
}
@end

#pragma mark - Wallpaper

@interface EKSBWallpaperView : UIImageView
- (void)reloadWallpaper;
@end

@implementation EKSBWallpaperView { UIView *_paper; }

- (instancetype)initWithFrame:(CGRect)frame
{
    if ((self = [super initWithFrame:frame])) {
        self.contentMode = UIViewContentModeScaleAspectFill;
        self.clipsToBounds = YES;
    }
    return self;
}

- (UIImage *)defaultWallpaper
{
    CGSize size = UIScreen.mainScreen.bounds.size;
    UIGraphicsImageRenderer *r = [[UIGraphicsImageRenderer alloc] initWithSize:size];
    return [r imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        NSArray *colors = @[ (id)[UIColor colorWithRed:0.10 green:0.13 blue:0.30 alpha:1].CGColor,
                             (id)[UIColor colorWithRed:0.35 green:0.16 blue:0.42 alpha:1].CGColor,
                             (id)[UIColor colorWithRed:0.05 green:0.05 blue:0.10 alpha:1].CGColor ];
        CGFloat locs[] = { 0, 0.55, 1 };
        CGGradientRef g = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)colors, locs);
        CGContextDrawLinearGradient(ctx.CGContext, g, CGPointMake(0, 0), CGPointMake(size.width, size.height), 0);
        CGGradientRelease(g);
        CGColorSpaceRelease(cs);
    }];
}

- (void)reloadWallpaper
{
    NSDictionary *info = [SBKernel call:EK_OP_SB_INFO request:nil error:NULL];
    NSString *path = info[@"wallpaper"];
    UIImage *img = [path isKindOfClass:NSString.class] ? [UIImage imageWithContentsOfFile:path] : nil;
    UIImage *next = img ?: [self defaultWallpaper];
    BOOL blur = [info[@"blur"] boolValue], didBlur = NO;
    UIView *paper = nil;
    static NSUInteger paperGeneration;
    NSUInteger generation = ++paperGeneration;
    if (!_paper && SBStageFailedBefore(@"paperViewRun")) {
        SBLog(@"wallpaper: skipped after two interrupted starts");
    } else {
        SBStageBegin(@"paperViewRun");
        @try { paper = SBLocalWallpaper(next, self.bounds, blur, &didBlur); }
        @catch (NSException *e) { SBLog(@"paper view: %@", e.reason); }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2*NSEC_PER_SEC), dispatch_get_main_queue(), ^{ if (generation == paperGeneration) SBStageEnd(@"paperViewRun"); });
    }
    static BOOL logged[2];
    if (!logged[blur]) {
        logged[blur] = YES;
        SBLog(@"wallpaper: %@ blur=%@ parallaxSelector=%d", paper.class ?: UIImageView.class,
              !blur ? @"off" : didBlur ? @"PaperBoardUI" : @"UIKit", [paper respondsToSelector:NSSelectorFromString(@"setParallaxEnabled:")]);
    }
    void (^update)(void) = ^{
        [self->_paper removeFromSuperview];
        self->_paper = paper;
        self.image = next; // cover the asynchronous first frame
        if (paper) [self insertSubview:paper atIndex:0];
        [[self viewWithTag:7041] removeFromSuperview];
        if (blur && !didBlur) {
            UIVisualEffectView *effect = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterial]];
            effect.tag = 7041;
            effect.frame = self.bounds;
            effect.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            [self insertSubview:effect atIndex:paper ? 1 : 0];
        }
    };
    if (self.window && self.image && !UIAccessibilityIsReduceMotionEnabled())
        [UIView transitionWithView:self duration:0.28 options:UIViewAnimationOptionTransitionCrossDissolve | UIViewAnimationOptionBeginFromCurrentState animations:update completion:nil];
    else update();
    if (paper || UIAccessibilityIsReduceMotionEnabled()) {
        self.motionEffects = @[];
        self.transform = CGAffineTransformIdentity;
    } else if (!self.motionEffects.count) {
        for (NSInteger axis = 0; axis < 2; axis++) {
            UIInterpolatingMotionEffect *motion = [[UIInterpolatingMotionEffect alloc] initWithKeyPath:axis ? @"center.y" : @"center.x" type:axis];
            motion.minimumRelativeValue = @(-8);
            motion.maximumRelativeValue = @8;
            [self addMotionEffect:motion];
        }
        self.transform = CGAffineTransformMakeScale(1.06, 1.06);
    }
}

@end

#pragma mark - Home screen view controller

@interface SBHomeScreenViewController () <UIGestureRecognizerDelegate>
- (void)embedRootViewController:(UIViewController *)vc;
@end

@implementation SBHomeScreenViewController {
    EKSBWallpaperView *_wallpaper;
    UIView *_dim;
    UIViewController *_root;
    UIView *_failure;
}

- (void)loadView
{
    UIView *v = [[UIView alloc] initWithFrame:UIScreen.mainScreen.bounds];
    v.backgroundColor = UIColor.blackColor;
    _wallpaper = [[EKSBWallpaperView alloc] initWithFrame:v.bounds];
    _wallpaper.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [v addSubview:_wallpaper];
    self.view = v;

    UILongPressGestureRecognizer *lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(backgroundLongPress:)];
    lp.minimumPressDuration = 0.6;
    lp.cancelsTouchesInView = NO;
    lp.delegate = self;
    [v addGestureRecognizer:lp];
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(backgroundTap:)];
    tap.cancelsTouchesInView = NO;
    tap.delegate = self;
    [v addGestureRecognizer:tap];
    UISwipeGestureRecognizer *search = [[UISwipeGestureRecognizer alloc] initWithTarget:self action:@selector(searchDown:)];
    search.direction = UISwipeGestureRecognizerDirectionDown;
    search.delegate = self;
    [v addGestureRecognizer:search];
}

- (void)searchDown:(UISwipeGestureRecognizer *)gesture
{
    extern void EKShowAppSearch(UIViewController *);
    EKShowAppSearch(self);
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    [self reloadWallpaper];
}

- (BOOL)prefersStatusBarHidden { return NO; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskPortrait; }
- (UIViewController *)childViewControllerForStatusBarStyle { return nil; }

- (void)reloadWallpaper { [_wallpaper reloadWallpaper]; }

// "Dim wallpaper" of the Customize sheet: the wallpaper goes darker under the icons.
- (void)setWallpaperDimmed:(BOOL)dimmed animated:(BOOL)animated
{
    [self loadViewIfNeeded];
    if (_dim == nil) {
        _dim = [[UIView alloc] initWithFrame:_wallpaper.bounds];
        _dim.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        _dim.backgroundColor = UIColor.blackColor;
        _dim.userInteractionEnabled = NO;
        _dim.alpha = 0;
        [_wallpaper addSubview:_dim];
    }
    void (^change)(void) = ^{ self->_dim.alpha = dimmed ? 0.35 : 0; };
    if (animated) [UIView animateWithDuration:0.3 animations:change];
    else change();
}

- (void)embedRootViewController:(UIViewController *)vc
{
    if (_root == vc) return;
    if (_root) {
        [_root willMoveToParentViewController:nil];
        [_root.view removeFromSuperview];
        [_root removeFromParentViewController];
    }
    _root = vc;
    if (vc == nil) return;
    [self loadViewIfNeeded];
    [self addChildViewController:vc];
    vc.view.autoresizingMask = UIViewAutoresizingNone;
    vc.view.backgroundColor = UIColor.clearColor;
    [self.view insertSubview:vc.view aboveSubview:_wallpaper];
    [self layOutRoot];
    [vc didMoveToParentViewController:self];
}

// The home screen covers the whole screen, as on iOS; Escapist's navigation bar lies over its
// bottom edge and SpringBoardHome's layout leaves room for it (SBHomeLayout.m). (It used to be laid
// out for the whole screen and shown scaled to the space above the bar, which left margins at the
// sides of folders and of the App Library.)
- (void)layOutRoot
{
    UIView *rv = _root.view;
    if (rv == nil) return;
    rv.transform = CGAffineTransformIdentity;
    rv.frame = self.view.bounds;
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    [self layOutRoot];
}

- (void)showFailure:(NSString *)reason
{
    SBLog(@"home screen failed: %@", reason);
    [self loadViewIfNeeded];
    [_failure removeFromSuperview];
    UIStackView *s = [UIStackView new];
    s.axis = UILayoutConstraintAxisVertical;
    s.spacing = 16;
    s.alignment = UIStackViewAlignmentCenter;
    s.translatesAutoresizingMaskIntoConstraints = NO;
    UILabel *l = [UILabel new];
    l.text = [NSString stringWithFormat:@"The home screen could not start.\n%@", reason];
    l.textColor = UIColor.whiteColor;
    l.numberOfLines = 0;
    l.textAlignment = NSTextAlignmentCenter;
    l.font = [UIFont systemFontOfSize:15];
    [s addArrangedSubview:l];
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:@"Open Escapist" forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    [b addTarget:self action:@selector(openLoader) forControlEvents:UIControlEventTouchUpInside];
    [s addArrangedSubview:b];
    [self.view addSubview:s];
    [NSLayoutConstraint activateConstraints:@[
        [s.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [s.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [s.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
    ]];
    _failure = s;
}

- (void)openLoader
{
    [SBKernel call:EK_OP_OPEN_APP request:@{ @"bundleId": @EK_LOADER_BUNDLE_ID } error:NULL];
}

// Long press on the wallpaper (not on an icon) starts editing; a tap ends it, as on iOS.

static BOOL SBTouchIsOnIcon(UIView *v)
{
    Class iconView = NSClassFromString(@"SBIconView");
    for (; v; v = v.superview) {
        if (iconView && [v isKindOfClass:iconView]) return YES;
        if ([v isKindOfClass:UIControl.class]) return YES;
    }
    return NO;
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)g shouldReceiveTouch:(UITouch *)touch
{
    if (_root == nil) return NO;
    if ([g isKindOfClass:UISwipeGestureRecognizer.class]) {
        id m = SBIconController.sharedInstance.iconManager;
        if ([m isEditing] || self.presentedViewController || [touch locationInView:self.view].y < self.view.safeAreaInsets.top) return NO;
        for (UIView *v = touch.view; v; v = v.superview)
            if ([v isKindOfClass:UIControl.class] || ([v isKindOfClass:UIScrollView.class] && ((UIScrollView *)v).contentSize.height > v.bounds.size.height + 1)) return NO;
        return YES;
    }
    if (SBTouchIsOnIcon(touch.view)) return NO;
    if ([g isKindOfClass:UITapGestureRecognizer.class]) return [SBIconController.sharedInstance.iconManager isEditing];
    return YES;
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)g shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)other
{
    return YES;
}

- (void)backgroundLongPress:(UILongPressGestureRecognizer *)g
{
    if (g.state != UIGestureRecognizerStateBegan) return;
    id m = SBIconController.sharedInstance.iconManager;
    if (![m isEditing]) SBSetBool(m, @"setEditing:", YES);
}

- (void)backgroundTap:(UITapGestureRecognizer *)g
{
    id m = SBIconController.sharedInstance.iconManager;
    if ([m isEditing]) SBSetBool(m, @"setEditing:", NO);
}

@end

#pragma mark - Icon controller

// A file that exists while a risky step runs. If SpringBoard dies inside the step, the next launch
// finds the file and leaves that part out (so one broken piece does not take the home screen down).
static NSString *SBStagePath(NSString *stage)
{
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/SpringBoard"];
    return [dir stringByAppendingPathComponent:[NSString stringWithFormat:@".escapist-%@-in-progress", stage]];
}

// The run identifier lets the host roll back a planned exit without losing
// an earlier failure or clearing another process's in-flight steps.
static NSInteger SBStageFailures(NSString *stage)
{
    NSString *s = [NSString stringWithContentsOfFile:SBStagePath(stage) encoding:NSUTF8StringEncoding error:nil];
    return s ? MAX(s.integerValue, 1) : 0;
}

BOOL SBStageFailedBefore(NSString *stage)
{
    return SBStageFailures(stage) >= 2;
}

void SBStageBegin(NSString *stage)
{
    const char *run = getenv("EK_SB_RUN");
    NSString *owner = run ? [NSString stringWithUTF8String:run] : @"unknown";
    NSString *previous = [NSString stringWithContentsOfFile:SBStagePath(stage) encoding:NSUTF8StringEncoding error:nil];
    if (run && [previous hasSuffix:[@" " stringByAppendingString:owner]]) return;
    NSString *n = [NSString stringWithFormat:@"%ld %@", previous ? (long)MAX(previous.integerValue, 1) + 1 : 1L, owner];
    [n writeToFile:SBStagePath(stage) atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

void SBStageEnd(NSString *stage)
{
    [NSFileManager.defaultManager removeItemAtPath:SBStagePath(stage) error:nil];
}

// The shell owns the remote app scene. Only the guest has the real list and icon views.
@interface EKHomeZoom : NSObject
@property (nonatomic, weak) UIView *folder;
@property (nonatomic, strong) id<EKLocalHomeResources> animator;
@property (nonatomic, weak) UIView *source;
@property (nonatomic, weak) id icon;
@property (nonatomic, copy) NSString *bundleID;
@property (nonatomic) int token;
@end

@implementation EKHomeZoom
- (UIView *)containerView { return self.folder; }
- (UIWindow *)animationWindow { return self.folder.window; }
- (id)iconModel { return SBIconController.sharedInstance.model; }
- (id)currentIconListView { return SBGet(self.folder, @"currentIconListView"); }
- (id)dockIconListView { return SBGet(self.folder, @"dockListView"); }
- (UIView *)fallbackIconContainerView { return self.folder; }
- (void)setContentAlpha:(CGFloat)alpha { self.folder.alpha = alpha; }
- (id)forwardingTargetForSelector:(SEL)sel {
    if ([self.folder respondsToSelector:sel]) return self.folder;
    return [super forwardingTargetForSelector:sel];
}
- (void)finish:(id<EKLocalHomeResources>)animator {
    if (!animator || self.animator != animator) return;
    self.animator = nil;
    @try { [animator cleanup]; }
    @catch (NSException *e) { SBLog(@"home zoom cleanup: %@", e.reason); }
    self.folder.alpha = 1;
    SBStageEnd(@"homeZoom");
}
- (void)runClosing {
    [self finish:self.animator];
    if (!self.source.window || !self.icon || !self.folder.window || UIAccessibilityIsReduceMotionEnabled()) {
        SBLog(@"home zoom: skipped source=%d icon=%d folder=%d reduceMotion=%d", self.source.window != nil, self.icon != nil, self.folder.window != nil, UIAccessibilityIsReduceMotionEnabled());
        return;
    }
    if (SBStageFailedBefore(@"homeZoom")) {
        static BOOL disabled;
        if (!disabled) { disabled = YES; SBLog(@"home zoom: interrupted twice, disabled"); }
        return;
    }
    Class cls = NSClassFromString(@"SBScaleIconZoomAnimator");
    SEL validate = NSSelectorFromString(@"validateAnimationContainer:targetIcon:");
    static BOOL logged;
    NSString *result = @"unavailable";
    SBStageBegin(@"homeZoom");
    @try {
        if (![cls respondsToSelector:validate] || ![cls instancesRespondToSelector:@selector(initWithAnimationContainer:targetIcon:)]) return;
        result = @"icon outside current list";
        if (!((BOOL(*)(id,SEL,id,id))objc_msgSend)(cls,validate,self,self.icon)) return;
        id settings = [NSClassFromString(@"SBHScaleZoomSettings") new];
        result = @"missing settings or methods";
        if (!settings) return;
        id<EKLocalHomeResources> a = [(id<EKLocalHomeResources>)[cls alloc] initWithAnimationContainer:self targetIcon:self.icon];
        if (![a respondsToSelector:@selector(prepare)] || ![a respondsToSelector:@selector(cleanup)] ||
            ![a respondsToSelector:@selector(setFraction:)] || ![a respondsToSelector:NSSelectorFromString(@"setSettings:")] ||
            ![a respondsToSelector:@selector(animateToFraction:afterDelay:withCompletion:)]) return;
        self.animator = a;
        SBSetObject(a, @"setSettings:", settings);
        if ([a respondsToSelector:NSSelectorFromString(@"setReferenceIconView:")]) SBSetObject(a, @"setReferenceIconView:", self.source);
        [a prepare];
        if ([a respondsToSelector:NSSelectorFromString(@"referenceIconView")] && !SBGet(a, @"referenceIconView")) {
            result = @"no reference icon after prepare";
            [self finish:a];
            return;
        }
        [a setFraction:1];
        __weak id weakAnimator = a;
        [a animateToFraction:0 afterDelay:0 withCompletion:^(BOOL finished) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self finish:weakAnimator]; });
        }];
        result = NSStringFromClass(cls);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            [self finish:weakAnimator];
        });
    } @catch (NSException *e) {
        result = e.reason;
        [self finish:self.animator];
    } @finally {
        if (!self.animator) SBStageEnd(@"homeZoom");
        if (!logged) { logged = YES; SBLog(@"home zoom close: %@ (%@)", result, self.folder.class); }
    }
}
- (void)start:(UIView *)source icon:(id)icon bundle:(NSString *)bid {
    [self finish:self.animator];
    if (_token) { notify_cancel(_token); _token = 0; }
    self.source = source;
    self.icon = icon;
    self.bundleID = bid;
    UIView *root = source;
    while (root && ![root isKindOfClass:NSClassFromString(@"SBRootFolderView")]) root = root.superview;
    self.folder = root;
    if (!root || !source.window) {
        static BOOL missing;
        if (!missing) { missing = YES; SBLog(@"home zoom: no visible root for %@ source=%@", bid, source.class); }
        return;
    }
    int closeStatus = notify_register_dispatch([@EK_NOTE_HOME_ZOOM stringByAppendingString:bid].UTF8String, &_token, dispatch_get_main_queue(), ^(int token) {
        if (self.token == token && [self.bundleID isEqual:bid]) [self runClosing];
    });
    SBLog(@"home zoom: %@ registration close=%d", bid, closeStatus);
}
@end

@implementation SBIconController {
    SBHomeScreenViewController *_home;
    id _iconManager;
    id _model;
    id _repository;
    EKSBApplicationInfoProvider *_infoProvider;
    NSMutableDictionary<NSString *, SBApplicationIcon *> *_icons;
    UIViewController *_library;
    id _libraryMapProvider;
    NSMutableSet<NSString *> *_askedStore;   // bundle ids asked of the App Store in this launch
    EKSBLibraryCategorySource *_librarySource;
    NSArray<NSString *> *_initialDock;
    BOOL _setUp, _failed, _noLibrary;
}

+ (NSArray<NSString *> *)answeredProtocols
{
    return @[ @"SBHIconManagerDelegate", @"SBRootFolderControllerDelegate", @"SBHLibraryViewControllerObserver" ];
}

+ (instancetype)sharedInstance
{
    static SBIconController *c;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ c = [self new]; });
    return c;
}

- (id)iconManager { return _iconManager; }
- (id)model { return _model; }
- (id)iconModel { return _model; }

- (SBHomeScreenViewController *)homeScreenViewController
{
    if (_home == nil) _home = [SBHomeScreenViewController new];
    return _home;
}

- (void)launchApplication:(SBApplication *)application
{
    if (application.bundleIdentifier.length == 0) return;
    [self openApplication:application shortcut:nil];
}

- (void)openApplication:(SBApplication *)application shortcut:(NSDictionary *)shortcut
{
    NSString *bid = application.bundleIdentifier;
    if (!bid.length) return;
    NSMutableDictionary *request = [@{@"bundleId":bid} mutableCopy];
    if (shortcut) request[@"shortcut"] = shortcut;
    UIView *source = nil;
    SEL first = NSSelectorFromString(@"firstIconViewForIcon:");
    if (_icons[bid] && [_iconManager respondsToSelector:first]) {
        UIView *v = ((id (*)(id,SEL,id))objc_msgSend)(_iconManager,first,_icons[bid]);
        source = v;
        if ([v respondsToSelector:NSSelectorFromString(@"currentImageView")]) v = SBGet(v, @"currentImageView") ?: v;
        if (v.window) {
            CGRect r = [v convertRect:v.bounds toView:v.window];
            if (CGRectContainsRect(v.window.bounds,r) && !CGRectIsEmpty(r)) request[@"iconRect"] = NSStringFromCGRect(r);
        }
    }
    static EKHomeZoom *zoom;
    if (!zoom) zoom = [EKHomeZoom new];
    [zoom start:source icon:_icons[bid] bundle:bid];
    SBLog(@"launch %@ icon=%@ shortcut=%@",bid,request[@"iconRect"],shortcut[@"type"]);
    int err = 0;
    [SBKernel call:EK_OP_OPEN_APP request:request error:&err];
    if (err) SBLog(@"cannot open %@: %d", application.bundleIdentifier, err);
}

// The guest home stays in portrait. SBHIconManager supplies icons, not Today delegate callbacks.
- (BOOL)isTodayViewRotating:(id)today { return NO; }
- (void)todayViewDidAppear:(id)today {}

- (NSString *)springBoardDirectory
{
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/SpringBoard"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    return dir;
}

- (NSArray<SBApplication *> *)visibleApplications
{
    NSMutableArray *out = [NSMutableArray array];
    for (SBApplication *a in SBApplicationController.sharedInstance.allApplications)
        if (!a.hidden && ![a.bundleIdentifier isEqualToString:@"com.apple.springboard"]) [out addObject:a];
    return out;
}

/// On first launch: Escapist and the package managers in the dock, the rest by name.
- (void)writeInitialIconStateTo:(NSString *)path
{
    if ([NSFileManager.defaultManager fileExistsAtPath:path]) return;
    NSArray<SBApplication *> *apps = [self visibleApplications];
    NSMutableArray *dock = [NSMutableArray array];
    for (NSString *bid in @[ @EK_LOADER_BUNDLE_ID, @"xyz.willy.Zebra", @"org.coolstar.SileoStore", @"wiki.qaq.irisin",
                             @"com.hbang.NewTerm", @"com.hbang.NewTerm3", @"ws.hbang.Terminal" ]) {
        if (dock.count >= 4) break;
        for (SBApplication *a in apps) if ([a.bundleIdentifier isEqualToString:bid]) { [dock addObject:bid]; break; }
    }
    NSMutableArray *rest = [NSMutableArray array];
    for (SBApplication *a in [apps sortedArrayUsingComparator:^NSComparisonResult(SBApplication *x, SBApplication *y) {
             return [x.displayName localizedCaseInsensitiveCompare:y.displayName];
         }])
        if (![dock containsObject:a.bundleIdentifier]) [rest addObject:a.bundleIdentifier];
    NSMutableArray *lists = [NSMutableArray array];
    for (NSUInteger i = 0; i < rest.count; i += 24) [lists addObject:[rest subarrayWithRange:NSMakeRange(i, MIN(24, rest.count - i))]];
    NSDictionary *state = @{ @"buttonBar": dock, @"iconLists": lists };
    _initialDock = dock;
    BOOL ok = [state writeToFile:path atomically:YES];
    SBLog(@"initial icon state (%lu apps, dock %@): %@", (unsigned long)apps.count, dock, ok ? @"written" : @"FAILED");
    NSMutableArray *known = [NSMutableArray array];
    for (SBApplication *a in apps) [known addObject:a.bundleIdentifier];
    [NSUserDefaults.standardUserDefaults setObject:known forKey:@"EKSBKnownApplications"];
}

- (NSArray *)applicationIcons
{
    return _icons.allValues ?: @[];
}

- (SBApplicationIcon *)iconForApplication:(SBApplication *)app
{
    SBApplicationIcon *icon = _icons[app.bundleIdentifier];
    if (icon == nil) {
        icon = [[SBApplicationIcon alloc] initWithApplication:app];
        _icons[app.bundleIdentifier] = icon;
        [self addToRepository:icon];
    }
    return icon;
}

- (void)addToRepository:(id)icon
{
    if (SBResponds(_repository, @"addIcon:")) SBSetObject(_repository, @"addIcon:", icon);
    else SBSetObject(_model, @"addIcon:", icon);
}



- (void)setUp
{
    if (_setUp) return;
    _setUp = YES;
    @try {
        [self setUpHomeScreen];
    } @catch (NSException *e) {
        _failed = YES;
        SBLog(@"exception while building the home screen: %@ %@\n%@", e.name, e.reason, e.callStackSymbols);
        [self.homeScreenViewController showFailure:[NSString stringWithFormat:@"%@: %@", e.name, e.reason]];
    }
}

- (void)setUpHomeScreen
{
    Class Repository = SBClass(@"SBHIconRepository"), Store = SBClass(@"SBIconModelPropertyListFileStore");
    Class Model = SBClass(@"SBHIconModel"), Manager = SBClass(@"SBHIconManager");
    Class GridSizes = SBClass(@"SBHIconGridSizeClassSet");
    if (!Repository || !Store || !Model || !Manager || !NSClassFromString(@"SBLeafIcon")) {
        _failed = YES;
        [self.homeScreenViewController showFailure:@"SpringBoardHome is not loaded (classes missing)."];
        return;
    }
    if (SBStageFailedBefore(@"library")) {
        _noLibrary = YES;
        SBLog(@"SpringBoard died while setting up the App Library twice in a row; leaving it out this time");
        SBStageEnd(@"library");
    }

    // Widgets and the icon style hook SpringBoardHome before it builds anything.
    if (!SBStageFailedBefore(@"widgets")) {
        SBStageBegin(@"widgets");
        WGLogRotate();
        WGLogSetTag(@"");
        WGHomeInstall();
        WGWidgetViewsInstall();
        SBStageEnd(@"widgets");
    } else {
        SBLog(@"widgets: setting them up crashed SpringBoard twice; left out this time");
        SBStageEnd(@"widgets");
    }
    [SBIconStyle installHooks];
    [SBHomeLayout installHooks];
    [SBAppearance installHooks];

    SBLog(@"repository");
    _icons = [NSMutableDictionary dictionary];
    _infoProvider = [EKSBApplicationInfoProvider new];
    _repository = ((id (*)(id, SEL, id))objc_msgSend)([Repository alloc], NSSelectorFromString(@"initWithApplicationInfoProvider:"), _infoProvider);

    SBLog(@"store");
    NSString *dir = [self springBoardDirectory];
    NSString *statePath = [dir stringByAppendingPathComponent:@"IconState.plist"];
    NSString *desiredPath = [dir stringByAppendingPathComponent:@"DesiredIconState.plist"];
    // Layouts written before version 2 had an empty page and were thrown away by the model (empty
    // dock, everything on page 1, build 66985f23a146): start those over once.
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults integerForKey:@"EKSBIconStateVersion"] < 2) {
        [NSFileManager.defaultManager removeItemAtPath:statePath error:nil];
        [NSFileManager.defaultManager removeItemAtPath:desiredPath error:nil];
        [defaults removeObjectForKey:@"EKSBKnownApplications"];
        [defaults setInteger:2 forKey:@"EKSBIconStateVersion"];
    }
    [self writeInitialIconStateTo:statePath];
    id store = ((id (*)(id, SEL, id, id))objc_msgSend)([Store alloc], NSSelectorFromString(@"initWithIconStateURL:desiredIconStateURL:"),
                                                     [NSURL fileURLWithPath:statePath],
                                                     [NSURL fileURLWithPath:desiredPath]);
    if ([store respondsToSelector:NSSelectorFromString(@"loadCurrentIconState:")]) {
        NSError *err = nil;
        id state = ((id (*)(id, SEL, NSError **))objc_msgSend)(store, NSSelectorFromString(@"loadCurrentIconState:"), &err);
        SBLog(@"icon state: %@ %@", [state isKindOfClass:NSDictionary.class] ? [(NSDictionary *)state allKeys] : state, err ?: @"");
    }

    SBLog(@"model");
    _model = ((id (*)(id, SEL, id, id))objc_msgSend)([Model alloc], NSSelectorFromString(@"initWithStore:iconRepository:"), store, _repository);
    if ([_model respondsToSelector:NSSelectorFromString(@"setTodayListsStore:")]) {
        NSURL *url = [NSURL fileURLWithPath:[dir stringByAppendingPathComponent:@"Today.plist"]];
        id todayStore = ((id (*)(id, SEL, id, id))objc_msgSend)([Store alloc], NSSelectorFromString(@"initWithIconStateURL:desiredIconStateURL:"), url, [url URLByAppendingPathExtension:@"desired"]);
        SBSetObject(_model, @"setTodayListsStore:", todayStore);
    }
    for (SBApplication *a in [self visibleApplications]) [self iconForApplication:a];
    // widgets take more than one cell
    if (GridSizes && [GridSizes respondsToSelector:NSSelectorFromString(@"gridSizeClassSetForAllGridSizeClasses")])
        SBSetObject(_model, @"setRootFolderAllowedGridSizeClasses:", SBGet(GridSizes, @"gridSizeClassSetForAllGridSizeClasses"));

    SBLog(@"icon manager");
    _iconManager = [Manager new];
    SBSetObject(_iconManager, @"setDelegate:", self);
    SBSetBool(_iconManager, @"setOwnsIconModel:", YES);
    SBSetBool(_iconManager, @"setShowsDoneButtonWhileEditing:", YES);
    if ([_iconManager respondsToSelector:NSSelectorFromString(@"setShowsAddWidgetButtonWhileEditing:")])
        SBSetBool(_iconManager, @"setShowsAddWidgetButtonWhileEditing:", YES);
    if ([_iconManager respondsToSelector:NSSelectorFromString(@"setInterfaceOrientation:")])
        SBSetInteger(_iconManager, @"setInterfaceOrientation:", UIInterfaceOrientationPortrait);

    // the icon size before the model, as iOS's SpringBoard does (no lists to lay out again yet)
    [self applyIconSizeToManager:_iconManager animated:NO];

    SBLog(@"set model");
    if (!_noLibrary) SBStageBegin(@"library");
    SBSetObject(_iconManager, @"setIconModel:", _model);
    [self fillDockIfEmpty];
    [self addNewApplications];

    SBLog(@"root view controller");
    UIViewController *root = SBGet(_iconManager, @"rootViewController");
    if (root == nil) {
        SBCall(_iconManager, @"resetRootIconLists");
        root = SBGet(_iconManager, @"rootViewController");
    }
    if (![root isKindOfClass:UIViewController.class]) {
        _failed = YES;
        [self.homeScreenViewController showFailure:@"SBHIconManager made no root view controller."];
        return;
    }
    [self.homeScreenViewController embedRootViewController:root];
    [self.homeScreenViewController setWallpaperDimmed:[self isHomeScreenWallpaperDimmedForIconManager:_iconManager] animated:NO];
    if (SBIconStyle.shared.configuration) [SBIconStyle.shared apply];
    SBLog(@"home screen up: %@ (%lu icons)", root, (unsigned long)_icons.count);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ SBStageEnd(@"library"); });
}

/// The model keeps the layout it is given; if it came up with no dock anyway (its own default layout),
/// the dock of a freshly written layout is put there.
- (void)fillDockIfEmpty
{
    id rootFolder = SBGet(_model, @"rootFolder");
    id dock = SBGet(rootFolder, @"dock");
    NSArray *icons = SBGet(dock, @"icons");
    SBLog(@"dock: %lu icons", (unsigned long)icons.count);
    if (dock == nil || icons.count > 0 || _initialDock.count == 0) return;
    for (NSString *bid in _initialDock) {
        SBApplicationIcon *icon = _icons[bid];
        if (icon == nil) continue;
        if ([rootFolder respondsToSelector:NSSelectorFromString(@"removeIcon:")]) SBSetObject(rootFolder, @"removeIcon:", icon);
        SBSetObject(dock, @"addIcon:", icon);
    }
    SBLog(@"dock filled: %lu icons", (unsigned long)[SBGet(dock, @"icons") count]);
}

/// Apps installed since the last launch go on the home screen; removed ones go away.
- (void)addNewApplications
{
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSMutableSet *known = [NSMutableSet setWithArray:[d arrayForKey:@"EKSBKnownApplications"] ?: @[]];
    id rootFolder = SBGet(_model, @"rootFolder");
    NSMutableSet *now = [NSMutableSet set];
    for (SBApplication *a in [self visibleApplications]) {
        [now addObject:a.bundleIdentifier];
        SBApplicationIcon *icon = [self iconForApplication:a];
        if ([known containsObject:a.bundleIdentifier]) continue;
        if (rootFolder && !SBAsk(rootFolder, @"containsIcon:", icon)) {
            SBLog(@"new app on the home screen: %@", a.bundleIdentifier);
            SBSetObject(rootFolder, @"addIcon:", icon);
        }
    }
    for (NSString *bid in _icons.allKeys) {
        if ([now containsObject:bid]) continue;
        SBApplicationIcon *icon = _icons[bid];
        SBLog(@"app removed: %@", bid);
        if ([_model respondsToSelector:NSSelectorFromString(@"removeIconForIdentifier:")]) SBSetObject(_model, @"removeIconForIdentifier:", bid);
        else if (rootFolder) SBSetObject(rootFolder, @"removeIcon:", icon);
        if ([_repository respondsToSelector:NSSelectorFromString(@"removeIcon:")]) SBSetObject(_repository, @"removeIcon:", icon);
        [_icons removeObjectForKey:bid];
    }
    [d setObject:now.allObjects forKey:@"EKSBKnownApplications"];
}

- (void)applicationsChanged
{
    if (_failed) return;
    if (!_setUp) { [self setUp]; return; }
    @try {
        [self addNewApplications];
    } @catch (NSException *e) {
        SBLog(@"exception while updating icons: %@ %@", e.name, e.reason);
    }
    [WGExtensions refresh:nil];   // new apps may bring widgets
    [self updateLibraryCategories];
}

// The App Library's categories. On iOS they come from the App Store's categories through the
// proactive App Directory service (ATX), which knows iOS's apps, not Escapist's: the library was
// empty (build 24dbc893064c). Escapist's apps are put in the App Library's categories by their own
// LSApplicationCategoryType, through the provider's own way of being given a map. Most App Store
// apps do not have one (all of them were in "Other", build 164cc20d9d30), so the category the App
// Store gives the app (the public lookup, primaryGenreId — the same source iOS's categories come
// from) is used for those, kept in ~/Library/SpringBoard/AppStoreCategories.plist.
static NSString *SBAppStoreCategoriesPath(void)
{
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/SpringBoard/AppStoreCategories.plist"];
}

static NSString *SBCategoryTypeForGenre(NSInteger genre)
{
    NSDictionary *g = @{ @6000 : @"business", @6001 : @"weather", @6002 : @"utilities", @6003 : @"travel", @6004 : @"sports",
                         @6005 : @"social-networking", @6006 : @"reference", @6007 : @"productivity", @6008 : @"photography",
                         @6009 : @"news", @6010 : @"navigation", @6011 : @"music", @6012 : @"lifestyle", @6013 : @"healthcare-fitness",
                         @6014 : @"games", @6015 : @"finance", @6016 : @"entertainment", @6017 : @"education", @6018 : @"books",
                         @6020 : @"medical", @6021 : @"magazines-and-newspapers", @6023 : @"food-and-drink", @6024 : @"shopping",
                         @6026 : @"developer-tools", @6027 : @"graphics-design" };
    NSString *t = g[@(genre)];
    return t ? [@"public.app-category." stringByAppendingString:t] : nil;
}

/// What the App Store says about these apps: bundle id → LSApplicationCategoryType-style string
/// ("" when the App Store does not have the app; asked again after a week).
static void SBLookUpAppStoreCategories(NSArray<NSString *> *ids, void (^done)(NSDictionary<NSString *, NSString *> *found))
{
    NSString *country = [NSLocale.currentLocale objectForKey:NSLocaleCountryCode] ?: @"US";
    NSURLComponents *c = [NSURLComponents componentsWithString:@"https://itunes.apple.com/lookup"];
    c.queryItems = @[ [NSURLQueryItem queryItemWithName:@"bundleId" value:[ids componentsJoinedByString:@","]],
                      [NSURLQueryItem queryItemWithName:@"country" value:country.lowercaseString],
                      [NSURLQueryItem queryItemWithName:@"entity" value:@"software"] ];
    [[NSURLSession.sharedSession dataTaskWithURL:c.URL completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSArray *results = [json isKindOfClass:NSDictionary.class] ? json[@"results"] : nil;
        if (error || status != 200 || ![results isKindOfClass:NSArray.class]) {
            SBLog(@"App Store categories: lookup of %lu app(s) failed (%@)", (unsigned long)ids.count, error.localizedDescription ?: [NSString stringWithFormat:@"HTTP %ld", (long)status]);
            done(nil);
            return;
        }
        NSMutableDictionary *found = [NSMutableDictionary dictionary];
        for (NSString *i in ids) found[i] = @"";
        for (NSDictionary *r in results) {
            if (![r isKindOfClass:NSDictionary.class] || ![r[@"bundleId"] isKindOfClass:NSString.class]) continue;
            NSString *type = SBCategoryTypeForGenre([r[@"primaryGenreId"] integerValue]);
            if (type && found[r[@"bundleId"]]) found[r[@"bundleId"]] = type;
        }
        NSMutableArray *got = [NSMutableArray array];
        for (NSString *i in found) if ([found[i] length]) [got addObject:[NSString stringWithFormat:@"%@ %@", i, [found[i] substringFromIndex:20]]];
        SBLog(@"App Store categories (%@): asked %lu, found %lu: %@", country, (unsigned long)ids.count, (unsigned long)got.count, [got componentsJoinedByString:@", "]);
        done(found);
    }] resume];
}

static NSString *SBLibraryCategoryName(NSString *key)
{
    static NSDictionary *ja, *en;
    if (ja == nil) {
        ja = @{ @"social" : @"ソーシャル", @"utilities" : @"ユーティリティ", @"productivity" : @"仕事効率化とファイナンス",
                @"creativity" : @"クリエイティブ", @"entertainment" : @"エンターテインメント", @"reading" : @"情報と読書",
                @"games" : @"ゲーム", @"health" : @"ヘルスケアとフィットネス", @"shopping" : @"ショッピングとフード",
                @"travel" : @"旅行", @"education" : @"教育", @"other" : @"その他" };
        en = @{ @"social" : @"Social", @"utilities" : @"Utilities", @"productivity" : @"Productivity & Finance",
                @"creativity" : @"Creativity", @"entertainment" : @"Entertainment", @"reading" : @"Information & Reading",
                @"games" : @"Games", @"health" : @"Health & Fitness", @"shopping" : @"Shopping & Food",
                @"travel" : @"Travel", @"education" : @"Education", @"other" : @"Other" };
    }
    BOOL japanese = [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"];
    return (japanese ? ja : en)[key] ?: key;
}

static NSString *SBLibraryCategoryKey(NSString *type)
{
    type = type.lowercaseString ?: @"";
    NSDictionary *map = @{
        @"social-networking" : @"social", @"lifestyle" : @"social",
        @"utilities" : @"utilities", @"developer-tools" : @"utilities", @"weather" : @"utilities", @"reference" : @"reading",
        @"productivity" : @"productivity", @"business" : @"productivity", @"finance" : @"productivity",
        @"photography" : @"creativity", @"graphics-design" : @"creativity", @"video" : @"creativity",
        @"entertainment" : @"entertainment", @"music" : @"entertainment",
        @"news" : @"reading", @"books" : @"reading", @"magazines-and-newspapers" : @"reading",
        @"games" : @"games", @"healthcare-fitness" : @"health", @"medical" : @"health", @"sports" : @"health",
        @"shopping" : @"shopping", @"food-and-drink" : @"shopping", @"travel" : @"travel", @"navigation" : @"travel",
        @"education" : @"education", @"kids" : @"education",
    };
    for (NSString *k in map) {
        if ([type hasSuffix:k]) return map[k];
    }
    if ([type containsString:@"games"]) return @"games";
    return @"other";
}

- (void)updateLibraryCategories
{
    id provider = _libraryMapProvider;
    Class Mutable = NSClassFromString(@"SBHLibraryMutableCategoryMap"), Identifier = NSClassFromString(@"SBHLibraryCategoryIdentifier");
    SEL override = NSSelectorFromString(@"overrideCategoryMapForTesting:");
    SEL make = NSSelectorFromString(@"categoryWithLocalizedDisplayName:categoryID:categoryIndex:");
    if (!provider || !Mutable || ![Identifier respondsToSelector:make]) return;
    @try {
        NSMutableDictionary<NSString *, NSMutableArray *> *byKey = [NSMutableDictionary dictionary];
        NSDictionary *store = [NSDictionary dictionaryWithContentsOfFile:SBAppStoreCategoriesPath()] ?: @{};
        NSMutableArray *ask = [NSMutableArray array];
        for (SBApplication *a in [self visibleApplications]) {
            NSString *type = a.bundle.infoDictionary[@"LSApplicationCategoryType"];
            if (![type isKindOfClass:NSString.class] || type.length == 0) {
                NSDictionary *known = store[a.bundleIdentifier];
                type = [known isKindOfClass:NSDictionary.class] ? known[@"type"] : nil;
                NSDate *when = [known isKindOfClass:NSDictionary.class] ? known[@"date"] : nil;
                BOOL stale = known == nil || ([type length] == 0 && (![when isKindOfClass:NSDate.class] || -when.timeIntervalSinceNow > 7 * 86400));
                if (stale && a.bundleIdentifier.length && ![_askedStore containsObject:a.bundleIdentifier]) [ask addObject:a.bundleIdentifier];
            }
            NSString *key = SBLibraryCategoryKey([type isKindOfClass:NSString.class] ? type : @"");
            if (byKey[key] == nil) byKey[key] = [NSMutableArray array];
            [byKey[key] addObject:a];
        }
        if (ask.count) {
            if (_askedStore == nil) _askedStore = [NSMutableSet set];
            [_askedStore addObjectsFromArray:ask];
            __weak typeof(self) weakSelf = self;
            SBLookUpAppStoreCategories(ask, ^(NSDictionary<NSString *, NSString *> *found) {
                if (found.count == 0) return;
                dispatch_async(dispatch_get_main_queue(), ^{
                    NSMutableDictionary *all = [[NSDictionary dictionaryWithContentsOfFile:SBAppStoreCategoriesPath()] mutableCopy] ?: [NSMutableDictionary dictionary];
                    for (NSString *i in found) all[i] = @{ @"type" : found[i], @"date" : NSDate.date };
                    [[NSFileManager defaultManager] createDirectoryAtPath:SBAppStoreCategoriesPath().stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
                    [all writeToFile:SBAppStoreCategoriesPath() atomically:YES];
                    [weakSelf updateLibraryCategories];
                });
            });
        }
        NSArray *order = @[ @"social", @"utilities", @"productivity", @"creativity", @"entertainment", @"reading", @"games",
                            @"health", @"shopping", @"travel", @"education", @"other" ];
        id map = [Mutable new];
        long long index = 0;
        // -[SBHLibraryMutableCategoryMap addApplicationIdentifier:forCategoryIdentifier:] puts the
        // category into the map's ordered list of categories as well (iOS 26.1); setting only the
        // sorted identifiers leaves the category out of that list, and the App Library shows the
        // categories of that list. addCategoryIdentifier: is not in iOS 26.1's class.
        SEL addApp = NSSelectorFromString(@"addApplicationIdentifier:forCategoryIdentifier:");
        BOOL canAddApp = [map respondsToSelector:addApp];
        NSMutableArray *summary = [NSMutableArray array];
        for (NSString *key in order) {
            NSArray *apps = [byKey[key] sortedArrayUsingComparator:^NSComparisonResult(SBApplication *x, SBApplication *y) {
                return [x.displayName localizedStandardCompare:y.displayName];
            }];
            if (apps.count == 0) continue;
            NSString *name = SBLibraryCategoryName(key);
            id identifier = ((id (*)(id, SEL, id, unsigned long long, long long))objc_msgSend)(Identifier, make, name, (unsigned long long)(1000 + [order indexOfObject:key]), index++);
            if (canAddApp) {
                for (SBApplication *app in apps) ((void (*)(id, SEL, id, id))objc_msgSend)(map, addApp, app.bundleIdentifier, identifier);
            } else {
                SBSetObject(map, @"addCategoryIdentifier:", identifier);
            }
            ((void (*)(id, SEL, id, id))objc_msgSend)(map, NSSelectorFromString(@"setLocalizedCategoryName:forCategoryIdentifier:"), name, identifier);
            ((void (*)(id, SEL, id, id))objc_msgSend)(map, NSSelectorFromString(@"setSortedApplicationIdentifiers:forCategoryIdentifier:"),
                                                     [apps valueForKey:@"bundleIdentifier"], identifier);
            [summary addObject:[NSString stringWithFormat:@"%@ %lu", name, (unsigned long)apps.count]];
        }
        NSUInteger listed = [SBGet(map, @"categoryIdentifiers") count];
        // through the provider's own refresh (the source answers with this map); the library
        // hears of it as it does on iOS. If the library has still not taken it a moment later,
        // it is handed the map directly.
        _librarySource.map = map;
        SEL refresh = NSSelectorFromString(@"requestLibraryCategoryMapRefreshWithOptions:reason:");
        if ([provider respondsToSelector:refresh]) ((id (*)(id, SEL, unsigned long long, id))objc_msgSend)(provider, refresh, 0, @"Escapist's apps changed");
        else ((void (*)(id, SEL, id))objc_msgSend)(provider, override, map);
        __weak UIViewController *weakLibrary = _library;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            UIViewController *library = weakLibrary;
            SEL update = NSSelectorFromString(@"_updateLibraryCategoryMap:");
            if (library == nil || ![library respondsToSelector:update]) return;
            id have = nil;
            @try { have = [library valueForKey:@"_libraryCategoryMap"]; } @catch (NSException *e) {}
            if ([SBGet(have, @"categoryIdentifiers") count] == listed) return;
            SBLog(@"App Library: the library had %lu categories after the refresh; handing it the map", (unsigned long)[SBGet(have, @"categoryIdentifiers") count]);
            ((void (*)(id, SEL, id))objc_msgSend)(library, update, map);
        });
        SBLog(@"App Library: %ld categories (%@), %lu in the map's list%@", (long)index, [summary componentsJoinedByString:@", "], (unsigned long)listed,
              canAddApp ? @"" : @" (no addApplicationIdentifier:forCategoryIdentifier:)");
        [self logLibraryStateLater];
    } @catch (NSException *e) {
        SBLog(@"App Library: categories not given: %@", e.reason);
    }
}

// What the App Library has, a moment after its categories were given (it takes them on its own
// queue): whether it got them and whether it sees the icons (it only shows icons the model calls
// visible). The library was empty on the device (build b3e6cd5b1172) with one category given.
- (void)logLibraryStateLater
{
    static BOOL pending;
    if (pending) return;
    pending = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        pending = NO;
        @try {
            id providerMap = SBGet(self->_libraryMapProvider, @"libraryCategoryMap");
            id libraryMap = nil;
            @try { libraryMap = [self->_library valueForKey:@"_libraryCategoryMap"]; } @catch (NSException *e) {}
            id leafIcons = SBGet(self->_model, @"leafIcons");
            NSArray *leaf = [leafIcons respondsToSelector:@selector(allObjects)] ? [leafIcons allObjects] : ([leafIcons isKindOfClass:NSArray.class] ? leafIcons : @[]);
            NSUInteger visible = 0;
            for (id icon in leaf) if (SBAsk(self->_model, @"isIconVisible:", icon)) visible++;
            SBLog(@"App Library state: provider map %lu categories, library map %lu categories, view %@; model %lu leaf icons, %lu visible",
                  (unsigned long)[SBGet(providerMap, @"categoryIdentifiers") count], (unsigned long)[SBGet(libraryMap, @"categoryIdentifiers") count],
                  self->_library.isViewLoaded ? @"loaded" : @"not loaded", (unsigned long)leaf.count, (unsigned long)visible);
        } @catch (NSException *e) {
            SBLog(@"App Library state: %@", e.reason);
        }
    });
}

- (void)saveIconState
{
    if ([_model respondsToSelector:NSSelectorFromString(@"saveIconStateIfNeeded")]) SBCall(_model, @"saveIconStateIfNeeded");
    else if ([_model respondsToSelector:NSSelectorFromString(@"saveIconState")]) SBCall(_model, @"saveIconState");
}

#pragma mark SBHIconManagerDelegate

- (void)iconManager:(id)manager willUseRootFolderControllerConfiguration:(id)configuration
{
    if ([configuration respondsToSelector:NSSelectorFromString(@"setShowsAddWidgetButtonWhileEditingAllowedOrientations:")])
        ((void (*)(id, SEL, NSUInteger))objc_msgSend)(configuration, NSSelectorFromString(@"setShowsAddWidgetButtonWhileEditingAllowedOrientations:"),
                                                     UIInterfaceOrientationMaskAll);
    // Location 1 is left of Home. Never request the cover sheet or the system widget store.
    Class todayClass = NSClassFromString(@"SBHTodayViewController");
    SEL make = NSSelectorFromString(@"initWithListLayoutProvider:iconViewProvider:location:");
    if ([todayClass instancesRespondToSelector:make] &&
        [configuration respondsToSelector:NSSelectorFromString(@"setLeadingCustomViewController:")] &&
        !SBStageFailedBefore(@"todayDelegate")) {
        SBStageBegin(@"todayDelegate");
        @try {
            id folder = SBGet(_model, @"rootFolder");
            id layout = SBGet(manager, @"listLayoutProvider");
            if (folder && layout) {
                id today = ((id (*)(id,SEL,id,id,NSInteger))objc_msgSend)([todayClass alloc],make,layout,manager,1);
                if ([today respondsToSelector:NSSelectorFromString(@"setIconManager:")]) SBSetObject(today, @"setIconManager:", manager);
                if ([today respondsToSelector:@selector(setDelegate:)]) SBSetObject(today, @"setDelegate:", self);
                SBSetObject(today, @"setRootFolder:", folder);
                SBSetObject(configuration, @"setLeadingCustomViewController:", today);
                SBLog(@"Today: %@ list=%@ manager=%@", [today class], [SBGet(today, @"listModel") class], [SBGet(today, @"iconManager") class]);
            }
        } @catch (NSException *e) { SBLog(@"Today: %@", e.reason); }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5*NSEC_PER_SEC), dispatch_get_main_queue(), ^{ SBStageEnd(@"todayDelegate"); });
    }
    if (_noLibrary) return;
    @try {
        _library = [self makeLibraryForManager:manager];
    } @catch (NSException *e) {
        SBLog(@"App Library: %@ %@", e.name, e.reason);
        _library = nil;
    }
    if (_library == nil) return;
    SBSetObject(configuration, @"setTrailingCustomViewController:", _library);
    SBSetObject(_library, @"setPresenter:", manager);
    SBLog(@"App Library: %@", _library);
    [self updateLibraryCategories];   // again, now that the library exists (it may need the map handed over)
}

- (UIViewController *)makeLibraryForManager:(id)manager
{
    Class Library = SBClass(@"SBHLibraryViewController"), MapProvider = SBClass(@"SBHLibraryCategoryMapProvider");
    if (!Library || !MapProvider) return nil;
    _librarySource = [EKSBLibraryCategorySource new];
    id map = ((id (*)(id, SEL, id))objc_msgSend)([MapProvider alloc], NSSelectorFromString(@"initWithSource:"), _librarySource);
    _libraryMapProvider = map;
    [self updateLibraryCategories];
    UIViewController *lib = ((id (*)(id, SEL, id))objc_msgSend)([Library alloc], NSSelectorFromString(@"initWithCategoryMapProvider:"), map);
    SBSetObject(lib, @"setIconModel:", _model);
    SBSetObject(lib, @"setIconViewProvider:", manager);
    SBSetObject(lib, @"setIconViewDelegate:", manager);
    SBSetObject(lib, @"setListLayoutProvider:", SBGet(manager, @"listLayoutProvider"));
    SBSetObject(lib, @"setIconImageCache:", SBGet(manager, @"iconImageCache"));
    SBSetObject(lib, @"setLegibilitySettings:", SBGet(manager, @"legibilitySettings"));
    SBSetBool(lib, @"setAllowsBadging:", YES);
    SBSetObject(lib, @"addObserver:", manager);
    return lib;
}

- (NSArray *)libraryViewControllersForIconManager:(id)manager { return _library ? @[ _library ] : @[]; }

- (BOOL)iconManager:(id)manager canAddIcon:(id)icon toIconList:(id)list inFolder:(id)folder { return YES; }
- (BOOL)iconManager:(id)manager canAddIconToIgnoredList:(id)icon { return YES; }
- (BOOL)iconManager:(id)manager isIconVisibleForBundleIdentifier:(NSString *)bundleID { return YES; }
- (id)iconManager:(id)manager reasonToDisallowTapOnIconView:(id)iconView { return nil; }
- (BOOL)iconManagerCanBeginIconDrags:(id)manager { return YES; }
- (BOOL)iconManager:(id)manager canBeginDragForIconView:(id)iconView { return YES; }
- (SBApplication *)applicationForShortcutView:(id)view
{
    id icon = [view respondsToSelector:@selector(icon)] ? SBGet(view, @"icon") : nil;
    if ([icon isKindOfClass:SBApplicationIcon.class]) return [icon application];
    NSString *bid = [icon respondsToSelector:@selector(applicationBundleID)] ? [icon applicationBundleID] : nil;
    return bid ? [SBApplicationController.sharedInstance applicationWithBundleIdentifier:bid] : nil;
}

- (NSArray *)iconManager:(id)manager applicationShortcutItemsForIconView:(id)view
{
    SBApplication *app = [self applicationForShortcutView:view];
    if (!app.bundle) return @[];
    Class cls = NSClassFromString(@"SBSApplicationShortcutItem");
    SEL parse = NSSelectorFromString(@"_staticApplicationShortcutItemsFromInfoPlistEntry:");
    if (![cls respondsToSelector:parse]) return @[];
    @try {
        NSArray *items = app.bundle.infoDictionary[@"UIApplicationShortcutItems"];
        NSMutableArray *input = [NSMutableArray array];
        if ([items isKindOfClass:NSArray.class]) [input addObjectsFromArray:items];
        NSString *path = [app.dataPath stringByAppendingPathComponent:@"Library/Caches/" EK_SHORTCUT_FILE];
        NSArray *dynamic = path ? [NSArray arrayWithContentsOfFile:path] : nil;
        if (dynamic) [input addObjectsFromArray:dynamic];
        NSMutableArray *localized = [NSMutableArray array];
        for (NSDictionary *entry in input) {
            if (![entry isKindOfClass:NSDictionary.class]) continue;
            NSMutableDictionary *copy = entry.mutableCopy;
            for (NSString *key in @[@"UIApplicationShortcutItemTitle", @"UIApplicationShortcutItemSubtitle"]) {
                NSString *value = entry[key];
                if ([value isKindOfClass:NSString.class]) copy[key] = [app.bundle localizedStringForKey:value value:value table:@"InfoPlist"];
            }
            [localized addObject:copy];
            if (localized.count == 4) break;
        }
        if (!localized.count) return @[];
        NSArray *result = ((id (*)(id,SEL,id))objc_msgSend)(cls,parse,localized);
        static NSMutableSet *seen;
        if (!seen) seen = [NSMutableSet set];
        if (![seen containsObject:app.bundleIdentifier]) {
            [seen addObject:app.bundleIdentifier];
            SBLog(@"quick actions: %@ %lu entries -> %lu items", app.bundleIdentifier, (unsigned long)localized.count, (unsigned long)result.count);
        }
        return result ?: @[];
    } @catch (NSException *e) { SBLog(@"quick actions: %@", e.name); return @[]; }
}

- (BOOL)iconManager:(id)manager shouldActivateApplicationShortcutItem:(id)item atIndex:(NSUInteger)index forIconView:(id)view
{
    SBApplication *app = [self applicationForShortcutView:view];
    if (!app || ![item respondsToSelector:@selector(type)]) return NO;
    NSString *type = SBGet(item, @"type");
    if (![type isKindOfClass:NSString.class] || !type.length) return NO;
    for (id candidate in [self iconManager:manager applicationShortcutItemsForIconView:view]) {
        if (![type isEqual:SBGet(candidate, @"type")]) continue;
        NSMutableDictionary *shortcut = [@{@"type": type, @"title": SBGet(candidate, @"localizedTitle") ?: type} mutableCopy];
        id user = SBGet(candidate, @"userInfo");
        if ([user isKindOfClass:NSDictionary.class] && [NSPropertyListSerialization propertyList:user isValidForFormat:NSPropertyListBinaryFormat_v1_0])
            shortcut[@"user"] = user;
        id subtitle = SBGet(candidate, @"localizedSubtitle");
        if (subtitle) shortcut[@"subtitle"] = subtitle;
        [self openApplication:app shortcut:shortcut];
        break;
    }
    return NO; // handled here; SpringBoardHome must not launch the system app
}

- (void)iconManager:(id)manager didDismissPageManagementWithLayoutManager:(id)layout context:(id)context
{
    [self saveIconState];
    SBLog(@"pages: native editor dismissed, icon state saved");
}
- (BOOL)iconManager:(id)manager isTimedOutForDataSourceContainerBundleIdentifier:(NSString *)bundleID { return NO; }
- (NSUInteger)allowedInterfaceOrientationsForIconManager:(id)manager { return UIInterfaceOrientationMaskPortrait; }
- (NSInteger)interfaceOrientationForIconManager:(id)manager { return UIInterfaceOrientationPortrait; }
- (UIViewController *)containerViewControllerForPopOversForIconManager:(id)manager { return self.homeScreenViewController; }
- (UIView *)iconManager:(id)manager containerViewForPresentingContextMenuForIconView:(id)iconView { return self.homeScreenViewController.view; }

- (void)iconManager:(id)manager launchIcon:(id)icon location:(NSString *)location animated:(BOOL)animated completionHandler:(void (^)(BOOL))completion
{
    SBApplication *app = [icon isKindOfClass:SBApplicationIcon.class] ? ((SBApplicationIcon *)icon).application : nil;
    if (app == nil) {
        NSString *bid = [icon respondsToSelector:@selector(applicationBundleID)] ? [icon applicationBundleID] : nil;
        if (bid) app = [SBApplicationController.sharedInstance applicationWithBundleIdentifier:bid];
    }
    if (app) [self launchApplication:app];
    if (completion) completion(app != nil);
}

- (void)iconManagerEditingDidChange:(id)manager
{
    BOOL editing = [manager isEditing];
    if (!editing) [self saveIconState];
    // as in iOS, the status bar goes away while editing (the "+" and Done buttons sit where it is)
    [SBKernel call:EK_OP_SHELL request:@{ @"action": @"statusbar", @"hidden": @(editing) } error:NULL];
}

- (void)iconManagerDidSaveIconState:(id)manager
{
}

// SpringBoardHome made a new root view controller (a reset of its lists): it goes on screen.
- (void)iconManager:(id)manager didCreateRootViewController:(UIViewController *)root
{
    if ([root isKindOfClass:UIViewController.class]) [self.homeScreenViewController embedRootViewController:root];
}

#pragma mark Customize: icon size and wallpaper dimming (the sheet's two buttons)

// The buttons are SpringBoardHome's own: it asks its delegate what is set and tells it when one
// is pressed, as iOS's SpringBoard is told. Large icons are layout options of SpringBoardHome's
// list layout provider. iOS's SpringBoard sets both of them on the iPhone (-[SBHomeScreenController
// bestListLayoutProviderLayoutOptions], iOS 26.1: options | 0x18): 0x08 "LargeDefaultSizedIcons"
// makes the icons bigger and 0x10 "LargeNonDefaultSizedIcons" is the one that takes the labels
// away (-[SBHDefaultIconListLayoutProvider showsLabelsForScreenType:iconLocation:layoutOptions:]).
// With 0x08 alone the bigger icons ran into their labels.
static NSString *const SBLargeIconsKey = @"EKSBLargeIcons";
static NSString *const SBWallpaperDimKey = @"EKSBWallpaperDimmed";
static const unsigned long long SBLayoutOptionLargeIcons = 0x08 | 0x10;

- (BOOL)shouldUseHomeScreenLargeIconSizeForIconManager:(id)manager
{
    return [NSUserDefaults.standardUserDefaults boolForKey:SBLargeIconsKey];
}

- (void)applyIconSizeToManager:(id)manager animated:(BOOL)animated
{
    SEL get = NSSelectorFromString(@"listLayoutProviderLayoutOptions"), set = NSSelectorFromString(@"setListLayoutProviderLayoutOptions:animated:");
    if (![manager respondsToSelector:get] || ![manager respondsToSelector:set]) {
        SBLog(@"icon size: SpringBoardHome has no layout options");
        return;
    }
    unsigned long long options = ((unsigned long long (*)(id, SEL))objc_msgSend)(manager, get);
    unsigned long long wanted = [self shouldUseHomeScreenLargeIconSizeForIconManager:manager] ? (options | SBLayoutOptionLargeIcons) : (options & ~SBLayoutOptionLargeIcons);
    if (wanted == options) return;
    // As iOS's SpringBoard does: SpringBoardHome makes a new layout provider from the options and
    // lays the lists out again itself (-[SBHIconManager setListLayoutProvider:animated:] resets
    // the root lists when the grid changes, and otherwise hands the new layout to the root folder).
    ((void (*)(id, SEL, unsigned long long, BOOL))objc_msgSend)(manager, set, wanted, animated);
    SBLog(@"icon size: %@ (layout options 0x%llx → 0x%llx)", (wanted & SBLayoutOptionLargeIcons) ? @"large" : @"regular", options, wanted);
}

// SpringBoardHome tells its delegate after it changed its layout provider (icon size): the App
// Library was given the old one when it was made, and gets the new one here, as on iOS
// (-[SBHomeScreenController iconManagerListLayoutProviderDidChange:]).
- (void)iconManagerListLayoutProviderDidChange:(id)manager
{
    if (_library) SBSetObject(_library, @"setListLayoutProvider:", SBGet(manager, @"listLayoutProvider"));
    if (SBIconStyle.shared.configuration) [SBIconStyle.shared apply];
}

- (void)iconManagerWantsIconSizeToggled:(id)manager
{
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    [d setBool:![d boolForKey:SBLargeIconsKey] forKey:SBLargeIconsKey];
    [self applyIconSizeToManager:manager animated:YES];
}

// The close box of the editing mode (SpringBoardHome: -iconCloseBoxTapped: → this). It did nothing
// before, as no one answered it. As in iOS: a widget or stack asks "Remove Widget?"; an app offers
// Delete App (an imported .ipa only: the kernel deletes it and its data; a package's app goes with its
// package in Sileo / Zebra), Remove from Home Screen (to the App Library) and Cancel.
- (void)iconManager:(id)manager wantsUninstallForIcon:(id)icon location:(NSString *)location
{
    UIViewController *presenter = self.homeScreenViewController;
    while (presenter.presentedViewController) presenter = presenter.presentedViewController;
    if (WGIsOurWidgetIcon(icon) || [icon respondsToSelector:NSSelectorFromString(@"activeWidget")]) {
        WGConfirmWidgetRemoval(self.homeScreenViewController, icon);
        return;
    }
    if (![icon isKindOfClass:SBApplicationIcon.class]) { SBLog(@"close box: %@ (nothing to do)", NSStringFromClass([icon class])); return; }
    SBApplication *app = ((SBApplicationIcon *)icon).application;
    BOOL isLoader = [app.bundleIdentifier isEqualToString:@EK_LOADER_BUNDLE_ID];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Remove “%@”?", app.displayName]
                                                                   message:isLoader ? nil : @"Removing from Home Screen will keep the app in your App Library."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) weakSelf = self;
    if (!isLoader) {
        [alert addAction:[UIAlertAction actionWithTitle:@"Delete App" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
            [weakSelf confirmDeleteApplication:app];
        }]];
    }
    SEL ignore = NSSelectorFromString(@"addIconToIgnoredList:options:completion:");
    if ([manager respondsToSelector:ignore]) {
        [alert addAction:[UIAlertAction actionWithTitle:@"Remove from Home Screen" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
            @try {
                ((void (*)(id, SEL, id, NSUInteger, id))objc_msgSend)(manager, ignore, icon, 1, nil);
                SBLog(@"close box: %@ removed from the home screen", app.bundleIdentifier);
            } @catch (NSException *e) {
                SBLog(@"close box: removing %@ failed (%@)", app.bundleIdentifier, e.reason);
            }
            [weakSelf saveIconState];
        }]];
    }
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)confirmDeleteApplication:(SBApplication *)app
{
    UIViewController *presenter = self.homeScreenViewController;
    while (presenter.presentedViewController) presenter = presenter.presentedViewController;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Delete “%@”?", app.displayName]
                                                                   message:@"Deleting this app will also delete its data."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        NSString *bid = app.bundleIdentifier;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int err = 0;
            NSDictionary *r = [SBKernel call:EK_OP_UNINSTALL request:@{ @"bundleId": bid } error:&err];
            NSString *refused = [r[@"refused"] isKindOfClass:NSString.class] ? r[@"refused"] : (err ? [NSString stringWithFormat:@"Error %d", err] : nil);
            SBLog(@"close box: delete %@: %@", bid, refused ?: @"done");
            if (!refused) return;   // the app list changes and the icon goes
            dispatch_async(dispatch_get_main_queue(), ^{
                UIViewController *p = weakSelf.homeScreenViewController;
                while (p.presentedViewController) p = p.presentedViewController;
                UIAlertController *no = [UIAlertController alertControllerWithTitle:@"Cannot Delete App" message:refused
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [no addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
                [p presentViewController:no animated:YES completion:nil];
            });
        });
    }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

// Edit › Edit Wallpaper (SpringBoardHome's own button). iOS's SpringBoard presents PosterBoard's
// editor, which edits iOS's own wallpaper; Escapist's wallpaper is a picture Escapist keeps, so
// the shell shows the photo picker and the home screen takes the new picture when it is told
// (EK_NOTE_WALLPAPER).
- (void)iconManagerWantsHomeScreenWallpaperEditorViewControllerPresented:(id)manager
{
    SBLog(@"wallpaper: editor asked for");
    if ([manager isEditing]) SBSetBool(manager, @"setEditing:", NO);
    [SBKernel call:EK_OP_SHELL request:@{ @"action": @"wallpaper" } error:NULL];
}

- (BOOL)isHomeScreenWallpaperDimmedForIconManager:(id)manager
{
    return [NSUserDefaults.standardUserDefaults boolForKey:SBWallpaperDimKey];
}

- (void)iconManagerToggleHomeScreenWallpaperDimming:(id)manager
{
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    BOOL dim = ![d boolForKey:SBWallpaperDimKey];
    [d setBool:dim forKey:SBWallpaperDimKey];
    [self.homeScreenViewController setWallpaperDimmed:dim animated:YES];
    SBLog(@"wallpaper dimming: %@", dim ? @"on" : @"off");
}

@end

#pragma mark - SpringBoard

@implementation SpringBoard {
    NSHashTable *_orientationObservers;
}

- (instancetype)init
{
    if ((self = [super init])) {
        self.delegate = self;
        _orientationObservers = [NSHashTable weakObjectsHashTable];
    }
    return self;
}

#pragma mark What tweaks ask of iOS's SpringBoard

// SpringBoard tweaks call -[SpringBoard …] methods that only iOS's SpringBoard has, without asking
// whether they exist: BoldersReborn adds an orientation observer when a folder opens, and the
// unrecognized selector took SpringBoard down into safe mode (build fb93f5aad9f5). The home screen
// is portrait-only here, so the orientation never changes and the observers are only kept.
- (void)addActiveOrientationObserver:(id)observer { if (observer) [_orientationObservers addObject:observer]; }
- (void)removeActiveOrientationObserver:(id)observer { if (observer) [_orientationObservers removeObject:observer]; }
- (long long)activeInterfaceOrientation { return UIInterfaceOrientationPortrait; }
- (long long)_frontMostAppOrientation { return UIInterfaceOrientationPortrait; }
- (long long)homeScreenRotationStyle { return 0; }
- (BOOL)homeScreenSupportsRotation { return NO; }
- (BOOL)isLocked { return NO; }
- (BOOL)isShowingHomescreen { return YES; }
- (id)_accessibilityFrontMostApplication { return nil; }

// Anything else of iOS's SpringBoard that a tweak calls is answered with zero / nil and logged once
// (as EKSBAnswering does for SpringBoardHome's delegate messages). UIKit asks respondsToSelector:
// first, which still says NO, so this only meets calls made without asking.
- (NSMethodSignature *)methodSignatureForSelector:(SEL)sel
{
    NSMethodSignature *s = [super methodSignatureForSelector:sel];
    if (s) return s;
    NSUInteger args = 0;
    for (const char *c = sel_getName(sel); *c; c++) if (*c == ':') args++;
    NSMutableString *types = [NSMutableString stringWithString:@"@@:"];
    for (NSUInteger i = 0; i < args; i++) [types appendString:@"@"];
    return [NSMethodSignature signatureWithObjCTypes:types.UTF8String];
}

- (void)forwardInvocation:(NSInvocation *)inv
{
    static NSMutableSet *seen;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seen = [NSMutableSet set]; });
    NSString *name = NSStringFromSelector(inv.selector);
    @synchronized(seen) {
        if (![seen containsObject:name]) {
            [seen addObject:name];
            SBLog(@"a tweak called -[SpringBoard %@], which only iOS's SpringBoard has: answered with zero", name);
        }
    }
    NSUInteger len = inv.methodSignature.methodReturnLength;
    if (len) {
        void *zero = calloc(1, len);
        [inv setReturnValue:zero];
        free(zero);
    }
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    [self applicationDidFinishLaunching:application];
    return YES;
}

- (void)applicationDidFinishLaunching:(UIApplication *)application
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SBLog(@"launched (SpringBoardHome %@)", NSClassFromString(@"SBHIconManager") ? @"loaded" : @"MISSING");
        [SBApplicationController.sharedInstance startWatching:^{
            [SBIconController.sharedInstance applicationsChanged];
        }];
    });
}

- (void)applicationWillResignActive:(UIApplication *)application
{
    [SBIconController.sharedInstance saveIconState];
}

- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    UISceneConfiguration *c = [[UISceneConfiguration alloc] initWithName:@"Home" sessionRole:session.role];
    c.delegateClass = SBSceneDelegate.class;
    return c;
}

/// Respring (tweaks call this): the kernel starts SpringBoard again when it exits.
- (void)_relaunchSpringBoardNow
{
    [SBIconController.sharedInstance saveIconState];
    exit(0);
}

@end

@implementation SBSceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options
{
    static int token;
    if (token == 0) {
        notify_register_dispatch(EK_NOTE_WALLPAPER, &token, dispatch_get_main_queue(), ^(int t) {
            [SBIconController.sharedInstance.homeScreenViewController reloadWallpaper];
        });
    }
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    UIWindow *w = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    w.rootViewController = SBIconController.sharedInstance.homeScreenViewController;
    [SBAppearance applyToWindow:w];
    [w makeKeyAndVisible];
    self.window = w;
    ((SpringBoard *)UIApplication.sharedApplication).window = w;
    SBStatusBarStart((UIWindowScene *)scene);
}

- (void)sceneDidBecomeActive:(UIScene *)scene
{
    [SBIconController.sharedInstance.homeScreenViewController reloadWallpaper];
}

@end
