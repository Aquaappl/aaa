// KAGURA adaptation of BadAppleSB (https://github.com/yyyywaiwai/BadAppleSB).
//
// Upstream hooks SBHomeScreenViewController.viewDidAppear: to attach its
// 10-second long-press gesture. KAGURA builds the home itself and never
// instantiates that controller, so the hook never fires. This host-side shim
// is loaded before the tweak: it resolves the tweak's BadAppleController once
// the tweak image is present and attaches the same gesture to the live home
// view, then stops playback through the same public entry points.
//
// The tweak itself is unmodified; nothing here is compiled into KAGURA.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <AVFoundation/AVFoundation.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

// The host's CLOG only formats strings that live in its own image; a shim's
// literals would be logged as a raw pointer. Write to the same log directly.
static void KGBadAppleLog(const char *message) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp";
    char path[512];
    snprintf(path, sizeof(path), "%s/kagura.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, message, strlen(message));
    write(fd, "\n", 1);
    close(fd);
}
#define CLOG(...) do { char _line[512]; snprintf(_line, sizeof(_line), __VA_ARGS__); KGBadAppleLog(_line); KGBadAppleReport(_line); } while (0)

// A small, always-rewritten report is easier to retrieve than the shared log.
static void KGBadAppleReport(const char *message) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/kagura-badapple.txt", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, message, strlen(message));
    write(fd, "\n", 1);
    close(fd);
    // Keep the report small enough to always transfer.
    struct stat info;
    if (stat(path, &info) == 0 && info.st_size > 16384) truncate(path, 0);
}
extern UIView *KGHostHomeSurfaceView(void);
extern id KGHostHomeSurfaceIconManager(void);
extern void sbh_deliver_springboard_launch_to_tweaks(void);

static const char *kBadAppleImage = "BadAppleSB.dylib";
static UIView *gBadAppleHostView;
static NSString *gBadAppleAttachedHome;

static BOOL KGBadAppleImageLoaded(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, kBadAppleImage)) return YES;
    }
    return NO;
}

static id KGBadAppleController(void) {
    Class cls = NSClassFromString(@"BadAppleController");
    SEL shared = sel_registerName("sharedController");
    if (!cls || ![cls respondsToSelector:shared]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(cls, shared);
}

// The tweak resolves its icon manager from the home controller it was given.
// KAGURA has no such controller, so hand it an object that answers the same
// lookups with the live host objects.
@interface KGBadAppleHomeController : UIViewController
@end
// The tweak keeps these weakly; hold them for the process lifetime.
static KGBadAppleHomeController *gBadAppleHostController;
static id gBadAppleOwner;
@implementation KGBadAppleHomeController
- (id)iconManager { return KGHostHomeSurfaceIconManager(); }
// The tweak reads -homeScreenViewController from its owner and, failing that,
// uses the object it was handed as the home controller itself. Answer with
// self so -view is the live home view either way.
- (id)homeScreenViewController { return self; }
- (id)currentIconImageAppearance {
    id manager = KGHostHomeSurfaceIconManager();
    SEL selector = sel_registerName("currentIconImageAppearance");
    if (manager && [manager respondsToSelector:selector])
        return ((id (*)(id, SEL))objc_msgSend)(manager, selector);
    return nil;
}
@end

// Logs every state change and touch decision of the tweak's recognizer, so a
// long press that never fires can be told apart from one the tweak rejects.
@interface KGBadAppleGestureProbe : NSObject <UIGestureRecognizerDelegate>
@end
@implementation KGBadAppleGestureProbe
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
       shouldReceiveTouch:(UITouch *)touch {
    CLOG("[badapple] touch received view=%s", class_getName(object_getClass(touch.view)));
    return YES;
}
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
    shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)other {
    return YES;
}
- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)gestureRecognizer {
    CLOG("[badapple] gesture should begin");
    return YES;
}
- (void)noop:(id)sender {
    UIGestureRecognizer *gesture = [sender isKindOfClass:UIGestureRecognizer.class] ? sender : nil;
    CLOG("[badapple] gesture state=%ld", (long)gesture.state);
}
@end

static void KGBadAppleProbeRecognizers(void) {
    UIView *home = KGHostHomeSurfaceView();
    if (!home) return;
    for (UIGestureRecognizer *gesture in home.gestureRecognizers) {
        if (![gesture isKindOfClass:UILongPressGestureRecognizer.class]) continue;
        UILongPressGestureRecognizer *press = (UILongPressGestureRecognizer *)gesture;
        if (fabs(press.minimumPressDuration - 10.0) > 0.01) continue;
        CLOG("[badapple] probe: duration=%.1f delegate=%s attached=%d",
             press.minimumPressDuration, press.delegate ? class_getName(object_getClass(press.delegate)) : "nil",
             (int)(gesture.view == home));
        static KGBadAppleGestureProbe *probe;
        if (!probe) probe = [KGBadAppleGestureProbe new];
        press.delegate = probe;
        // The tweak's own target still runs; add a logging target alongside it.
        [press addTarget:probe action:@selector(noop:)];
        CLOG("[badapple] probe installed duration=%.1f delegate=%s", press.minimumPressDuration,
             press.delegate ? class_getName(object_getClass(press.delegate)) : "nil");
    }
}

// The tweak resolves assets to /var/jb/... through libroot. AVFoundation opens
// media through its own stack, which cannot follow the host's bindfs hooks, so
// hand it the real backing file instead.
static NSString *KGBadAppleHostMediaPath(NSString *path) {
    if (![path isKindOfClass:NSString.class] || !path.length) return nil;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *bindfs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString *relative = nil;
    if ([path hasPrefix:@"/private/var/jb/"]) relative = [path substringFromIndex:@"/private/".length];
    else if ([path hasPrefix:@"/var/jb/"]) relative = [path substringFromIndex:1];
    else if ([path hasPrefix:@"/private/var/"]) relative = [path substringFromIndex:@"/private/".length];
    else if ([path hasPrefix:@"/var/"]) relative = [path substringFromIndex:1];
    if (relative.length) {
        NSString *resolved = [bindfs stringByAppendingPathComponent:relative];
        if ([fm fileExistsAtPath:resolved]) return resolved;
    }
    return [fm fileExistsAtPath:path] ? path : nil;
}

// Diagnostic: call the tweak's own start path directly, bypassing the gesture.
static void KGBadAppleStartProbe(void) {
    id controller = KGBadAppleController();
    SEL start = sel_registerName("startPlayback");
    if (!controller || ![controller respondsToSelector:start]) {
        CLOG("[badapple] start probe: startPlayback unavailable");
        return;
    }
    // Report each prerequisite the tweak checks before it draws anything.
    @try {
        SEL loadFrames = sel_registerName("loadFrameData");
        if ([controller respondsToSelector:loadFrames])
            CLOG("[badapple] loadFrameData=%d", (int)((BOOL (*)(id, SEL))objc_msgSend)(controller, loadFrames));
        // Compare the cache image with the downscaled copy the canvas uses.
        CLOG("[badapple] cache probe start");
        SEL cacheSel = sel_registerName("iconManager");
        id manager = [controller respondsToSelector:cacheSel] ?
            ((id (*)(id, SEL))objc_msgSend)(controller, cacheSel) : nil;
        id cache = manager ? [manager valueForKey:@"iconImageCache"] : nil;
        id model = manager ? [manager valueForKey:@"iconModel"] : nil;
        NSArray *leafIcons = nil;
        @try { leafIcons = model ? [model valueForKey:@"leafIcons"] : nil; }
        @catch (NSException *exception) { CLOG("[badapple] leafIcons exception: %s", exception.reason.UTF8String ?: "-"); }
        CLOG("[badapple] cache probe manager=%p cache=%p model=%p leaves=%lu", manager, cache, model,
             (unsigned long)leafIcons.count);
        for (id icon in leafIcons) {
            NSString *bundleID = [icon valueForKey:@"applicationBundleID"];
            if (![bundleID isEqual:@"org.coolstar.SileoStore"]) continue;
            SEL realSel = sel_registerName("realImageForIcon:imageAppearance:options:");
            if (cache && [cache respondsToSelector:realSel]) {
                id appearance = NSClassFromString(@"SBHIconImageAppearance");
                appearance = [appearance respondsToSelector:sel_registerName("defaultAppearance")] ?
                    [appearance performSelector:sel_registerName("defaultAppearance")] : nil;
                UIImage *raw = ((id (*)(id, SEL, id, id, NSUInteger))objc_msgSend)(cache, realSel, icon, appearance, 0);
                CLOG("[badapple] cache image for Sileo=%p size=%s", raw,
                     raw ? NSStringFromCGSize(raw.size).UTF8String : "-");
            }
            break;
        }
        SEL collect = sel_registerName("collectAppIconImages");
        if ([controller respondsToSelector:collect]) {
            id images = ((id (*)(id, SEL))objc_msgSend)(controller, collect);
            CLOG("[badapple] icon images=%lu", (unsigned long)[images count]);
        } else {
            CLOG("[badapple] collectAppIconImages unavailable");
        }
        SEL managerSelector = sel_registerName("iconManager");
        if ([controller respondsToSelector:managerSelector])
            CLOG("[badapple] iconManager=%p", ((id (*)(id, SEL))objc_msgSend)(controller, managerSelector));
        SEL homeSelector = sel_registerName("homeScreenViewController");
        if ([controller respondsToSelector:homeSelector])
            CLOG("[badapple] homeVC=%p", ((id (*)(id, SEL))objc_msgSend)(controller, homeSelector));
    } @catch (NSException *exception) {
        CLOG("[badapple] prerequisite exception: %s", exception.reason.UTF8String ?: "-");
    }
    // The tweak returns silently when the audio file cannot be opened; check
    // the same path it resolves before calling startPlayback.
    @try {
        SEL pathSel = sel_registerName("assetPathForFilename:");
        if ([controller respondsToSelector:pathSel]) {
            NSString *audio = ((id (*)(id, SEL, id))objc_msgSend)(controller, pathSel, @"badapple.m4a");
            BOOL exists = audio && [NSFileManager.defaultManager fileExistsAtPath:audio];
            CLOG("[badapple] audio path=%s exists=%d", audio.UTF8String ?: "-", (int)exists);
            if (exists) {
                NSError *error = nil;
                NSString *hostMedia = KGBadAppleHostMediaPath(audio);
                CLOG("[badapple] audio host path=%s", hostMedia.UTF8String ?: "-");
                id player = [[NSClassFromString(@"AVAudioPlayer") alloc] initWithContentsOfURL:
                    [NSURL fileURLWithPath:hostMedia ?: audio] error:&error];
                CLOG("[badapple] audio open player=%p error=%s code=%ld", player,
                     error.localizedDescription.UTF8String ?: "-", (long)error.code);
                // A plain file read proves the sandbox is not the problem.
                NSData *head = [NSData dataWithContentsOfFile:audio options:0 error:nil];
                CLOG("[badapple] audio readable bytes=%lu", (unsigned long)head.length);
                // AVAudioSession state decides whether playback is permitted.
                Class sessionClass = NSClassFromString(@"AVAudioSession");
                id session = [sessionClass respondsToSelector:sel_registerName("sharedInstance")] ?
                    ((id (*)(id, SEL))objc_msgSend)(sessionClass, sel_registerName("sharedInstance")) : nil;
                CLOG("[badapple] audio session=%p category=%s", session,
                     [[session valueForKey:@"category"] UTF8String] ?: "-");
                // Compare formats to isolate a container/codec problem from a
                // sandbox or file-access problem.
                for (NSString *candidate in @[@"test.aac", @"badapple.m4a"]) {
                    NSString *path = [audio.stringByDeletingLastPathComponent stringByAppendingPathComponent:candidate];
                    if (![NSFileManager.defaultManager fileExistsAtPath:path]) continue;
                    NSError *candidateError = nil;
                    id candidatePlayer = [[NSClassFromString(@"AVAudioPlayer") alloc] initWithContentsOfURL:
                        [NSURL fileURLWithPath:path] error:&candidateError];
                    CLOG("[badapple] audio %s player=%p error=%s code=%ld", candidate.UTF8String, candidatePlayer,
                         candidateError.localizedDescription.UTF8String ?: "-",
                         (long)candidateError.code);
                }
            }
        }
    } @catch (NSException *exception) {
        CLOG("[badapple] audio check exception: %s", exception.reason.UTF8String ?: "-");
    }
    @try {
        ((void (*)(id, SEL))objc_msgSend)(controller, start);
        CLOG("[badapple] start probe invoked");
        // Report what the tweak actually built.
        SEL playingSel = sel_registerName("isPlaying");
        if ([controller respondsToSelector:playingSel])
            CLOG("[badapple] playing=%d", (int)((BOOL (*)(id, SEL))objc_msgSend)(controller, playingSel));
        SEL canvasSel = sel_registerName("canvasView");
        id canvas = [controller respondsToSelector:canvasSel] ?
            ((id (*)(id, SEL))objc_msgSend)(controller, canvasSel) : nil;
        CLOG("[badapple] canvas=%p superview=%p frame=%s", canvas,
             canvas ? ((UIView *)canvas).superview : nil,
             canvas ? NSStringFromCGRect(((UIView *)canvas).frame).UTF8String : "-");
        // Inspect the canvas contents: layer count, first cell's contents and
        // opacity, and the stage view geometry.
        if (canvas) {
            UIView *canvasView = (UIView *)canvas;
            CALayer *grid = nil;
            NSMutableArray *sublayers = [NSMutableArray array];
            for (CALayer *layer in canvasView.layer.sublayers) {
                [sublayers addObject:layer];
                for (CALayer *child in layer.sublayers) {
                    if (child.sublayers.count > 100) grid = child;
                }
            }
            CLOG("[badapple] canvas layers=%lu grid=%p cells=%lu", (unsigned long)sublayers.count,
                 grid, (unsigned long)grid.sublayers.count);
            if (grid.sublayers.count) {
                CALayer *cell = grid.sublayers.firstObject;
                CLOG("[badapple] cell frame=%s opacity=%.2f contents=%p hidden=%d",
                     NSStringFromCGRect(cell.frame).UTF8String, cell.opacity, cell.contents, (int)cell.hidden);
                // Verify the artwork itself: size, CGImage presence and whether
                // the cell layers are inside the visible stage.
                SEL collect = sel_registerName("collectAppIconImages");
                if ([controller respondsToSelector:collect]) {
                    NSArray *images = ((id (*)(id, SEL))objc_msgSend)(controller, collect);
                    for (NSUInteger i = 0; i < MIN(images.count, (NSUInteger)3); i++) {
                        UIImage *image = images[i];
                        // A blank icon means the bitmap has no opaque pixels:
                        // report alpha coverage of the downscaled artwork.
                        CGImageRef cg = image.CGImage;
                        size_t w = cg ? CGImageGetWidth(cg) : 0, h = cg ? CGImageGetHeight(cg) : 0;
                        size_t opaque = 0, total = w * h;
                        if (w && h && w <= 256 && h <= 256) {
                            uint8_t *px = calloc(total, 4);
                            CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
                            CGContextRef ctx = CGBitmapContextCreate(px, w, h, 8, w * 4, space,
                                kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
                            CGColorSpaceRelease(space);
                            if (ctx) {
                                CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), cg);
                                for (size_t p = 0; p < total; p++) if (px[p * 4 + 3] > 8) opaque++;
                                CGContextRelease(ctx);
                            }
                            free(px);
                        }
                        CLOG("[badapple] image %lu size=%s cg=%p %zux%zu opaque=%zu/%zu", (unsigned long)i,
                             NSStringFromCGSize(image.size).UTF8String, cg, w, h, opaque, total);
                    }
                }
                CALayer *gridLayer = grid;
                CLOG("[badapple] grid frame=%s bounds=%s mask=%s opacity=%.2f",
                     NSStringFromCGRect(gridLayer.frame).UTF8String,
                     NSStringFromCGRect(gridLayer.bounds).UTF8String,
                     gridLayer.mask ? "yes" : "no", gridLayer.opacity);
                CLOG("[badapple] stage frame=%s bounds=%s transform=%s",
                     NSStringFromCGRect(gridLayer.superlayer.frame).UTF8String,
                     NSStringFromCGRect(gridLayer.superlayer.bounds).UTF8String,
                     NSStringFromCGAffineTransform(gridLayer.superlayer.affineTransform).UTF8String);
                CLOG("[badapple] canvas bounds=%s", NSStringFromCGRect(((UIView *)canvas).bounds).UTF8String);
                CLOG("[badapple] cell gravity=%s filter=%s scale=%.1f contentsScale=%.1f",
                     cell.contentsGravity.UTF8String ?: "-",
                     [cell.minificationFilter description].UTF8String ?: "-",
                     cell.contentsScale, cell.rasterizationScale);
                NSUInteger visible = 0;
                for (CALayer *layer in gridLayer.sublayers) if (!layer.hidden) visible++;
                CLOG("[badapple] visible cells=%lu of %lu", (unsigned long)visible,
                     (unsigned long)gridLayer.sublayers.count);
            }
            CLOG("[badapple] canvas hidden=%d alpha=%.2f window=%p superview=%s homeWindow=%p",
                 (int)canvasView.hidden, canvasView.alpha, canvasView.window,
                 canvasView.superview ? class_getName(object_getClass(canvasView.superview)) : "nil",
                 KGHostHomeSurfaceView().window);
            UIView *home = KGHostHomeSurfaceView();
            CLOG("[badapple] home frame=%s bounds=%s window=%p", NSStringFromCGRect(home.frame).UTF8String,
                 NSStringFromCGRect(home.bounds).UTF8String, home.window);
        }
        SEL audioSel = sel_registerName("audioPlayer");
        id player = [controller respondsToSelector:audioSel] ?
            ((id (*)(id, SEL))objc_msgSend)(controller, audioSel) : nil;
        CLOG("[badapple] audio=%p", player);
    } @catch (NSException *exception) {
        CLOG("[badapple] start probe exception: %s", exception.reason.UTF8String ?: "-");
    }
}


// The tweak opens media through -assetPathForFilename:, which returns a
// /var/jb/... path that AVFoundation cannot open. Replace that one method so
// the tweak's own playback code receives the real backing file.
static NSString *(*gBadAppleOriginalAssetPath)(id, SEL, NSString *);
static NSString *KGBadAppleAssetPath(id self, SEL selector, NSString *filename) {
    NSString *original = gBadAppleOriginalAssetPath ? gBadAppleOriginalAssetPath(self, selector, filename) : nil;
    NSString *host = KGBadAppleHostMediaPath(original);
    return host ?: original;
}
static void KGBadAppleInstallAssetPath(void) {
    if (gBadAppleOriginalAssetPath) return;
    Class cls = NSClassFromString(@"BadAppleController");
    SEL selector = sel_registerName("assetPathForFilename:");
    Method method = cls ? class_getInstanceMethod(cls, selector) : NULL;
    if (!method) return;
    NSMethodSignature *signature = [cls instanceMethodSignatureForSelector:selector];
    if (!signature || signature.numberOfArguments != 3 || signature.methodReturnType[0] != '@' ||
        [signature getArgumentTypeAtIndex:2][0] != '@') return;
    IMP original = method_getImplementation(method);
    if (!class_addMethod(cls, selector, (IMP)KGBadAppleAssetPath, method_getTypeEncoding(method)))
        original = method_setImplementation(method, (IMP)KGBadAppleAssetPath);
    gBadAppleOriginalAssetPath = (void *)original;
    CLOG("[badapple] asset path redirected to host media");
}

// The tweak adds its canvas to the view it was handed. That view is a
// detached container, so the canvas never reaches the screen. Move it to the
// live home view once playback has built it.
static void KGBadAppleReparentCanvas(void) {
    id controller = KGBadAppleController();
    SEL canvasSel = sel_registerName("canvasView");
    if (!controller || ![controller respondsToSelector:canvasSel]) return;
    UIView *canvas = ((id (*)(id, SEL))objc_msgSend)(controller, canvasSel);
    UIView *home = KGHostHomeSurfaceView();
    if (!canvas || !home || canvas.superview == home) return;
    [canvas removeFromSuperview];
    // The canvas rotates a portrait host into landscape. It must be laid out
    // on screen (not in a detached container) for that decision to be right.
    canvas.frame = home.bounds;
    canvas.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [home addSubview:canvas];
    [canvas setNeedsLayout];
    [canvas layoutIfNeeded];
    CLOG("[badapple] canvas host bounds=%s", NSStringFromCGRect(canvas.bounds).UTF8String);
    // Cells carry a 48px bitmap but claim a 1.0 contents scale; CoreAnimation
    // then samples it at the wrong density. Match the scale to the artwork.
    CALayer *gridLayer = nil;
    for (CALayer *layer in canvas.layer.sublayers)
        for (CALayer *child in layer.sublayers)
            if (child.sublayers.count > 100) gridLayer = child;
    NSUInteger fixed = 0;
    for (CALayer *cell in gridLayer.sublayers) {
        if (!cell.contents) continue;
        cell.contentsScale = 3.0;
        cell.contentsGravity = kCAGravityResize;
        cell.minificationFilter = kCAFilterLinear;
        fixed++;
    }
    CLOG("[badapple] cell rendering fixed=%lu", (unsigned long)fixed);
    // The tweak rotates its stage when the host is portrait, then lays the
    // grid out in the rotated space. Give it a landscape host so the grid and
    // the screen agree, and rotate the whole canvas back for display.
    UIWindow *window = home.window;
    if (window && canvas.bounds.size.height > canvas.bounds.size.width) {
        CGSize landscape = CGSizeMake(canvas.bounds.size.height, canvas.bounds.size.width);
        canvas.transform = CGAffineTransformIdentity;
        canvas.bounds = CGRectMake(0, 0, landscape.width, landscape.height);
        canvas.center = home.center;
        CLOG("[badapple] canvas switched to landscape bounds=%s",
             NSStringFromCGSize(canvas.bounds.size).UTF8String);
        [canvas setNeedsLayout];
        [canvas layoutIfNeeded];
    }
    CLOG("[badapple] canvas moved to home window=%p size=%s", canvas.window,
         NSStringFromCGSize(canvas.bounds.size).UTF8String);
}

static void KGBadAppleAttach(void) {
    UIView *home = KGHostHomeSurfaceView();
    id controller = KGBadAppleController();
    if (!home || !controller) return;
    NSString *token = [NSString stringWithFormat:@"%p", home];
    if ([token isEqualToString:gBadAppleAttachedHome]) return;
    SEL attach = sel_registerName("attachTriggerGestureToHomeScreenViewController:controller:");
    Method method = class_getInstanceMethod(object_getClass(controller), attach);
    NSMethodSignature *signature = method ? [controller methodSignatureForSelector:attach] : nil;
    if (!signature || signature.numberOfArguments != 4 ||
        [signature getArgumentTypeAtIndex:2][0] != '@' || [signature getArgumentTypeAtIndex:3][0] != '@') {
        CLOG("[badapple] attach entry point unavailable");
        return;
    }
    // The tweak only needs an object with -view; the home view is the target.
    // Loading a plain UIViewController's view outside a window throws on this
    // OS; the tweak only needs -view, so hand it a container that owns it.
    KGBadAppleHomeController *host = [KGBadAppleHomeController new];
    gBadAppleHostController = host;
    @try {
        [host loadViewIfNeeded];
    } @catch (NSException *exception) {
        CLOG("[badapple] host view load failed: %s", exception.reason.UTF8String ?: "-");
        return;
    }
    if (!host.view) {
        CLOG("[badapple] host view unavailable");
        return;
    }
    CLOG("[badapple] host view class=%s home=%s", class_getName(object_getClass(host.view)),
         class_getName(object_getClass(home)));
    if (!gBadAppleHostView) gBadAppleHostView = home;
    @try {
        // The tweak resolves assets through ROOT_PATH_NS, which points at the
        // jailbreak root; report what it will actually read.
        NSString *assets = [NSString stringWithFormat:@"%@/Documents/bindfs/var/jb/Library/Application Support/BadAppleSB/badapple.bin",
                            NSHomeDirectory()];
        CLOG("[badapple] assets present=%d path=%s",
             (int)[NSFileManager.defaultManager fileExistsAtPath:assets], assets.UTF8String);
        id owner = [KGBadAppleHomeController new];
        gBadAppleOwner = owner;
        ((void (*)(id, SEL, id, id))objc_msgSend)(controller, attach, host, owner);
        gBadAppleAttachedHome = token;
        CLOG("[badapple] trigger gesture attached to home view");
    } @catch (NSException *exception) {
        CLOG("[badapple] attach exception: %s", exception.reason.UTF8String ?: "-");
    }
}

// Playback must stop when the guest app covers the home or the CoverSheet
// appears; the tweak hooks those on the system home controller, which KAGURA
// does not use.
static void KGBadAppleStop(void) {
    id controller = KGBadAppleController();
    SEL stop = sel_registerName("stopPlaybackAnimated:");
    if (!controller || ![controller respondsToSelector:stop]) return;
    @try {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(controller, stop, NO);
        CLOG("[badapple] playback stopped");
    } @catch (NSException *exception) {
        CLOG("[badapple] stop exception: %s", exception.reason.UTF8String ?: "-");
    }
}

__attribute__((constructor)) static void KGBadAppleShimLoad(void) {
    CLOG("[badapple] shim loaded");
    // The home view exists shortly after startup; retry until it does.
    for (int attempt = 0; attempt < 40; attempt++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC * (attempt + 1))),
                       dispatch_get_main_queue(), ^{
            if (!KGBadAppleImageLoaded()) return;
            KGBadAppleInstallAssetPath();
            KGBadAppleAttach();
            KGBadAppleProbeRecognizers();
            if (getenv("KAGURA_BADAPPLE_START")) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ KGBadAppleStartProbe(); });
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ KGBadAppleReparentCanvas(); });
            }
        });
    }
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidEnterBackgroundNotification
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) { KGBadAppleStop(); }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillResignActiveNotification
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) { KGBadAppleStop(); }];
    [[NSNotificationCenter defaultCenter] addObserverForName:@"KGCoverSheetWillPresentNotification"
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) { KGBadAppleStop(); }];
}
