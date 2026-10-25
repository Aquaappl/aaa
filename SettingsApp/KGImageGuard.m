#import "KGImageGuard.h"
#import <UIKit/UIKit.h>
#import <math.h>
#import "fishhook.h"

static void (*gOriginalBeginImageContext)(CGSize, BOOL, CGFloat);

static void KGSafeBeginImageContext(CGSize size, BOOL opaque, CGFloat scale) {
    if (!isfinite(size.width) || !isfinite(size.height) ||
        size.width <= 0.0 || size.height <= 0.0 ||
        size.width > 16384.0 || size.height > 16384.0) {
        size = CGSizeMake(1, 1);
    }
    if (!isfinite(scale) || scale <= 0.0 || scale > 8.0) scale = 1.0;
    gOriginalBeginImageContext(size, opaque, scale);
}

void KGInstallImageContextGuard(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        struct rebinding rebind = {"UIGraphicsBeginImageContextWithOptions",
                                   (void *)KGSafeBeginImageContext,
                                   (void **)&gOriginalBeginImageContext};
        rebind_symbols(&rebind, 1);
    });
}

__attribute__((constructor)) static void KGImageGuardCtor(void) {
    KGInstallImageContextGuard();
}
