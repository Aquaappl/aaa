#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <dlfcn.h>
#include <stdint.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

// iOS 19+ disables LiveContainer's dyld lib-validation bypass (see dyld_bypass_validation.m), so
// provide no-op/plain implementations of the entry points LCBootstrap calls.
void init_bypassDyldLibValidation(void) {}
void bypass_seg_count_check(void (^block)(void)) { if (block) block(); }
kern_return_t builtin_vm_protect(vm_map_t target, vm_address_t address, vm_size_t size, boolean_t set_max, vm_prot_t new_prot) {
    return vm_protect(target, address, size, set_max, new_prot);
}

// Guest-side tweak hooks (normally loaded into the guest via TweakLoader.dylib).
void NUDGuestHooksInit(void) {}
void SecItemGuestHooksInit(void) {}
void NSFMGuestHooksInit(void) {}
void NSURLSCGuestHooksInit(void) {}
void initDead10ccFix(void) {}
void IDFVHookInit(NSUUID* uuid) {}
// DyldHooksInit (SDK spoofing) and performHookDyldApi live in SBGuestDyldHooks.m.

uint32_t appMainImageIndex = 0;
void* appExecutableHandle = 0;
bool tweakLoaderLoaded = false;
void* dlopen_nolock(const char *path, int mode) { return dlopen(path, mode); }

// Dyld.m equivalents (guest image bookkeeping).
void* getGuestAppHeader(void) {
    // Find the guest app's own image (the last image is not necessarily it: its dependencies load
    // after it). Prefer an image whose path is inside an .app bundle and is not a framework/dylib.
    uint32_t n = _dyld_image_count();
    for (uint32_t i = n; i-- > 0; ) {
        const char* name = _dyld_get_image_name(i);
        if (!name) continue;
        if (strstr(name, ".app/") && !strstr(name, ".framework/") && !strstr(name, ".dylib")) {
            return (void*)_dyld_get_image_header(i);
        }
    }
    return n ? (void*)_dyld_get_image_header(n - 1) : NULL;
}


// From LiveContainer's NSBundle+FixCydiaSubstrate.m: the built-in initialisers strip the /private
// prefix which crashes some apps, so replicate +[NSBundle mainBundle]'s CFBundle instead.
@implementation NSString (LiveContainer)
- (NSString *)lc_realpath {
    char result[PATH_MAX];
    realpath(self.fileSystemRepresentation, result);
    return [NSString stringWithUTF8String:result];
}
@end
@implementation NSBundle (LiveContainer)
- (instancetype)initWithPathForMainBundle:(NSString *)path {
    CFURLRef url = (__bridge CFURLRef)[NSURL fileURLWithPath:path.lc_realpath];
    id cfBundle = CFBridgingRelease(CFBundleCreate(NULL, url));
    if (!cfBundle) return nil;
    self = [self initWithPath:path];
    object_setIvar(self, class_getInstanceVariable(self.class, "_cfBundle"), cfBundle);
    return self;
}
@end
