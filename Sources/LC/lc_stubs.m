#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <dlfcn.h>
#include <stdint.h>
#include <mach-o/dyld.h>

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
void DyldHooksInit(bool hideLiveContainer, bool hookDlopen, uint32_t spoofSDKVersion) {}
void NSFMGuestHooksInit(void) {}
void NSURLSCGuestHooksInit(void) {}
void initDead10ccFix(void) {}
void IDFVHookInit(NSUUID* uuid) {}

uint32_t appMainImageIndex = 0;
void* appExecutableHandle = 0;
bool tweakLoaderLoaded = false;
void* dlopen_nolock(const char *path, int mode) { return dlopen(path, mode); }

// Dyld.m equivalents (guest image bookkeeping).
void* getGuestAppHeader(void) { uint32_t n = _dyld_image_count(); return n ? (void*)_dyld_get_image_header(n - 1) : NULL; }
bool performHookDyldApi(const char* functionName, uint32_t adrpOffset, void** origFunction, void* hookFunction) { return false; }
