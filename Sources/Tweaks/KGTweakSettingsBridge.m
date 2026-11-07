#import "KGTweakSettings.h"
#import <Foundation/Foundation.h>
#include <dlfcn.h>

extern void CLOG(const char *format, ...);

NSString *const KGTweakSettingsBundleIdentifier = @"com.creaturecoding.tweaksettings";

// The staging implementation lives in the kagura-tweaksettings extension. Load
// it on demand: the home setup calls Stage before the tweak host has finished
// loading extensions.
static void *KGTSFunction(const char *name) {
    static void *handle;
    static int tried;
    if (!tried) {
        tried = 1;
        NSString *path = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:
            @"Extensions/kagura-tweaksettings/KAGURATweakSettings.dylib"];
        handle = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) CLOG("[tweaksettings] extension unavailable: %s", dlerror() ?: "-");
    }
    return handle ? dlsym(handle, name) : NULL;
}

void KGTweakSettingsStage(void) {
    void (*fn)(void) = (void (*)(void))KGTSFunction("KGTweakSettingsStage");
    if (fn) fn();
}

void KGTweakSettingsSyncGuestContent(NSString *appPath, NSString *bindfsRoot) {
    void (*fn)(NSString *, NSString *) = (void (*)(NSString *, NSString *))
        KGTSFunction("KGTweakSettingsSyncGuestContent");
    if (fn) fn(appPath, bindfsRoot);
}

void KGTweakSettingsPlaceOnHome(NSString *statePath) {
    void (*fn)(NSString *) = (void (*)(NSString *))KGTSFunction("KGTweakSettingsPlaceOnHome");
    if (fn) fn(statePath);
}
