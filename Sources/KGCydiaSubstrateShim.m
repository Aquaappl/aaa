// Minimal CydiaSubstrate-compatible shim for KAGURA.
//
// Tweak dylibs commonly link the rootful
// /Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate path. KAGURA
// rewrites that dependency to this dylib so every hook goes through the host's
// KGHook* guard/logger and then KGEllekit. Keeping this separate from KGEllekit
// avoids loading a second copy of ElleKit's Swift classes.
#import <objc/runtime.h>
#import <dlfcn.h>

typedef void (*KGHookFunction_t)(void *, void *, void **);
typedef void (*KGHookMessageEx_t)(Class, SEL, void *, void **);
typedef void *(*KGHookFindSymbol_t)(void *, const char *);
typedef void *(*KGHookGetImageByName_t)(const char *);

static KGHookFunction_t hostHookFunction(void) {
    static KGHookFunction_t fn;
    if (!fn) fn = (KGHookFunction_t)dlsym(RTLD_DEFAULT, "KGHookFunction");
    return fn;
}
static KGHookMessageEx_t hostHookMessageEx(void) {
    static KGHookMessageEx_t fn;
    if (!fn) fn = (KGHookMessageEx_t)dlsym(RTLD_DEFAULT, "KGHookMessageEx");
    return fn;
}
static KGHookFindSymbol_t hostFindSymbol(void) {
    static KGHookFindSymbol_t fn;
    if (!fn) fn = (KGHookFindSymbol_t)dlsym(RTLD_DEFAULT, "KGHookFindSymbol");
    return fn;
}
static KGHookGetImageByName_t hostGetImageByName(void) {
    static KGHookGetImageByName_t fn;
    if (!fn) fn = (KGHookGetImageByName_t)dlsym(RTLD_DEFAULT, "KGHookGetImageByName");
    return fn;
}

__attribute__((visibility("default"))) void MSHookFunction(void *symbol, void *hook, void **old) {
    KGHookFunction_t fn = hostHookFunction();
    if (fn) fn(symbol, hook, old);
    else if (old) *old = NULL;
}

__attribute__((visibility("default"))) void MSHookMessageEx(Class klass, SEL selector, void *hook, void **old) {
    KGHookMessageEx_t fn = hostHookMessageEx();
    if (fn) fn(klass, selector, hook, old);
    else if (old) *old = NULL;
}

__attribute__((visibility("default"))) void *MSFindSymbol(void *image, const char *name) {
    KGHookFindSymbol_t fn = hostFindSymbol();
    if (fn) return fn(image, name);
    return name ? dlsym(image ? image : RTLD_DEFAULT, name) : NULL;
}

__attribute__((visibility("default"))) void *MSGetImageByName(const char *path) {
    KGHookGetImageByName_t fn = hostGetImageByName();
    if (fn) return fn(path);
    return path ? dlopen(path, RTLD_NOW) : NULL;
}

__attribute__((visibility("default"))) void MSCloseImage(void *image) {
    (void)image;
}
