#import "KGSwizzle.h"
#import "KGObjCHook.h"
#import <unistd.h>

extern void CLOG(const char *format, ...);

void swizzleAny(Class cls, const char* sel, IMP imp, IMP* out) {
    if (!cls) { CLOG("[swa] no class for %s", sel); return; }
    if (KGReplaceInstanceMethod(cls, sel_registerName(sel), imp, out, NULL)) CLOG("[swa] %s ok", sel);
    else CLOG("[swa] skipped missing/already-installed instance method %s", sel);
}
void swizzleCls(Class cls, const char* sel, IMP imp, IMP* out) {
    if (!cls) { CLOG("[swzc] class missing for %s", sel); return; }
    Method m = class_getClassMethod(cls, sel_registerName(sel));
    if (m) { if (out) *out = method_getImplementation(m); method_setImplementation(m, imp); CLOG("[swzc] %s ok", sel); }
    else CLOG("[swzc] NO method %s", sel);
}
void swizzle(Class cls, const char* sel, IMP imp, IMP* out) {
    { char b[160]; int n = snprintf(b, sizeof(b), "[swz] try %s cls=%p\n", sel, (__bridge void*)cls); write(2, b, n); }
    if (!cls) { CLOG("[swz] class missing for %s", sel); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (m) { if (out) *out = method_getImplementation(m); method_setImplementation(m, imp); CLOG("[swz] %s ok", sel); }
    else CLOG("[swz] NO method %s", sel);
}
