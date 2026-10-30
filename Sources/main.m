#define _XOPEN_SOURCE 700
// main.m - KAGURA: launch the REAL SpringBoard as an app (iOS 27 simulator port)
#import <UIKit/UIKit.h>
#import "KGRuntime.h"
#import "KGSharedPreferencesPath.h"
#import "KGSharedPreferenceDomains.h"
#import "KGInstalledTweaks.h"
#import "KGHomeGridPolicy.h"
#import "KGHomeBackgroundPolicy.h"
#import "KGCoverSheetHost.h"
#import <Foundation/Foundation.h>

// SecStaticCode APIs exist on iOS but aren't in the SDK headers
typedef struct OpaqueSecStaticCodeRef *SecStaticCodeRefI;
extern OSStatus SecStaticCodeCreateWithPath(CFURLRef path, uint32_t flags, SecStaticCodeRefI *ref);
extern OSStatus SecCodeCheckValidity(SecStaticCodeRefI code, uint32_t flags, void *requirement);
extern OSStatus SecCodeCopySigningInformation(SecStaticCodeRefI code, uint32_t flags, CFDictionaryRef *info);
extern CFStringRef SecCopyErrorMessageString(OSStatus status, void *unused);
#define KG_SEC_VALIDATION_FLAGS 0u
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdarg.h>
#include <signal.h>
#include <pthread.h>
#include <ucontext.h>
#include <setjmp.h>
#include <mach/mach.h>
#include <execinfo.h>
#include <fcntl.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <libkern/OSCacheControl.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <spawn.h>
#import <os/log.h>
#include "fishhook.c"

extern char **environ;
char g_last_tweak_name[128] = {0};
#import "GuestHost.h"
#import "KGStatusBar.h"
#import "KGHomeCatalogUI.h"
#import "KGBootloader.h"
#import "KGEnvironmentStore.h"
#import "KGIPAInstaller.h"
#import "KGTendiesImporter.h"
#import "KGPosterRenderer.h"

/// Store entries that are real descriptor directories (skips .DS_Store and any
/// stray files left by file managers).
static NSArray<NSString *> *KGTendiesValidDescriptorNames(NSURL *store) {
    NSArray *entries = [NSFileManager.defaultManager contentsOfDirectoryAtURL:store
        includingPropertiesForKeys:@[NSURLIsDirectoryKey] options:0 error:nil];
    NSMutableArray *names = [NSMutableArray array];
    for (NSURL *entry in entries) {
        NSNumber *isDir = nil;
        if (![entry getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil] || !isDir.boolValue) continue;
        if ([entry.lastPathComponent hasPrefix:@"."]) continue;
        [names addObject:entry.lastPathComponent];
    }
    return names;
}
#import "KGTweakPolicy.h"
#import "KGObjCHook.h"
#import "KGHostPaths.h"
#import <notify.h>
#import "KGTweakSettings.h"
#import "KGImagePaths.h"
#import "KGNativeIconInput.h"
#import "KGLocalRepo.h"
#import "KAGURA-Swift.h"
#import "KGLinuxRuntime.h"
#import "KGExecBridge.h"
#import "KGAPTPayload.h"
#import "KGCSigner.h"
#import "KGElfPackager.h"
#import <CommonCrypto/CommonDigest.h>

typedef int (*SBSystemAppMain_t)(int, char**, char**);

// ---------- LiveProcess extension (Phase 2) ----------
// NSExtension private API used to spawn the separate-process guest. Declared locally so this file
// does not pull in the guest-runtime headers (whose SecTask declarations would clash).
@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
- (void)setRequestCancellationBlock:(void (^)(NSUUID *uuid, NSError *error))callback;
- (void)setRequestInterruptionBlock:(void (^)(NSUUID *uuid))callback;
@property (nonatomic, strong, readwrite) NSArray *preferredLanguages;
@end
static NSString *const kKGLiveProcessExtensionIdentifier = @"jp.amania.kagura.LiveProcess";


// last-resort: survive deliberate traps (bs_set_crash_log_message + brk) inside SB init
static sigjmp_buf g_trap;
static volatile int g_in_sb = 0;
static void trap_handler(int sig, siginfo_t* info, void* uap) {
    // skip the deliberate `brk` (advance PC by 4) so the fatal does not abort SB init
    ucontext_t* uc = (ucontext_t*)uap;
    if (uc) { uc->uc_mcontext->__ss.__pc += 4; }
}

static void WW(const char* msg) {
    size_t n = strlen(msg);
    write(2, msg, n);
    static int fd = -1;
    if (fd < 0) {
        char p[512]; const char* t = getenv("TMPDIR"); if (!t) t = "/tmp";
        snprintf(p, sizeof(p), "%s/kagura.log", t);
        fd = open(p, O_WRONLY|O_CREAT|O_APPEND, 0644);
    }
    if (fd >= 0) write(fd, msg, n);
}
static void sbh_log_main_pc(void);
static BOOL sbh_guest_backend_is_apex(void);
static void sbh_apply_debug_state(void);
static int g_hook_count;
static double g_t0 = 0;
static const char* g_cs_lo;
static const char* g_cs_hi;

__attribute__((constructor)) static void sbh_cstr_range(void) {
    Dl_info di; memset(&di, 0, sizeof(di));
    if (!dladdr((const void*)&sbh_cstr_range, &di) || !di.dli_fbase) return;
    const struct mach_header_64* mh = (const struct mach_header_64*)di.dli_fbase;
    const uint8_t* p = (const uint8_t*)(mh + 1);
    uint64_t textva = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command* lc = (const struct load_command*)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* sc = (const struct segment_command_64*)lc;
            if (!strcmp(sc->segname, "__TEXT")) textva = sc->vmaddr;
        }
        p += lc->cmdsize;
    }
    p = (const uint8_t*)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command* lc = (const struct load_command*)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* sc = (const struct segment_command_64*)lc;
            const struct section_64* sec = (const struct section_64*)(sc + 1);
            for (uint32_t j = 0; j < sc->nsects; j++, sec++) {
                if (!strcmp(sec->sectname, "__cstring")) {
                    g_cs_lo = (const char*)(uintptr_t)((uintptr_t)di.dli_fbase + (sec->addr - textva));
                    g_cs_hi = g_cs_lo + sec->size;
                }
            }
        }
        p += lc->cmdsize;
    }
}

// Probe logger: CLOG + os_log so the line reaches idevicesyslog even for a launched app.
static void PLOG(const char* fmt, ...) {
    char line[768];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0 || n >= (int)sizeof(line)) line[sizeof(line)-1] = 0;
    // The virtual child shares the host's process-wide fd table. While a guest PTY is
    // active, stderr is redirected to the terminal, so keep host diagnostics off that
    // stream (they are still appended to kagura.log below).
    if (KGExecBridgePTYActive() == 0) {
        write(2, line, strlen(line)); write(2, "\n", 1);
    }
    os_log(OS_LOG_DEFAULT, "[probe-log] %{public}s", line);
}

// SecStaticCode validation with explicit requirement (APIs not in iOS SDK headers)
extern OSStatus SecRequirementCreateWithString(CFStringRef text, uint32_t flags, void **reqOut);
static void KGVerifyFileOnDevice(NSString *path, NSString *tag) {
    NSURL *url = [NSURL fileURLWithPath:path];
    SecStaticCodeRefI code = NULL;
    OSStatus st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, KG_SEC_VALIDATION_FLAGS, &code);
    PLOG("verify[%s]: create=%d", tag.UTF8String, (int)st);
    if (st != errSecSuccess) return;
    void *req = NULL;
    OSStatus rst = SecRequirementCreateWithString((__bridge CFStringRef)@"anchor apple generic",
                                                 KG_SEC_VALIDATION_FLAGS, &req);
    PLOG("verify[%s]: reqCreate=%d", tag.UTF8String, (int)rst);
    if (rst == errSecSuccess) {
        extern OSStatus KGSecCodeCheckValidity(SecStaticCodeRefI code, uint32_t flags, void *requirement);
    }
    OSStatus vst = ((OSStatus (*)(SecStaticCodeRefI, uint32_t, void *))SecCodeCheckValidity)(code, KG_SEC_VALIDATION_FLAGS, req);
    if (vst != errSecSuccess) {
        NSString *msg = CFBridgingRelease(SecCopyErrorMessageString(vst, NULL));
        PLOG("verify[%s]: validity=%d msg=%s", tag.UTF8String, (int)vst, msg.UTF8String ?: "-");
    } else {
        PLOG("verify[%s]: validity=OK", tag.UTF8String);
    }
    CFDictionaryRef info = NULL;
    OSStatus ist = SecCodeCopySigningInformation(code, 1u /*kSecCSSigningInformation*/, &info);
    if (ist == errSecSuccess && info) {
        NSDictionary *idict = CFBridgingRelease(info);
        PLOG("verify[%s]: info keys=%s", tag.UTF8String,
             [idict.allKeys componentsJoinedByString:@", "].UTF8String);
    }
    CFRelease(code);
}

static void CLOG(const char* fmt, ...) {    char line[768];
    uintptr_t fp = (uintptr_t)fmt;
    if (fmt && g_cs_lo && (const char*)fp >= g_cs_lo && (const char*)fp < g_cs_hi) {
        va_list ap; va_start(ap, fmt);
        int n = vsnprintf(line, sizeof(line), fmt, ap);
        va_end(ap);
        if (n < 0 || n >= (int)sizeof(line)) line[sizeof(line)-1] = 0;
    } else {
        snprintf(line, sizeof(line), "fmt=%p", (void*)fmt);
    }
    // Diagnostics belong in kagura.log, not in a guest's stdout/stderr: Sileo
    // parses apt output and the terminal shows command output. Stderr mirroring
    // is opt-in only.
    if (getenv("KAGURA_LOG_STDERR") && KGExecBridgePTYActive() == 0) {
        write(2, line, strlen(line)); write(2, "\n", 1);
    }
    static int fd = -1;
    if (fd < 0) {
        char p[512]; const char* t = getenv("TMPDIR"); if (!t) t = "/tmp";
        snprintf(p, sizeof(p), "%s/kagura.log", t);
        fd = open(p, O_WRONLY|O_CREAT|O_APPEND, 0644);
    }
    if (fd >= 0) { write(fd, line, strlen(line)); write(fd, "\n", 1); }
}
static void LOG(NSString* fmt, ...) {
    /* pure C: safe to call very early and from odd contexts (no NSString formatting, no NSLog) */
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    /* avoid objc_msgSend entirely: read the C string out of __CFConstantString
       { isa, flags, char *ptr, NSUInteger length } -- all call sites pass @"literal" */
    const char* cfmt = "";
    if (fmt) {
        const uintptr_t* w = (const uintptr_t*)(__bridge const void*)fmt;
        cfmt = w && w[2] ? (const char*)w[2] : "";
    }
    vsnprintf(buf, sizeof(buf), cfmt ? cfmt : "", ap);
    va_end(ap);
    write(2, "[KAGURA] ", 9); write(2, buf, strlen(buf)); write(2, "\n", 1);
    static int fd = -1;
    if (fd < 0) {
        char p[512];
        const char* tmp = getenv("TMPDIR"); if (!tmp) tmp = "/tmp";
        snprintf(p, sizeof(p), "%s/kagura.log", tmp);
        fd = open(p, O_WRONLY|O_CREAT|O_APPEND, 0644);
    }
    if (fd >= 0) { write(fd, buf, strlen(buf)); write(fd, "\n", 1); }
}

// ---------- ignore NSAssert ----------
@interface IgnoredAssertionHandler : NSAssertionHandler @end
@implementation IgnoredAssertionHandler
// Truly do nothing: any formatting/logging here runs while an assertion is being raised
// during startup and was itself crashing in objc_storeStrong.
- (void)handleFailureInFunction:(NSString*)fn file:(NSString*)f lineNumber:(NSInteger)l description:(NSString*)fmt, ... { }
- (void)handleFailureInMethod:(SEL)s object:(id)o file:(NSString*)f lineNumber:(NSInteger)l description:(NSString*)fmt, ... { }
@end
static void installIgnoredAssertions(void) {
    [NSThread currentThread].threadDictionary[NSAssertionHandlerKey] = [IgnoredAssertionHandler new];
}

// ---------- SpringBoardTS-style stubs ----------
static IMP o_shell_init, o_sb_bulletin, o_sb_backlight, o_alert_stop, o_sleep_reg, o_defer_set, o_poster_fetch, o_touch_connect, o_sb_sceneconfig;
static id  h_shell_init(id s, SEL c, id cfg) {
    if (!KGRGetenv("KAGURA_SHELLNIL") && o_shell_init) {
        id r = ((id(*)(id,SEL,id))o_shell_init)(s, c, cfg);
        CLOG("[stub] BKSSystemShellService initWithConfigurator (real) -> %p", r);
        return r;
    }
    CLOG("[stub] BKSSystemShellService initWithConfigurator (nil)");
    return nil;
}
static void h_sb_bulletin(id s, SEL c) { CLOG("[stub] SpringBoard _startBulletinBoardServer"); }
static void h_sb_backlight(id s, SEL c) { CLOG("[stub] SpringBoard _prepareBacklightServices"); }
static void h_alert_stop(id s, SEL c) { }
static void h_sleep_reg(id s, SEL c, id q, id d) { }
static void h_defer_set(id s, SEL c, id d) { }
static id  h_poster_fetch(id s, SEL c, id w) { return nil; }
static IMP o_poster_updateCfg, o_poster_wallCfg, o_poster_wallCfg2;
static id  h_poster_updateCfg(id s, SEL c, id cfg) { CLOG("[stub] PBUIPosterViewController updateConfiguration: ignored"); return nil; }
static id  h_poster_wallCfg(id s, SEL c, id cfg, id anim) { CLOG("[stub] PBUIPoster* updateConfiguration: ignored"); return nil; }
static void h_touch_connect(id s, SEL c) { }

// SpringBoard's own workspace creations that require publishing a mach service we
// cannot own in-app (no publish entitlement) -> skip them entirely.
static IMP o_ai_ws;
static id h_ai_ws(id s, SEL c) {
    if (KGRGetenv("KAGURA_AIREAL") && o_ai_ws) {
        CLOG("[ai] calling real _createAssistantIslandWorkspace");
        id r = ((id(*)(id,SEL))o_ai_ws)(s,c);
        CLOG("[ai] real -> %p", r);
        return r;
    }
    CLOG("[stub] SpringBoard _createAssistantIslandWorkspace -> nil");
    return nil;
}

// SB's window-scene delegate builds a backlight/display-link stack that asserts unless the
// process owns a real CADisplay. Returning the *receiver* keeps the object non-nil (so the
// downstream nil-checks pass) while skipping the initialisation that requires a real display.
static id h_displink_init(id s, SEL c, id display, id backlight) { CLOG("[stub] SBDisplayLinkController initWithCADisplay:backlight: -> self"); return s; }
static id h_lifttowake_init(id s, SEL c, id bc) { CLOG("[stub] SBLiftToWakeController initWithBacklightController: -> self"); return s; }

// BacklightServicesHost singleton asserts when SB touches it before it was initialised
// (it expects to be the backlight host of the device). Hand back a plain allocated instance.
static id h_blsh_shared(id s, SEL c) { CLOG("[stub] +[BLSHService sharedService] -> alloc"); return [s alloc]; }

// Does SB's presentation-binder indirect-access machinery receive our app window scene?
static IMP o_mgr_didconnect;
static void h_mgr_didconnect(id s, SEL c, id ws) {
    NSString* b = @"(n/a)";
    if ([ws isKindOfClass:[UIWindowScene class]]) {
        UIWindowScene* w = (UIWindowScene*)ws;
        b = [NSString stringWithFormat:@"coord=%p statusBar=%p", NSStringFromCGRect(w.coordinateSpace.bounds), NSStringFromCGRect(w.statusBarManager.statusBarFrame)];
        CLOG("[mgr] windowSceneDidConnect: %p %p", ws, b);
    } else {
        CLOG("[mgr] windowSceneDidConnect: %p", ws);
    }
    if (o_mgr_didconnect) ((void(*)(id,SEL,id))o_mgr_didconnect)(s,c,ws);
    CLOG("[mgr] after connect ws=%p", ws);
}
static IMP o_mgr_binderForScene;
static id h_mgr_binderForScene(id s, SEL c, id scene) {
    id r = o_mgr_binderForScene ? ((id(*)(id,SEL,id))o_mgr_binderForScene)(s,c,scene) : nil;
    CLOG("[mgr] currentPresentationBinderForScene:%p -> %p", scene, r);
    return r;
}

// geometry of the window scene SB creates for the presentation binder
static IMP o_pb_create;
static id h_pb_create(id s, SEL c, id scene, id role) {
    id ws = o_pb_create ? ((id(*)(id,SEL,id,id))o_pb_create)(s,c,scene,role) : nil;
    NSString* b = @"(n/a)";
    if ([ws isKindOfClass:[UIWindowScene class]]) b = NSStringFromCGRect(((UIWindowScene*)ws).coordinateSpace.bounds);
    CLOG("[pb] createBinderWindowScene scene=%p role=%p -> ws=%p bounds=%p", scene, role, ws, b);
    return ws;
}
static IMP o_pb_wsForScene;
static id h_pb_wsForScene(id s, SEL c, id scene) {
    id r = o_pb_wsForScene ? ((id(*)(id,SEL,id))o_pb_wsForScene)(s,c,scene) : nil;
    NSString* b = @"(n/a)";
    if ([r isKindOfClass:[UIWindowScene class]]) b = NSStringFromCGRect(((UIWindowScene*)r).coordinateSpace.bounds);
    CLOG("[pb] binderWindowSceneForScene:%p -> %p bounds=%p", scene, r, b);
    return r;
}

// diagnostic: what geometry does SB see when it configures its display scene?
static IMP o_display_configure;
static void h_display_configure(id s, SEL c, id wsc, id ctx) {
    CLOG("[disp] BEFORE screen=%p windows=%lu", NSStringFromCGRect([[UIScreen mainScreen] bounds]), (unsigned long)[[UIApplication sharedApplication] windows].count);
    if (o_display_configure) ((void(*)(id,SEL,id,id))o_display_configure)(s,c,wsc,ctx);
    CGRect cb = CGRectZero;
    if ([wsc isKindOfClass:[UIWindowScene class]]) cb = ((UIWindowScene*)wsc).coordinateSpace.bounds;
    CLOG("[disp] AFTER  wsc=%p coordSpace=%p windows=%lu", wsc, NSStringFromCGRect(cb), (unsigned long)[[UIApplication sharedApplication] windows].count);
}

// Global: any attempt to publish our own mach service (BSServiceConnectionListener)
// cannot succeed in-app (no publish entitlement / namespace owned by the real daemon).
// Returning nil is safe: callers only store/activate/invalidate the listener, and
// messaging nil is a no-op.
static IMP o_listenerWithConfig;
static id h_listenerWithConfig(id s, SEL c, id cfg) {
    if (!KGRGetenv("KAGURA_LISTEN_RAW")) { return nil; }  // default: suppress (keeps scene path alive)
    @try {
        return o_listenerWithConfig ? ((id(*)(id,SEL,id))o_listenerWithConfig)(s,c,cfg) : nil;
    } @catch (NSException* e) {
        CLOG("[listen] suppressed exception: %p", e.reason);
        return nil;
    } @catch (...) {
        CLOG("[listen] suppressed unknown exception");
        return nil;
    }
}
static id h_listenerWithMgr(id s, SEL c, id mgr, id cfg, id h) { CLOG("[stub] +[BSServiceConnectionListener _listenerWithManager:...] -> nil"); return nil; }

// scene config: 2nd app-role scene -> KGLCSceneDelegate
// scene config: app-role scene -> KGLCSceneDelegate (declared below)
static id h_sb_sceneconfig(id s, SEL c, id app, id session, id opts) {
    NSString* role = nil;
    if ([session respondsToSelector:sel_registerName("role")]) role = ((id(*)(id,SEL))objc_msgSend)(session, sel_registerName("role"));
    NSString* pid = nil;
    if ([session respondsToSelector:sel_registerName("persistentIdentifier")]) pid = ((id(*)(id,SEL))objc_msgSend)(session, sel_registerName("persistentIdentifier"));
    id cfgName = nil;
    if ([session respondsToSelector:sel_registerName("configurationName")]) cfgName = ((id(*)(id,SEL))objc_msgSend)(session, sel_registerName("configurationName"));
    CLOG("[hook] session role=%p pid=%p name=%p class=%p", role, pid, cfgName, NSStringFromClass([session class]));
    for (NSString* sn in @[@"sceneManagerForSession:", @"_sceneManagerForSession:", @"sceneManagerForSession"]) {
        SEL sl = NSSelectorFromString(sn);
        if ([s respondsToSelector:sl]) {
            id mgr = ((id(*)(id,SEL,id))objc_msgSend)(s, sl, session);
            CLOG("[hook]   %p -> %p", sn, mgr);
        } else CLOG("[hook]   %p : NO", sn);
    }
    // SB's -application:configurationForConnectingSceneSession:options: asserts
    // ("a session we don't know about") and then executes brk #0 for any session whose
    // persistent identifier is not one SB itself created. Hand those a harmless config so
    // SB's own scenes (SB-main / SB-systemAperture*) still run the real SpringBoard path.
    BOOL known = [pid isEqualToString:@"SB-main"]
              || [pid isEqualToString:@"SB-systemAperture"]
              || [pid isEqualToString:@"SB-systemApertureCurtain"];
    if (!known) {
        UISceneConfiguration* c2 = [[UISceneConfiguration alloc] initWithName:@"KAGURA Scene"
                                                                  sessionRole:role ?: @"UIWindowSceneSessionRoleApplication"];
        c2.delegateClass = NSClassFromString(@"KGLCSceneDelegate");
        CLOG("[hook] UNKNOWN session pid=%p role=%p -> safe config (KGLCSceneDelegate)", pid, role);
        return c2;
    }
    id cfg = nil;
    if (KGRGetenv("KAGURA_HIJACK") && [role isEqualToString:@"UIWindowSceneSessionRoleApplication"]) {
        UISceneConfiguration* c2 = [[UISceneConfiguration alloc] initWithName:@"KAGURA Scene" sessionRole:role];
        c2.delegateClass = NSClassFromString(@"KGLCSceneDelegate");
        CLOG("[hook] role=%p -> OUR KGLCSceneDelegate", role);
        return c2;
    }
    cfg = o_sb_sceneconfig ? ((id(*)(id,SEL,id,id,id))o_sb_sceneconfig)(s,c,app,session,opts) : nil;
    CLOG("[hook] SpringBoard configurationForConnectingSceneSession role=%p -> %p (delegate=%p)", role, cfg,
        cfg ? ((id(*)(id,SEL))objc_msgSend)(cfg, sel_registerName("delegateClass")) : nil);
    return cfg;
}


// brute-force method finder: scans class + metaclass + categories via method lists
static Method findMethodAnywhere(Class cls, const char* selname) {
    SEL sel = sel_registerName(selname);
    for (Class c = cls; c; c = class_getSuperclass(c)) {
        Method m = class_getInstanceMethod(c, sel);
        if (m) return m;
        unsigned int n = 0; Method* ml = class_copyMethodList(c, &n);
        for (unsigned int i = 0; i < n; i++) if (method_getName(ml[i]) == sel) { Method r = ml[i]; free(ml); return r; }
        if (ml) free(ml);
        Class mc = object_getClass(c);
        ml = class_copyMethodList(mc, &n);
        for (unsigned int i = 0; i < n; i++) if (method_getName(ml[i]) == sel) { Method r = ml[i]; free(ml); return r; }
        if (ml) free(ml);
    }
    return NULL;
}
static void swizzleAny(Class cls, const char* sel, IMP imp, IMP* out) {
    if (!cls) { CLOG("[swa] no class for %s", sel); return; }
    if (KGReplaceInstanceMethod(cls, sel_registerName(sel), imp, out, NULL)) CLOG("[swa] %s ok", sel);
    else CLOG("[swa] skipped missing/already-installed instance method %s", sel);
}
static void sbh_dump_methods(Class cls, const char* label) {
    if (!cls) { CLOG("[dm] %s NULL", label); return; }
    CLOG("[dm] %s = %p", label, (__bridge void*)cls);
    unsigned int n = 0;
    Method* ml = class_copyMethodList(cls, &n);
    for (unsigned int i = 0; i < n; i++) CLOG("[dm]   -%s", sel_getName(method_getName(ml[i])));
    if (ml) free(ml);
    Class mc = object_getClass(cls);
    ml = class_copyMethodList(mc, &n);
    for (unsigned int i = 0; i < n; i++) CLOG("[dm]   +%s", sel_getName(method_getName(ml[i])));
    if (ml) free(ml);
}
static void swizzleCls(Class cls, const char* sel, IMP imp, IMP* out) {
    if (!cls) { CLOG("[swzc] class missing for %s", sel); return; }
    Method m = class_getClassMethod(cls, sel_registerName(sel));
    if (m) { if (out) *out = method_getImplementation(m); method_setImplementation(m, imp); CLOG("[swzc] %s ok", sel); }
    else CLOG("[swzc] NO method %s", sel);
}
static void swizzle(Class cls, const char* sel, IMP imp, IMP* out) {
    { char b[160]; int n = snprintf(b, sizeof(b), "[swz] try %s cls=%p\n", sel, (__bridge void*)cls); write(2, b, n); }
    if (!cls) { CLOG("[swz] class missing for %s", sel); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (m) { if (out) *out = method_getImplementation(m); method_setImplementation(m, imp); CLOG("[swz] %s ok", sel); }
    else CLOG("[swz] NO method %s", sel);
}

// CoverSheet (lock screen) computes a NaN frame in -[CSProminentUISpacerViewController
// _updatePreferredContentSize] when built from -[SBCoverSheetPresentationManager
// loadViewsIfNeeded] before the sheet has any geometry (real device builds it later).
static void h_cs_loadviews(id s, SEL c) { CLOG("[stub] SBCoverSheetPresentationManager loadViewsIfNeeded (skipped)"); }
// Global NaN guard. SB's icon/folder layout divides by a container that is still zero-sized
// while the Home Screen is being built inside our host scene, producing NaN frames. Rather than
// hunting every producer, refuse to apply a non-finite geometry to a view/layer (it would throw
// CALayerInvalidGeometry and abort the whole process otherwise).
static BOOL finite_rect(CGRect r) {
    return isfinite(r.origin.x) && isfinite(r.origin.y) && isfinite(r.size.width) && isfinite(r.size.height);
}
static BOOL finite_point(CGPoint p) { return isfinite(p.x) && isfinite(p.y); }
static IMP o_uv_setFrame, o_uv_setCenter, o_cl_setPosition, o_cl_setFrame, o_uv_setBounds, o_cl_setBounds;
static void h_uv_setFrame(id s, SEL c, CGRect r) {
    if (!finite_rect(r)) { CLOG("[nan] drop -[UIView setFrame:%p] on %p", NSStringFromCGRect(r), [s class]); return; }
    ((void(*)(id,SEL,CGRect))o_uv_setFrame)(s,c,r);
}
static void h_uv_setCenter(id s, SEL c, CGPoint p) {
    if (!finite_point(p)) { CLOG("[nan] drop -[UIView setCenter:%p] on %p", NSStringFromCGPoint(p), [s class]); return; }
    ((void(*)(id,SEL,CGPoint))o_uv_setCenter)(s,c,p);
}
static void h_cl_setPosition(id s, SEL c, CGPoint p) {
    if (!finite_point(p)) { return; }
    ((void(*)(id,SEL,CGPoint))o_cl_setPosition)(s,c,p);
}
static void h_cl_setFrame(id s, SEL c, CGRect r) {
    if (!finite_rect(r)) { return; }
    ((void(*)(id,SEL,CGRect))o_cl_setFrame)(s,c,r);
}
static void h_uv_setBounds(id s, SEL c, CGRect r) {
    if (!finite_rect(r)) { CLOG("[nan] drop -[UIView setBounds:%p] on %p", NSStringFromCGRect(r), [s class]); return; }
    ((void(*)(id,SEL,CGRect))o_uv_setBounds)(s,c,r);
}
static void h_cl_setBounds(id s, SEL c, CGRect r) {
    if (!finite_rect(r)) { return; }
    ((void(*)(id,SEL,CGRect))o_cl_setBounds)(s,c,r);
}

// -[__NSSetM addObject:] throws when SB hands it a nil element while assembling the Home Screen
// display-layout element (a sub-element it could not create in a hosted app). Ignore the nil.
static IMP o_setm_add, o_cfset_add;
static void h_setm_add(id s, SEL c, id o) {
    if (!o) { CLOG("[nilguard] drop addObject:nil on %p", [s class]); return; }
    ((void(*)(id,SEL,id))o_setm_add)(s,c,o);
}
static void h_cfset_add(id s, SEL c, id o) {
    if (!o) { CLOG("[nilguard] drop (CFSet) addObject:nil on %p", [s class]); return; }
    ((void(*)(id,SEL,id))o_cfset_add)(s,c,o);
}


// dump the entitlements actually granted to this process
typedef struct __SecTask* SecTaskRef;
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef* error);
static void dump_entitlements(void) {
    SecTaskRef t = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!t) { CLOG("[ent] no task"); return; }
    NSArray* keys = @[@"platform-application", @"com.apple.private.security.no-sandbox",
                      @"com.apple.private.security.storage.AppDataContainers",
                      @"com.apple.backboard.client", @"com.apple.springboard-ui.client",
                      @"com.apple.frontboard.launchapplications",
                      @"com.apple.runningboard.assertions.frontboard",
                      @"com.apple.security.exception.mach-register.global-name",
                      @"com.apple.security.exception.mach-lookup.global-name",
                      @"get-task-allow", @"task_for_pid-allow",
                      @"com.apple.private.security.container-manager"];
    int have = 0;
    for (NSString* k in keys) {
        CFTypeRef v = SecTaskCopyValueForEntitlement(t, (__bridge CFStringRef)k, NULL);
        if (v) { have++; CLOG("[ent] HAVE %p = %p", k, v); CFRelease(v); }
        else CLOG("[ent] MISS %p", k);
    }
    CLOG("[ent] present %d / %lu", have, (unsigned long)keys.count);
}
static void capture_layer_to(CALayer* l, NSString* fname) {
    if (!l) { CLOG("[cap] nil layer for %p", fname); return; }
    CGSize sz = l.bounds.size;
    if (sz.width < 1 || sz.height < 1) { CLOG("[cap] bad size %p for %p", NSStringFromCGSize(sz), fname); return; }
    UIGraphicsBeginImageContextWithOptions(sz, NO, 1.0);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (ctx) [l renderInContext:ctx];
    UIImage* img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData* png = img ? UIImagePNGRepresentation(img) : nil;
    NSString* p = [NSTemporaryDirectory() stringByAppendingPathComponent:fname];
    BOOL ok = [png writeToFile:p atomically:YES];
    CLOG("[cap] wrote %p ok=%d bytes=%lu", p, ok, (unsigned long)png.length);
}
static void capture_window_layer(UIWindow* w) {
    CALayer* l = w.layer;
    CGSize sz = l.bounds.size;
    if (sz.width < 1 || sz.height < 1) { CLOG("[cap] bad size %p", NSStringFromCGSize(sz)); return; }
    UIGraphicsBeginImageContextWithOptions(sz, NO, 1.0);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (ctx) { [l renderInContext:ctx]; }
    UIImage* img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData* png = img ? UIImagePNGRepresentation(img) : nil;
    NSString* p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"sbcap.png"];
    BOOL ok = [png writeToFile:p atomically:YES];
    CLOG("[cap] wrote %p ok=%d bytes=%lu sublayers=%lu", p, ok, (unsigned long)png.length, (unsigned long)l.sublayers.count);
}

static void dump_windows(void) {
    UIApplication* app = [UIApplication sharedApplication];
    CLOG("[win] scenes=%lu windows=%lu", (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count);
    for (UIWindow* w in app.windows) {
        CLOG("[win]  win lvl=%.1f frame=%p hidden=%d cls=%p rootVC=%p", w.windowLevel, NSStringFromCGRect(w.frame), w.hidden, [w class], [w rootViewController]);
    }
    for (UIScene* s in app.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene* ws = (UIWindowScene*)s;
        CLOG("[win] scene %p coord=%p windows=%lu key=%d", [ws.session persistentIdentifier], NSStringFromCGRect(ws.coordinateSpace.bounds), (unsigned long)ws.windows.count, ws.keyWindow != nil);
        for (UIWindow* w in ws.windows) {
            CLOG("[win]   scWin lvl=%.1f frame=%p cls=%p rootVC=%p", w.windowLevel, NSStringFromCGRect(w.frame), [w class], [w rootViewController]);
        }
    }
}

// ---------- scene / window timeline ----------
static UIWindow* g_homeWin = nil;
static UIWindow* g_ownWin = nil;
static UIWindow* g_anyWin = nil;
static IMP o_connectScene, o_sceneDisconnect, o_sceneInvalidate, o_winKey, o_winSetHidden;
static id h_connectScene(id s, SEL c, id fbs, id ctx) {
    CLOG("[tl] _connectUISceneFromFBSScene fbsscene=%p ctx=%p", fbs, ctx);
    id r = o_connectScene ? ((id(*)(id,SEL,id,id))o_connectScene)(s,c,fbs,ctx) : nil;
    CLOG("[tl]   -> scene=%p", r);
    return r;
}
static void h_sceneDisconnect(id s, SEL c, id scene) {
    CLOG("[tl] sceneDidDisconnect: %p", scene);
    if (o_sceneDisconnect) ((void(*)(id,SEL,id))o_sceneDisconnect)(s,c,scene);
    CLOG("[tl]   didDisconnect done");
}
static IMP o_setAct, o_sceneDidAct;
static void h_setAct(id s, SEL c, long st) {
    CLOG("[st] _setActivationState:%ld on %p", st, s);
    if (o_setAct) ((void(*)(id,SEL,long))o_setAct)(s,c,st);
}
static void h_sceneDidAct(id s, SEL c, BOOL act) {
    CLOG("[st] _sceneDidActivate:%d on %p", act, s);
    if (o_sceneDidAct) ((void(*)(id,SEL,BOOL))o_sceneDidAct)(s,c,act);
}
static void h_sceneInvalidate(id s, SEL c) {
    CLOG("[tl] UIScene _invalidate: %p", s);
    if (o_sceneInvalidate) ((void(*)(id,SEL))o_sceneInvalidate)(s,c);
}
static void h_winKey(id s, SEL c) {
    CLOG("[tl] UIWindow makeKeyAndVisible: %p frame=%p level=%.1f hidden=%d", s, NSStringFromCGRect(((UIWindow*)s).frame), ((UIWindow*)s).windowLevel, ((UIWindow*)s).hidden);
    if (strstr(class_getName([s class]), "HomeScreen") && !g_homeWin) { g_homeWin = s; CLOG("[tl] captured HomeScreen window %p", s); }
    if (o_winKey) ((void(*)(id,SEL))o_winKey)(s,c);
    UIWindow *key = UIApplication.sharedApplication.keyWindow;
    CLOG("[tl] after makeKey key=%p cls=%s", key, key ? class_getName(key.class) : "nil");
}
static void h_winSetHidden(id s, SEL c, BOOL h) {
    CLOG("[tl] UIWindow setHidden:%d on %p frame=%p level=%.1f cls=%s", h, s, NSStringFromCGRect(((UIWindow*)s).frame), ((UIWindow*)s).windowLevel, class_getName([s class]));
    if (!h && !g_anyWin) {
        UIWindow* w = (UIWindow*)s;
        CGRect f = w.frame;
        if (f.size.width > 100 && f.size.height > 100) { g_anyWin = w; CLOG("[anywin] first visible full-screen window: %p cls=%s", w, class_getName([w class])); }
    }
    if (o_winSetHidden) ((void(*)(id,SEL,BOOL))o_winSetHidden)(s,c,h);
}

// sample UIApplication state from a dedicated pthread (the main thread is busy inside SB init,
// so main-queue timers never fire; a plain pthread is guaranteed to run)
void dump_threads_pc(void);
static void sbh_dump_images(void);

static void* sbh_watcher_thread(void* arg) {
    (void)arg;
    for (int i = 0; i < 40; i++) {
        usleep(1000 * 1000);
        @autoreleasepool {
            if (g_hook_count) sbh_apply_debug_state();   // arm HW breakpoints on NEW threads too
            if (KGRGetenv("KAGURA_IMG")) sbh_dump_images();
            {
                UIApplication* a = [UIApplication sharedApplication];
                CLOG("[st] t=%d state=%ld scenes=%lu windows=%lu own=%p home=%p",
                     i, (long)a.applicationState,
                     (unsigned long)a.connectedScenes.count,
                     (unsigned long)a.windows.count, g_ownWin, g_homeWin);
            }
            if (i == 6 || i == 9) { dump_threads_pc(); }
            if (KGRGetenv("KAGURA_FORCE") && (i == 4 || i == 8)) {
                UIApplication* app = [UIApplication sharedApplication];
                CLOG("[force] t=%d state=%ld scenes=%lu windows=%lu", i, (long)app.applicationState, (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count);
                SEL s1 = NSSelectorFromString(@"_compellApplicationLaunchToCompleteUnconditionally");
                if ([app respondsToSelector:s1]) { CLOG("[force] compell..."); @try { ((void(*)(id,SEL))objc_msgSend)(app, s1); } @catch (NSException* e) { CLOG("[force] compell threw %p", e.reason); } }
                SEL s2 = NSSelectorFromString(@"_initiateLaunchActionsBackgrounded:firstActivation:");
                if ([app respondsToSelector:s2]) { CLOG("[force] initiateLaunchActions"); @try { ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(app, s2, NO, YES); } @catch (NSException* e) { CLOG("[force] initiate threw %p", e.reason); } }
                CLOG("[force] after: state=%ld scenes=%lu windows=%lu", (long)app.applicationState, (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count);
            }
            if (KGRGetenv("KAGURA_DUMP")) { dump_windows(); }
            if (g_ownWin) {
                CLOG("[rw] t=%d hidden=%d alpha=%.2f scene=%p act=%ld layerHidden=%d super=%p", i, g_ownWin.hidden, g_ownWin.alpha, g_ownWin.windowScene, (long)(g_ownWin.windowScene?g_ownWin.windowScene.activationState:-9), g_ownWin.layer.hidden, g_ownWin.superview);
            }
            UIWindow* w = g_homeWin;
            if (w) {
                UIScene* sc = w.windowScene;
                CLOG("[hw] win=%p hidden=%d alpha=%.2f frame=%p scene=%p act=%ld layerHidden=%d", w, w.hidden, w.alpha, NSStringFromCGRect(w.frame), sc, (long)(sc ? sc.activationState : -1), w.layer.hidden);
            } else CLOG("[hw] no captured HomeScreen window yet");
            static int capped = 0;
            if (w && capped < 3) { capped++; capture_window_layer(w); }
            if (g_anyWin && g_anyWin.layer) { static int ac = 0; if (ac < 3) { ac++; capture_layer_to(g_anyWin.layer, @"anywin.png"); } }
            if (g_homeWin && g_homeWin.layer) { static int hc = 0; if (hc < 3) { hc++; capture_layer_to(g_homeWin.layer, @"homewin.png"); } }
            { static int lg = 0; if (!lg) { lg = 1;
                Class lsw = NSClassFromString(@"LSApplicationWorkspace");
                id wsp = lsw ? ((id(*)(id,SEL))objc_msgSend)(lsw, sel_registerName("defaultWorkspace")) : nil;
                id apps = wsp ? ((id(*)(id,SEL))objc_msgSend)(wsp, sel_registerName("allInstalledApplications")) : nil;
                CLOG("[ls2] LSApplicationWorkspace=%p appCount=%lu ownWin=%p", wsp, (unsigned long)[apps count], g_ownWin);
            } }
            UIWindow* ow = g_ownWin;
            if (ow) {
                static int n = 0; n++;
                CLOG("[own2] t=%d hidden=%d alpha=%.2f frame=%p scene=%p superview=%p layerSuper=%p windows=%lu", n, ow.hidden, ow.alpha, NSStringFromCGRect(ow.frame), ow.windowScene, ow.superview, ow.layer.superlayer, (unsigned long)[[UIApplication sharedApplication] windows].count);
                if (ow.layer) {
                    CGSize sz = ow.layer.bounds.size;
                    if (sz.width > 1 && sz.height > 1) {
                        UIGraphicsBeginImageContextWithOptions(sz, NO, 1.0);
                        CGContextRef c2 = UIGraphicsGetCurrentContext();
                        if (c2) [ow.layer renderInContext:c2];
                        UIImage* i2 = UIGraphicsGetImageFromCurrentImageContext();
                        UIGraphicsEndImageContext();
                        NSData* d2 = i2 ? UIImagePNGRepresentation(i2) : nil;
                        NSString* p2 = [NSTemporaryDirectory() stringByAppendingPathComponent:@"owncap.png"];
                        [d2 writeToFile:p2 atomically:YES];
                    }
                }
            }
            if (w && w.windowScene) {
                static int dumped = 0;
                if (dumped < 2) {
                    dumped++;
                    UIScene* scn = w.windowScene;
                    for (NSString* k in @[@"_settings", @"_sceneSettings", @"_uiSettings"]) {
                        if ([scn respondsToSelector:NSSelectorFromString(k)]) {
                            id st = ((id(*)(id,SEL))objc_msgSend)(scn, NSSelectorFromString(k));
                            CLOG("[stg] %p -> %p (class=%p)", k, st, [st class]);
                            Class sc2 = [st class];
                            unsigned int n2 = 0; Method* ml2 = class_copyMethodList(sc2, &n2);
                            for (unsigned i = 0; i < n2; i++) {
                                const char* nm = sel_getName(method_getName(ml2[i]));
                                if (strstr(nm,"oreground")||strstr(nm,"evel")||strstr(nm,"ttach")) CLOG("[stg]   -%s", nm);
                            }
                            free(ml2);
                        }
                    }
                }
            }
        }
    }
    return NULL;
}
static void start_state_watcher(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, sbh_watcher_thread, NULL) == 0) pthread_detach(th);
    CLOG("[win] watcher thread started (unconditional)");
}


static IMP o_gate;
static void h_gate(id s, SEL c) {
    CLOG("[gate] completeStartupAfterAllEmbeddedScenesConnect ENTER %p", s);
    if (o_gate) ((void(*)(id,SEL))o_gate)(s,c);
    CLOG("[gate] completeStartupAfterAllEmbeddedScenesConnect EXIT");
}

static IMP o_fbs_updateSettings;
static void h_fbs_updateSettings(id s, SEL c, id settings) {
    CLOG("[fbs] FBSScene updateSettings: %p -> %p", s, settings);
    if (o_fbs_updateSettings) ((void(*)(id,SEL,id))o_fbs_updateSettings)(s,c,settings);
}
static IMP o_fbs_updaterDidUpdate;
static void h_fbs_updaterDidUpdate(id s, SEL c, id updater, id settings, id diff, id ctx, id completion) {
    CLOG("[fbs] updater:didUpdateSettings: scene=%p settings=%p", s, settings);
    if (o_fbs_updaterDidUpdate) ((void(*)(id,SEL,id,id,id,id,id))o_fbs_updaterDidUpdate)(s,c,updater,settings,diff,ctx,completion);
}

static IMP o_actFromSettings;
static long h_actFromSettings(id cls, SEL c, id settings) {
    long orig = o_actFromSettings ? ((long(*)(id,SEL,id))o_actFromSettings)(cls,c,settings) : -99;
    static int n = 0;
    BOOL force = KGRGetenv("KAGURA_FORCE_ACTIVE") != NULL;
    if (n++ < 12) CLOG("[actf] _activationStateFromSceneSettings -> orig=%ld force=%d (settings=%p)", orig, (int)force, settings);
    // Do not lie about scene activation for the host shell. Forcing ForegroundActive
    // while the real scene is inactive creates resign/key-window churn and breaks
    // native drag sessions. Guest-specific code has its own conditional hooks.
    return force ? 2 : orig;
}

static IMP o_daemonAct, o_initLaunch;
static void h_daemonAct(id s, SEL c, id scene, id completion) {
    CLOG("[daemon] _handleDaemonApplicationActivationWithScene: %p completion=%p", scene, completion);
    if (o_daemonAct) ((void(*)(id,SEL,id,id))o_daemonAct)(s,c,scene,completion);
}
static void h_initLaunch(id s, SEL c, BOOL bg, BOOL first) {
    CLOG("[daemon] _initiateLaunchActionsBackgrounded:%d firstActivation:%d", bg, first);
    if (o_initLaunch) ((void(*)(id,SEL,BOOL,BOOL))o_initLaunch)(s,c,bg,first);
}
static void h_appDidBecomeActive(id s, SEL c) {
    UIApplication* app = (UIApplication*)s;
    CLOG("[daemon] applicationDidBecomeActive scenes=%lu windows=%lu state=%ld", (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count, (long)app.applicationState);
}
static void h_appWillEnterFg(id s, SEL c) { CLOG("[daemon] applicationWillEnterForeground"); }

// Diagnostic only: return PCs do not establish cold-function entry points.
static void* imageBaseNamed(const char* name);
static void* imageBaseNamed(const char* name);
static void patchRetAt(void* base, uintptr_t off, const char* what);

static void patch_cold_blocks(void) {
    void* base = imageBaseNamed("SpringBoard.framework/SpringBoard");
    if (!base) { CLOG("[cold] no SpringBoard base"); return; }
    CLOG("[cold] SpringBoard base = %p", base);
    patchRetAt(base, 0x9254e8, "SB+0x9254e8 (crash site)");
    patchRetAt(base, 0x9254c4, "SB+0x9254c4 (crash frame 3)");
}
static IMP o_focus_devcap;
static void h_focus_devcap(id s, SEL c) { return; }   // skip game-controller HID observer
static IMP o_focus_gc;
static id h_focus_gc_init(id s, SEL c) { return nil; } // never register the HID manager
static IMP o_keyhid;
static void h_keyhid(id s, SEL c, id ev) { return; }
static IMP o_present_alert;
static id h_present_alert(id s, SEL c, id item, id presenter, BOOL animated) {
    CLOG("[stub] SBAlertItemsController _presentAlertItem:... ignored");
    return nil;
}
static IMP o_shortcut_svc;
static id h_shortcut_svc(id s, SEL c, id a, id b, id d, id e, id f) { CLOG("[stub] SBApplicationShortcutService init -> self"); return s; }
static IMP o_voice_ctl;
static id h_voice_ctl(id s, SEL c, id cm, id pa, id tm, id tpm, id ws) {
    CLOG("[stub] SBVoiceControlController initWithConferenceManager:... -> self");
    return s; // satisfy the non-nil assertions; skip the init
}
static IMP o_sb_dfl;
static void h_sb_dfl(id s, SEL c, id app, id opts) {
    CLOG("[dfl] SpringBoard applicationDidFinishLaunching ENTER");
    if (KGRGetenv("KAGURA_DFL_ASYNC")) {
        // run the (blocking) SB startup off the main thread and return immediately so
        // UIApplicationMain can proceed to its run loop and complete the launch
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            CLOG("[dfl] async: calling original");
            if (o_sb_dfl) ((void(*)(id,SEL,id,id))o_sb_dfl)(s,c,app,opts);
            CLOG("[dfl] async: original returned");
        });
        CLOG("[dfl] returned immediately (async mode)");
        return;
    }
    if (o_sb_dfl) ((void(*)(id,SEL,id,id))o_sb_dfl)(s,c,app,opts);
    CLOG("[dfl] SpringBoard applicationDidFinishLaunching EXIT");
}
static IMP o_ui_main_run;
static void h_ui_init_delegates(id s, SEL c, id actions, id scene, id payload, id fromProc) {
    CLOG("[dfl] _callInitializationDelegates ENTER");
    if (o_ui_main_run) ((void(*)(id,SEL,id,id,id,id))o_ui_main_run)(s,c,actions,scene,payload,fromProc);
    CLOG("[dfl] _callInitializationDelegates EXIT");
}

static void dump_sel_like(const char* cls, const char* needle) {
    Class c = NSClassFromString([NSString stringWithUTF8String:cls]);
    if (!c) { CLOG("[sel] %s MISSING", cls); return; }
    unsigned int n=0;
    Method* ml = class_copyMethodList(c,&n);
    for (unsigned i=0;i<n;i++) { const char* nm = sel_getName(method_getName(ml[i])); if (strstr(nm, needle)) CLOG("[sel] -[%s %s]", cls, nm); }
    free(ml);
    ml = class_copyMethodList(object_getClass(c),&n);
    for (unsigned i=0;i<n;i++) { const char* nm = sel_getName(method_getName(ml[i])); if (strstr(nm, needle)) CLOG("[sel] +[%s %s]", cls, nm); }
    free(ml);
}


// resolve addr -> "image+0xoff" using the dyld image list (dladdr is redacted for cache images)
static void sbh_img_of(uintptr_t addr, char* out, size_t n) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!mh) continue;
        intptr_t sld = _dyld_get_image_vmaddr_slide(i);
        uint64_t lo = 0, sz = 0;
        const uint8_t* p = (const uint8_t*)(mh + 1);
        for (uint32_t k = 0; k < mh->ncmds; k++) {
            const struct load_command* lc = (const struct load_command*)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* sc = (const struct segment_command_64*)lc;
                if (!strcmp(sc->segname, "__TEXT")) { lo = sc->vmaddr + sld; sz = sc->vmsize; }
            }
            p += lc->cmdsize;
        }
        if (lo && sz && addr >= lo && addr < lo + sz) {
            const char* nm = _dyld_get_image_name(i);
            const char* b = nm ? strrchr(nm, '/') : NULL; b = b ? b + 1 : nm;
            snprintf(out, n, "%s+0x%llx", b ? b : "?", (unsigned long long)(addr - lo));
            return;
        }
    }
    snprintf(out, n, "0x%llx", (unsigned long long)addr);
}

// follow a `bl` into the stub and then through the GOT to the real callee
static void sbh_probe_call(uintptr_t pc) {
    if (pc < 0x100000000ULL) return;
    uint32_t insn = *(volatile uint32_t*)pc;
    if ((insn & 0xFC000000u) != 0x94000000u) return;        // not a BL
    int32_t imm = (int32_t)(insn & 0x03FFFFFFu);
    if (imm & 0x02000000) imm |= 0xFC000000;                // sign extend 26-bit
    uintptr_t stub = pc + ((intptr_t)imm << 2);
    uint32_t s0 = *(volatile uint32_t*)stub, s1 = *(volatile uint32_t*)(stub+4);
    uintptr_t slot = 0;
    if ((s0 & 0x9F000000u) == 0x90000000u) {                // adrp xN, page
        uint32_t rd = s0 & 0x1F;
        int64_t ihi = (s0 >> 5) & 0x7FFFF, ilo = (s0 >> 29) & 3;
        int64_t pimm = (ihi << 2) | ilo; if (pimm & (1<<20)) pimm -= (1<<21);
        uintptr_t page = ((stub & ~0xFFFULL) + (pimm << 12));
        if ((s1 & 0xFFC00000u) == 0xF9400000u && (s1 & 0x1F) == rd) {   // ldr xN,[xN,#imm]
            uintptr_t off = ((s1 >> 10) & 0xFFF) * 8;
            slot = page + off;
        }
    }
    char b1[128], b2[128];
    sbh_img_of(stub, b1, sizeof(b1));
    CLOG("[call] pc=%s -> stub=%s slot=%p", ({char t[128]; sbh_img_of(pc,t,sizeof(t)); t;}), b1, (void*)slot);
    if (slot && slot > 0x100000000ULL) {
        uintptr_t real = *(volatile uintptr_t*)slot;
        sbh_img_of(real, b2, sizeof(b2));
        CLOG("[call]     real=%s", b2);
    }
}



static void sbh_dump_images(void) {
    uint32_t n = _dyld_image_count();
    { char b[64]; int k=snprintf(b,sizeof(b),"[img] count=%u\n",n); write(2,b,k); }
    for (uint32_t i = 0; i < n; i++) {
        const char* nm = _dyld_get_image_name(i);
        const char* b = nm ? strrchr(nm, '/') : NULL; b = b ? b + 1 : nm;
        const struct mach_header* mh = _dyld_get_image_header(i);
        uint64_t lo=(uint64_t)mh, hi=0;
        const uint8_t* p=(const uint8_t*)(mh+1);
        for (uint32_t k=0;k<mh->ncmds;k++){
            const struct load_command* lc=(const struct load_command*)p;
            if (lc->cmd==LC_SEGMENT_64){ const struct segment_command_64* sc=(const struct segment_command_64*)lc;
                uint64_t a=sc->vmaddr+(uintptr_t)_dyld_get_image_vmaddr_slide(i), e=a+sc->vmsize; if(e>hi) hi=e; }
            p+=lc->cmdsize;
        }
        char out[220]; int k2 = snprintf(out, sizeof(out), "[img] %-28s base=%#llx end=%#llx\n", b ? b : "?", lo, hi);
        write(2, out, k2); WW(out);
    }
}

static void sbh_log_main_pc(void) {
    thread_act_array_t ths = NULL; mach_msg_type_number_t cnt = 0;
    if (task_threads(mach_task_self(), &ths, &cnt) != KERN_SUCCESS || cnt == 0) return;
    arm_thread_state64_t st; mach_msg_type_number_t c = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(ths[0], ARM_THREAD_STATE64, (thread_state_t)&st, &c) != KERN_SUCCESS) return;
    {
        char out[224]; int n = snprintf(out, sizeof(out),
            "[mbt] pc=%#llx sp=%#llx fp=%#llx lr=%#llx\n",
            (unsigned long long)st.__pc, (unsigned long long)st.__sp,
            (unsigned long long)st.__fp, (unsigned long long)st.__lr);
        write(2, out, n); WW(out);
    }
    // Do NOT walk the main thread's frame chain from this thread. Its frame pointers can be
    // pointer-authenticated values, and dereferencing them here has segfaulted the process.
    {
        char b[128]; sbh_img_of((uintptr_t)st.__pc, b, sizeof(b));
        char o2[192]; int k = snprintf(o2, sizeof(o2), "[mbt]  main pc=%s\n", b);
        write(2, o2, k); WW(o2);
    }
}

// dump every thread's PC + nearest symbol, so we can see where the main thread is stuck
void dump_threads_pc(void) {
    thread_act_array_t threads = NULL; mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) { CLOG("[mt] task_threads failed"); return; }
    CLOG("[mt] threads=%u", count);
    for (unsigned i = 0; i < count; i++) {
        arm_thread_state64_t st; mach_msg_type_number_t c = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], ARM_THREAD_STATE64, (thread_state_t)&st, &c) != KERN_SUCCESS) continue;
        uint64_t pc = st.__pc; uint64_t lr = st.__lr;
        Dl_info a; Dl_info b;
#define KG_IMG(di) (di.dli_fname ? ({ const char* q = strrchr(di.dli_fname,'/'); q ? q+1 : di.dli_fname; }) : "?")
#define KG_OFF(di, addr) ((unsigned long long)(di.dli_fbase ? (uintptr_t)(addr)-(uintptr_t)di.dli_fbase : 0))
        (void)a; (void)b;
        char b1[128], b2[128];
        sbh_img_of((uintptr_t)pc, b1, sizeof(b1));
        sbh_img_of((uintptr_t)lr, b2, sizeof(b2));
        CLOG("[mt] #%u pc=%s  lr=%s", i, b1, b2);
        // nearest exported symbol (dladdr) — narrows which API a wedge is stuck in
        Dl_info sa; memset(&sa, 0, sizeof(sa));
        if (dladdr((void *)(uintptr_t)pc, &sa) && sa.dli_sname) {
            CLOG("[mt] #%u pc-nearest=%s+%llu", i, sa.dli_sname,
                 (unsigned long long)((uintptr_t)pc - (uintptr_t)sa.dli_saddr));
        }
        Dl_info sl; memset(&sl, 0, sizeof(sl));
        if (dladdr((void *)(uintptr_t)lr, &sl) && sl.dli_sname) {
            CLOG("[mt] #%u lr-nearest=%s+%llu", i, sl.dli_sname,
                 (unsigned long long)((uintptr_t)lr - (uintptr_t)sl.dli_saddr));
        }
        if (i == 0) {
            Dl_info sf; memset(&sf, 0, sizeof(sf));
            if (dladdr((void *)(uintptr_t)st.__fp ? NULL : NULL, &sf)) {}
        }
        if (i == 0) sbh_probe_call((uintptr_t)pc);
        // walk the frame-pointer chain to reconstruct this thread's stack
        uint64_t fp = st.__fp;
        for (int k = 0; k < 28 && fp > 0x100000000ULL && fp < 0x8000000000ULL; k++) {
            uint64_t* fr = (uint64_t*)fp;
            uint64_t ret = fr[1], next = fr[0];
            Dl_info d2;
            (void)d2;
            char b3[128]; sbh_img_of((uintptr_t)ret, b3, sizeof(b3));
            CLOG("[mt]    [%d] %s", k, b3);
            if (next <= fp + 16) break;
            fp = next;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_t));
}

static void dump_classes_like(const char* needle) {
    WW("[mark] T (domain begin)\n");
    int n = objc_getClassList(NULL, 0);
    WW("[mark] U (got class list count)\n");
    if (n <= 0) return;
    Class* cs = (Class*)malloc(sizeof(Class) * n);
    objc_getClassList(cs, n);
    for (int i = 0; i < n; i++) {
        const char* nm = class_getName(cs[i]);
        if (nm && strstr(nm, needle)) CLOG("[clsdump] %s", nm);
    }
    free(cs);
}

// log the throw-site stack of any uncaught NSException
static void sbh_uncaught_handler(NSException* e) {
    NSString* lines = [[e callStackSymbols] componentsJoinedByString:@"\n      "];
    CLOG("[uncaught] %p: %p\n      %p", [e name], [e reason], lines);
}
static void install_uncaught_handler(void) {
    NSSetUncaughtExceptionHandler(&sbh_uncaught_handler);
}

// iOS 27 root-window / presentation-binder discovery
static void dump_class(const char* name) {
    Class c = NSClassFromString([NSString stringWithUTF8String:name]);
    if (!c) { CLOG("[dump] %s MISSING", name); return; }
    Class sc = class_getSuperclass(c);
    CLOG("[dump] === %s  (super=%s) ===", name, sc ? class_getName(sc) : "(nil)");
    unsigned int n = 0;
    Method* ml = class_copyMethodList(c, &n);
    for (unsigned int i = 0; i < n; i++) CLOG("[dump]   -%s", sel_getName(method_getName(ml[i])));
    free(ml);
    ml = class_copyMethodList(object_getClass(c), &n);
    for (unsigned int i = 0; i < n; i++) CLOG("[dump]   +%s", sel_getName(method_getName(ml[i])));
    free(ml);
    unsigned int ic = 0;
    Ivar* iv = class_copyIvarList(c, &ic);
    for (unsigned int i = 0; i < ic; i++) CLOG("[dump]   ivar %s : %s", ivar_getName(iv[i]), ivar_getTypeEncoding(iv[i]));
    free(iv);
}
static void dump_who_has(const char* selname) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    Class* cs = (Class*)malloc(sizeof(Class) * n);
    objc_getClassList(cs, n);
    SEL sel = sel_registerName(selname);
    for (int i = 0; i < n; i++) {
        unsigned int m = 0;
        Method* ml = class_copyMethodList(cs[i], &m);
        for (unsigned int j = 0; j < m; j++) {
            if (method_getName(ml[j]) == sel) CLOG("[who] -%s -> %s", selname, class_getName(cs[i]));
        }
        free(ml);
        ml = class_copyMethodList(object_getClass(cs[i]), &m);
        for (unsigned int j = 0; j < m; j++) {
            if (method_getName(ml[j]) == sel) CLOG("[who] +%s -> %s", selname, class_getName(cs[i]));
        }
        free(ml);
    }
    free(cs);
}

// ---------- KGLCSceneDelegate: bind SB root window to our scene ----------
static void sblc_bind(UIWindowScene* ws) {
    if (!ws) return;
    Class cls = NSClassFromString(@"SBMainDisplayRootWindowScenePresentationBinder");
    if (!cls) { CLOG("[lc] no binder class"); dump_classes_like("PresentationBinder"); dump_classes_like("RootWindow"); return; }
    id binder = ((id(*)(id,SEL))objc_msgSend)(cls, sel_registerName("sharedInstance"));
    id rw = binder ? ((id(*)(id,SEL))objc_msgSend)(binder, sel_registerName("rootWindow")) : nil;
    CGRect sb = [[UIScreen mainScreen] bounds];
    CGFloat sc = [[UIScreen mainScreen] scale];
    if (!(sc > 0)) sc = 3.0;
    CGRect cb = ws.coordinateSpace.bounds;
    CGRect f = (cb.size.width > 1 && cb.size.height > 1) ? cb : sb;
    CLOG("[lc] bind binder=%p rootWindow=%p coordSpace=%p screen=%p scale=%f -> frame=%p", binder, rw, NSStringFromCGRect(cb), NSStringFromCGRect(sb), sc, NSStringFromCGRect(f));
    if (!rw) return;
    ((void(*)(id,SEL,id))objc_msgSend)(rw, sel_registerName("setWindowScene:"), ws);
    ((void(*)(id,SEL,CGAffineTransform))objc_msgSend)(rw, sel_registerName("setTransform:"), CGAffineTransformMakeScale(1.0/sc, 1.0/sc));
    ((void(*)(id,SEL,CGRect))objc_msgSend)(rw, sel_registerName("setFrame:"), f);
    CLOG("[lc] bound SB rootWindow to our scene");
}

@interface KGLCSceneDelegate : UIResponder <UIWindowSceneDelegate> @end
@implementation KGLCSceneDelegate
- (void)scene:(UIScene*)scene willConnectToSession:(UISceneSession*)session options:(UISceneConnectionOptions*)opts {
    CLOG("[lc] scene willConnect: %p", scene);
    UIWindowScene* ws = (UIWindowScene*)scene;
    if (KGRGetenv("KAGURA_MINIMAL")) {
        UIWindow* w = [[UIWindow alloc] initWithWindowScene:ws];
        w.frame = ws.coordinateSpace.bounds;
        w.backgroundColor = nil;
        [w makeKeyAndVisible];
        CLOG("[min] made window %p frame=%p scene=%p act=%ld", w, NSStringFromCGRect(w.frame), ws, (long)ws.activationState);
        return;
    }
    UIWindow* own = [[UIWindow alloc] initWithWindowScene:ws];
    if (!g_ownWin) g_ownWin = own;
    own.frame = ws.coordinateSpace.bounds;
    own.backgroundColor = nil;
    own.rootViewController = [UIViewController new];
    [own makeKeyAndVisible];
    CLOG("[own] made window %p frame=%p act=%ld", own, NSStringFromCGRect(own.frame), (long)ws.activationState);
    for (int i = 1; i <= 8; i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            CLOG("[own] t=%d act=%ld hidden=%d winScene=%p", i, (long)ws.activationState, own.hidden, own.windowScene);
        });
    }
    sblc_bind(ws);
    if (KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && sbh_guest_backend_is_apex()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString* err = nil;
            BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:ws error:&err];
            CLOG("[lc] guest autolaunch ok=%d err=%s", ok, err.UTF8String ?: "(nil)");
        });
    }
    // bind SB's own windows to our (active, composited) scene as soon as they exist
    for (int i = 1; i <= 20; i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (g_homeWin) {
                if (g_homeWin.windowScene != ws) {
                    [g_homeWin setWindowScene:ws];
                    CLOG("[bind] moved SB HomeScreen window to our scene");
                }
                g_homeWin.hidden = NO;
            }
            sblc_bind(ws);
        });
    }
}
@end


// ---------- control experiment: SB-free minimal app ----------
@interface KGAppDelegate : UIResponder <UIApplicationDelegate> @end
@implementation KGAppDelegate
// Development convenience: pin the SSH password from the environment so the Mac
// side can script the connection (production keeps the generated one). Must run
// before the SSH server starts in any scene callback, or a server started early
// keeps the old generated password.
static void sbh_pin_ssh_password_from_env(void) {
    const char *sshPassword = KGRGetenv("KAGURA_SSH_PASSWORD");
    if (sshPassword && strlen(sshPassword) >= 8)
        [NSUserDefaults.standardUserDefaults setObject:@(sshPassword) forKey:@"KAGURA_SSH_PASSWORD"];
}

- (BOOL)application:(UIApplication*)app didFinishLaunchingWithOptions:(NSDictionary*)opts {
    sbh_pin_ssh_password_from_env();
    CLOG("[min] didFinishLaunching; scenes=%lu windows=%lu", (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count);
    return YES;
}
- (void)applicationDidBecomeActive:(UIApplication*)app {
    CLOG("[min] didBecomeActive; scenes=%lu windows=%lu", (unsigned long)app.connectedScenes.count, (unsigned long)app.windows.count);
    if (KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && sbh_guest_backend_is_apex()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            UIWindowScene* ws = nil;
            for (UIScene* s in app.connectedScenes) { if ([s isKindOfClass:[UIWindowScene class]]) { ws = (UIWindowScene*)s; break; } }
            NSString* err = nil;
            BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:ws error:&err];
            CLOG("[min] guest autolaunch ok=%d err=%s", ok, err.UTF8String ?: "(nil)");
        });
    }
}
- (UISceneConfiguration*)application:(UIApplication*)app configurationForConnectingSceneSession:(UISceneSession*)s options:(UISceneConnectionOptions*)o {
    UISceneConfiguration* c = [[UISceneConfiguration alloc] initWithName:@"min" sessionRole:s.role];
    c.delegateClass = NSClassFromString(@"KGLCSceneDelegate");
    CLOG("[min] configurationForConnectingSceneSession role=%p -> KGLCSceneDelegate", s.role);
    return c;
}
@end

// ---------- domain hook: satisfy com.apple.frontboard.system-service ----------
static IMP o_domainForIdentifier;
static id h_domainForIdentifier(id s, SEL c, id ident) {
    id r = o_domainForIdentifier ? ((id(*)(id,SEL,id))o_domainForIdentifier)(s,c,ident) : nil;
    CLOG("[domain] %p -> %p", ident, r);
    if (!r) {
        // synthesize a domain specification object so SB can proceed
        Class spec = NSClassFromString(@"BSServiceDomainSpecification");
        if (spec) { r = [spec new]; CLOG("[domain] synthesized %p", r); }
    }
    return r;
}
static void hookDomainForIdentifier(void) {
    /* direct hook instead of scanning every class (the full scan crashes on iOS 27) */
    const char* names[] = { "FBWorkspaceDomain", "FBSceneWorkspace", "FBWorkspace", NULL };
    for (int i = 0; names[i]; i++) {
        Class c = NSClassFromString([NSString stringWithUTF8String:names[i]]);
        if (c) swizzleAny(c, "domainForIdentifier:", (IMP)h_domainForIdentifier, &o_domainForIdentifier);
    }
    WW("[domain] done\n");
}


// avoid fatal when the frontboard system-service endpoint is owned by the real daemon
static IMP o_injectEndpoint;
static void h_injectEndpoint(id s, SEL c) { CLOG("[stub] FBWorkspaceDomain injectEndpointToFBSWorkspace (skipped)"); }

// iOS 27 device API: BSServiceConnectionEndpoint class-method factories.
// IMPORTANT: do NOT return nil. +[_endpointForDomain:service:instance:] consumes the results of
// these factories; nil makes it read garbage and SIGSEGV in Foundation. Call through instead.
static IMP o_ep_service;
static id h_ep_service(id s, SEL c, id name, BOOL oneshot, id svc, id inst) {
    id r = o_ep_service ? ((id(*)(id,SEL,id,BOOL,id,id))o_ep_service)(s, c, name, oneshot, svc, inst) : nil;
    CLOG("[ep] endpointForServiceName name=%p svc=%p -> %p", name, svc, r);
    return r;
}
static IMP o_ep_mach;
static id h_ep_mach(id s, SEL c, id mach, id svc, id inst) {
    id r = o_ep_mach ? ((id(*)(id,SEL,id,id,id))o_ep_mach)(s, c, mach, svc, inst) : nil;
    CLOG("[ep] endpointForMachName mach=%p svc=%p -> %p", mach, svc, r);
    return r;
}
static IMP o_ep_sysmach;
static id h_ep_sysmach(id s, SEL c, id mach, id svc, id inst) {
    id r = o_ep_sysmach ? ((id(*)(id,SEL,id,id,id))o_ep_sysmach)(s, c, mach, svc, inst) : nil;
    CLOG("[ep] endpointForSystemMachName mach=%p svc=%p -> %p", mach, svc, r);
    return r;
}
static IMP o_wd_listen;
static void h_wd_listen(id s, SEL c) {
    CLOG("[ep] FBWorkspaceDomain startWorkspaceDomainListener -> calling through");
    if (o_wd_listen) ((void(*)(id,SEL))o_wd_listen)(s, c);
}
static IMP o_ep_init;
static id h_ep_init(id s, SEL c) {
    // -[BSServiceConnectionEndpoint init] runs into a brk #0 assertion (BoardServices +0x614a4).
    CLOG("[ep2] BSServiceConnectionEndpoint -init -> self (assert skipped)");
    return s;
}
static IMP o_dstore;
static IMP o_assert_acq, o_assert_acq2;
static BOOL h_assert_acq(id s, SEL c, NSError** e) {
    CLOG("[rbs] RBSAssertion -acquireWithError: -> YES (skipped)");
    return YES;
}
static BOOL h_assert_acq2(id s, SEL c) {
    CLOG("[rbs] RBSAssertion -acquire -> YES (skipped)");
    return YES;
}
static id h_dstore(id cls, SEL c, id ident) {
    // +[FBSApplicationDataStore storeForApplicationIdentity:] falls into its .cold assertion
    // (FrontBoardServices +0x83a90) during workspace setup in our sandbox.
    CLOG("[st2] FBSApplicationDataStore storeForApplicationIdentity: %p -> nil", ident);
    if (o_dstore) { id r = ((id(*)(id,SEL,id))o_dstore)(cls, c, ident); if (r) return r; }
    return nil;
}
static IMP o_wsc;
static id h_wsc(id s, SEL c, id ep, id q, id cq, id ws) {
    // -[FBSWorkspaceScenesClient initWithEndpoint:queue:calloutQueue:workspace:] asserts
    // (FrontBoardServices +0x142fc -> .cold) because the frontboard system-service endpoint is
    // not reachable from our sandbox. Skip the initialiser.
    CLOG("[wsc] FBSWorkspaceScenesClient init endpoint=%p -> skip init", ep);
    return s;
}

// ---------------------------------------------------------------------------------------------
// BoardServices tracing + frontboard lookup redirect (KAGURA_BS_TRACE=1 / KAGURA_EP_REAL_FB=1)
//
// Our Info.plist declares `com.apple.frontboard` in BSServiceDomains with a *local* mach name
// (jp.amania.kagura.frontboard) so that SpringBoard's in-process server code can register its
// listeners (without the declaration BoardServices asserts in
// +[BSServiceConnectionListener _listenerWithManager:configuration:handler:]).  The same
// declaration makes every *client* lookup in that domain resolve to our own process, which never
// answers, so FrontBoard's scene-hosting client call blocks forever in mach_msg.
//
// KAGURA_EP_REAL_FB=1 rewrites frontboard endpoint lookups to the real system mach name
// (com.apple.frontboard.systemappservices) so client calls reach frontboardd while listener
// registration keeps using the declared (local) domain.
// ---------------------------------------------------------------------------------------------
static IMP o_bs_listener_mgr, o_bs_ep_lookup;
static id h_bs_listener_mgr(id cls, SEL c, id mgr, id cfg, id handler) {
    NSString* d = nil; NSString* s = nil;
    @try { d = [cfg valueForKey:@"domain"]; } @catch (NSException* e) {}
    @try { s = [cfg valueForKey:@"service"]; } @catch (NSException* e) {}
    CLOG("[bs] listener domain=%s service=%s cfg=%s",
         [[d description] UTF8String] ?: "-", [[s description] UTF8String] ?: "-",
         [[cfg description] UTF8String] ?: "-");
    if (o_bs_listener_mgr) return ((id(*)(id,SEL,id,id,id))o_bs_listener_mgr)(cls, c, mgr, cfg, handler);
    return nil;
}
static id h_bs_ep_lookup(id cls, SEL c, id domain, id service, id instance) {
    NSString* dom = [domain isKindOfClass:[NSString class]] ? domain : nil;
    if (dom && [dom isEqualToString:@"com.apple.frontboard"] && KGRGetenv("KAGURA_EP_REAL_FB")) {
        static IMP o_mach;
        Class ec = NSClassFromString(@"BSServiceConnectionEndpoint");
        SEL machSel = sel_registerName("endpointForMachName:service:instance:");
        if (!o_mach) { Method m = class_getClassMethod(ec, machSel); if (m) o_mach = method_getImplementation(m); }
        if (o_mach) {
            id r = ((id(*)(id,SEL,id,id,id))o_mach)(ec, machSel, @"com.apple.frontboard.systemappservices", service, instance);
            CLOG("[bs] lookup(REDIRECT) service=%s -> %s", [[service description] UTF8String] ?: "-", r ? class_getName([r class]) : "nil");
            return r;
        }
    }
    id r = o_bs_ep_lookup ? ((id(*)(id,SEL,id,id,id))o_bs_ep_lookup)(cls, c, domain, service, instance) : nil;
    CLOG("[bs] lookup domain=%s service=%s instance=%s -> %s",
         [[domain description] UTF8String] ?: "-", [[service description] UTF8String] ?: "-",
         [[instance description] UTF8String] ?: "-", r ? class_getName([r class]) : "nil");
    return r;
}
static void sbh_install_bs_trace(void) {
    if (!KGRGetenv("KAGURA_BS_TRACE") && !KGRGetenv("KAGURA_EP_REAL_FB")) return;
    dlopen("/System/Library/PrivateFrameworks/BoardServices.framework/BoardServices", RTLD_NOW | RTLD_GLOBAL);
    Class lc = NSClassFromString(@"BSServiceConnectionListener");
    if (lc) swizzleCls(lc, "_listenerWithManager:configuration:handler:", (IMP)h_bs_listener_mgr, &o_bs_listener_mgr);
    Class ec = NSClassFromString(@"BSServiceConnectionEndpoint");
    if (ec) swizzleCls(ec, "_endpointForDomain:service:instance:", (IMP)h_bs_ep_lookup, &o_bs_ep_lookup);
    CLOG("[bs] trace installed listener=%p endpoint=%p", (__bridge void*)lc, (__bridge void*)ec);
}

// BSServiceConnectionEndpoint: never fatal — synthesize an endpoint when the real daemon owns the service
static IMP o_endpointForDSI;
static id h_endpointForDSI(id cls, SEL c, id domain, id service, id instance) {
    if (KGRGetenv("KAGURA_EPNIL")) { CLOG("[ep] _endpointForDomain -> nil (KAGURA_EPNIL)"); return nil; }
    Class ec = NSClassFromString(@"BSServiceConnectionEndpoint");
    id r = [[ec alloc] init];
    CLOG("[ep] domain=%p service=%p instance=%p -> synthesized %p", domain, service, instance, r);
    return r;
}


// inline code patch (works for Swift / non-ObjC functions): overwrite with `ret`
static int sbh_code_patch_allowed(void) {
#if TARGET_OS_SIMULATOR
    return 1;
#else
    /* device: allowed only while a debugger is attached (CS_DEBUGGED); otherwise the kernel
       kills us with CODESIGNING/Invalid Page. Opt out with KAGURA_NOPATCH=1. */
    return KGRGetenv("KAGURA_NOPATCH") ? 0 : 1;
#endif
}
static void* imageBaseNamed(const char* name) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* n = _dyld_get_image_name(i);
        if (n && strstr(n, name)) return (void*)_dyld_get_image_header(i);
    }
    return NULL;
}
static void patchRetAt(void* base, uintptr_t off, const char* what) {    if (!sbh_code_patch_allowed()) { CLOG("[patch] %s skipped (device)", what); return; } if (!base) { CLOG("[patch] no base for %s", what); return; }
    void* addr = (char*)base + off;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)addr, 4, false, VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY);
    if (kr != KERN_SUCCESS) { CLOG("[patch] vm_protect fail %d for %s", kr, what); return; }
    *(uint32_t*)addr = 0xD65F03C0u; // ret
    sys_icache_invalidate(addr, 4);
    vm_protect(mach_task_self(), (vm_address_t)addr, 4, false, VM_PROT_READ|VM_PROT_EXECUTE);
    uint32_t back = *(volatile uint32_t*)addr;
    CLOG("[patch] %s patched (ret) @ %p readback=0x%08x %s", what, addr, back, back==0xD65F03C0u?"OK":"FAILED");
}
// return nil:  mov x0, #0 ; ret
static void patchReturnNilAt(void* base, uintptr_t off, const char* what) {
    if (!sbh_code_patch_allowed()) { CLOG("[patch] %s skipped (device)", what); return; }
    if (!base) { CLOG("[patch] no base for %s", what); return; }
    void* addr = (char*)base + off;
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)addr, 8, false, VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY);
    if (kr != KERN_SUCCESS) { CLOG("[patch] vm_protect fail %d for %s", kr, what); return; }
    ((uint32_t*)addr)[0] = 0xD2800000u; // mov x0, #0
    ((uint32_t*)addr)[1] = 0xD65F03C0u; // ret
    sys_icache_invalidate(addr, 8);
    vm_protect(mach_task_self(), (vm_address_t)addr, 8, false, VM_PROT_READ|VM_PROT_EXECUTE);
    uint32_t b0 = ((volatile uint32_t*)addr)[0];
    CLOG("[patch] %s -> nil @ %p readback=0x%08x %s", what, addr, b0, b0==0xD2800000u?"OK":"FAILED");
}

// ---------- main: be SpringBoard ----------

// ---- C-function hooks in the same style substrate/ellekit use: an absolute jump ----
// (we never call the original for these, so no trampoline is required)
static uint32_t a64_patch[4];


static void a64_write_jump(void* at, void* dest) {
    uint32_t code[4];
    code[0] = 0x58000048u;          // ldr x8, #8
    code[1] = 0xD61F0100u;          // br  x8
    memcpy(&code[2], &dest, 8);
    memcpy(at, code, 16);
    sys_icache_invalidate(at, 16);
}

static int a64_is_pcrel(uint32_t in) {
    if ((in & 0x9F000000u) == 0x90000000u) return 1;   // adrp
    if ((in & 0x9F000000u) == 0x10000000u) return 1;   // adr
    if ((in & 0x7C000000u) == 0x14000000u) return 1;   // b / bl
    if ((in & 0x7E000000u) == 0x34000000u) return 1;   // cbz / cbnz
    if ((in & 0x7E000000u) == 0x36000000u) return 1;   // tbz / tbnz
    if ((in & 0xFF000000u) == 0x58000000u) return 1;   // ldr literal
    if ((in & 0x3B000000u) == 0x18000000u) return 1;   // literal
    return 0;
}

#define KG_TRAMPS 24
static const char* g_tramp_name[KG_TRAMPS];
static void*       g_tramp_addr[KG_TRAMPS];
static int         g_tramp_n = 0;

static void* trampFor(const char* name) {
    for (int i = 0; i < g_tramp_n; i++) if (!strcmp(g_tramp_name[i], name)) return g_tramp_addr[i];
    return NULL;
}

static void* hookCFunc(const char* name, void* replacement) {
    if (!sbh_code_patch_allowed()) { WW("[hook] skipped\n"); return NULL; }
    void* target = dlsym(RTLD_DEFAULT, name);
    if (!target) { WW("[hook] dlsym miss\n"); return NULL; }
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)target, 16, false,
                                  VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY);
    if (kr != KERN_SUCCESS) { WW("[hook] vm_protect FAIL\n"); return NULL; }
    memcpy(a64_patch, target, 16);
    a64_write_jump(target, replacement);
    uint32_t rb = ((volatile uint32_t*)target)[0];
    {
        char msg[160]; int n = 0;
        const char* p = "[hook] ok rb=";
        while (*p) msg[n++] = *p++;
        for (int sh = 28; sh >= 0; sh -= 4) msg[n++] = "0123456789abcdef"[(rb >> sh) & 0xF];
        msg[n++] = '\n'; msg[n] = 0;
        WW(msg);
    }
    return target;
}

// Same hook, but also build a trampoline so the replacement can call the original.
static void* hookCFuncTramp(const char* name, void* replacement) {
    void* target = hookCFunc(name, replacement);   // saves the original 16 bytes in a64_patch
    if (!target) return NULL;
    uint32_t saved[4]; memcpy(saved, a64_patch, 16);
    for (int i = 0; i < 4; i++) {
        if (a64_is_pcrel(saved[i])) {
            WW("[hook] pcrel; trampoline skipped\n");
            return NULL;
        }
    }
    vm_address_t page = 0;
    kern_return_t k1 = vm_allocate(mach_task_self(), &page, 0x4000, VM_FLAGS_ANYWHERE);
    if (k1 != KERN_SUCCESS || !page) { WW("[hook] vm_allocate FAIL\n"); return NULL; }
    memcpy((void*)page, saved, 16);
    void* cont = (void*)((uintptr_t)target + 16);
    a64_write_jump((void*)(page + 16), cont);
    kern_return_t k2 = vm_protect(mach_task_self(), page, 0x4000, false,
                                  VM_PROT_READ|VM_PROT_EXECUTE);
    if (k2 != KERN_SUCCESS) { WW("[hook] vm_protect exec FAIL\n"); return NULL; }
    sys_icache_invalidate((void*)page, 32);
    if (g_tramp_n < KG_TRAMPS) {
        g_tramp_name[g_tramp_n] = strdup(name);
        g_tramp_addr[g_tramp_n] = (void*)page;
        g_tramp_n++;
        WW("[hook] trampoline ok\n");
    }
    return (void*)page;
}
@interface KGFakeTask : NSObject
@end
@implementation KGFakeTask
- (BOOL)hasEntitlement:(id)e {
    if (![e isKindOfClass:[NSString class]]) return NO;
    return [e isEqualToString:@"platform-application"] || [e isEqualToString:@"get-task-allow"];
}
- (id)copyValueForEntitlement:(id)e {
    if (![e isKindOfClass:[NSString class]]) return nil;
    if ([e isEqualToString:@"platform-application"] || [e isEqualToString:@"get-task-allow"]) return @YES;
    return nil;
}
- (id)valueForEntitlement:(id)e { return [self copyValueForEntitlement:e]; }
- (id)entitlements { return @{@"platform-application": @YES, @"get-task-allow": @YES}; }
- (BOOL)hasEntitlement:(id)e value:(id*)out {
    id v = [self copyValueForEntitlement:e]; if (out) *out = v; return v != nil;
}
@end
static id g_fakeTask;
static id sbh_BSSecTask_current(id self, SEL _cmd) {
    if (!g_fakeTask) g_fakeTask = [KGFakeTask new];
    return g_fakeTask;
}
static void install_bssec_fake(void) {
    Class c = NSClassFromString(@"BSSecTask");
    if (!c) { CLOG("[swz] BSSecTask missing"); return; }
    swizzleCls(c, "secTaskForCurrentProcess", (IMP)sbh_BSSecTask_current, NULL);
    swizzleCls(c, "taskForCurrentProcess", (IMP)sbh_BSSecTask_current, NULL);
}
static sigjmp_buf g_skip_abort;
static void sbh_abort_jumper(int sig, siginfo_t* si, void* uc) { siglongjmp(g_skip_abort, 1); }
// Patch SpringBoard's SBStaticInitializer the moment the image is mapped (before its
// initializers run).  Works because CS_DEBUGGED lets us touch our own pages.

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t*, mach_vm_size_t, int);
extern kern_return_t mach_vm_remap(vm_map_t, mach_vm_address_t*, mach_vm_size_t, mach_vm_offset_t, int,
                                   vm_map_t, mach_vm_address_t, boolean_t, vm_prot_t*, vm_prot_t*, vm_inherit_t);


// ---------------------------------------------------------------------------
// JIT-less hooking: hardware breakpoint + exception port.
// No page is ever modified, so the kernel's page protection is irrelevant.
// (technique from ellekit's ElleKitJITLessHook.m)
// ---------------------------------------------------------------------------
#include <ptrauth.h>
#include "mach_excServer.h"
#include "mach_excServer.c"

struct sbh_hook { uint64_t target; uint64_t replacement; };
#define KG_MAXHOOKS 6
static struct sbh_hook g_hooks[KG_MAXHOOKS];
static int g_hook_count = 0;
static mach_port_t g_exc_port = MACH_PORT_NULL;

struct sbh_arm_dbg64 { uint64_t bvr[16], bcr[16], wvr[16], wcr[16], mdscr_el1; };
#define KG_ARM_DEBUG_STATE64 15
#define KG_ARM_DEBUG_STATE64_COUNT ((mach_msg_type_number_t)(sizeof(struct sbh_arm_dbg64)/sizeof(uint32_t)))
static struct sbh_arm_dbg64 g_dbg;

kern_return_t catch_mach_exception_raise(mach_port_t p, mach_port_t th, mach_port_t tk,
        exception_type_t e, mach_exception_data_t c, mach_msg_type_number_t n) { return KERN_FAILURE; }

kern_return_t catch_mach_exception_raise_state_identity(mach_port_t p, mach_port_t th, mach_port_t tk,
        exception_type_t e, mach_exception_data_t c, mach_msg_type_number_t n, int* f,
        thread_state_t os, mach_msg_type_number_t osc, thread_state_t ns, mach_msg_type_number_t* nsc) { return KERN_FAILURE; }

kern_return_t catch_mach_exception_raise_state(mach_port_t p, exception_type_t e,
        const mach_exception_data_t c, mach_msg_type_number_t n, int* flavor,
        const thread_state_t old_state, mach_msg_type_number_t old_cnt,
        thread_state_t new_state, mach_msg_type_number_t* new_cnt) {
    arm_thread_state64_t* old = (arm_thread_state64_t*)old_state;
    arm_thread_state64_t* neu = (arm_thread_state64_t*)new_state;
    uint64_t pc = arm_thread_state64_get_pc(*old);
    for (int i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].target == pc) {
            *neu = *old;
            *new_cnt = old_cnt;
            arm_thread_state64_set_pc_fptr(*neu, (void*)g_hooks[i].replacement);
            return KERN_SUCCESS;
        }
    }
    // Not one of our targets. Before this fix we returned KERN_FAILURE, and because we have taken
    // ownership of EXC_MASK_BREAKPOINT the kernel simply re-delivered it -> the thread looked
    // "parked" forever on SpringBoard's `brk #0` assertion traps. Skip the trap instead, which is
    // exactly the "ignore assertions" behaviour we want for SpringBoard-in-process.
    {
        uint32_t insn = *(volatile uint32_t*)(uintptr_t)pc;
        if ((insn & 0xFFE0001Fu) == 0xD4200000u) {   // BRK #imm16
            // Log the trap site + argument registers (bounded) so we can identify which assertion
            // fired and what the "failure in ... : <reason>" string pointer is.
            static int s_brk_logs = 0;
            if (s_brk_logs < 60) {
                s_brk_logs++;
                char img[160];
                sbh_img_of((uintptr_t)pc, img, sizeof(img));
                // The trap site is usually an assert helper: x0 carries the reason string.
                char reason[192] = {0};
                mach_vm_size_t got = 0;
                if (old->__x[0] > 0x1000) {
                    vm_read_overwrite(mach_task_self(), (vm_address_t)old->__x[0],
                        sizeof(reason) - 1, (vm_address_t)reason, &got);
                }
                for (mach_vm_size_t i = 0; i < got; i++) {
                    unsigned char ch = (unsigned char)reason[i];
                    if (ch < 0x20 || ch > 0x7e) { reason[i] = 0; break; }
                }
                char b[640];
                int m = snprintf(b, sizeof(b),
                    "[exc] BRK pc=%llx lr=%llx x0=%llx x1=%llx x2=%llx x3=%llx x8=%llx img=%s msg=%s\n",
                    (unsigned long long)pc, (unsigned long long)arm_thread_state64_get_lr(*old),
                    (unsigned long long)old->__x[0], (unsigned long long)old->__x[1],
                    (unsigned long long)old->__x[2], (unsigned long long)old->__x[3],
                    (unsigned long long)old->__x[8], img, got ? reason : "-");
                write(2, b, m);
            }
            *neu = *old;
            *new_cnt = old_cnt;
            // Do NOT fall through: the `brk` is very often the last thing in a function (or in a
            // fatal/assert path), so PC+4 lands in padding/data and the CPU then "executes" string
            // bytes, which is exactly the garbage PC we observed. Return from the trap instead
            // (PC = LR), which is the correct "ignore this fatal" semantics.
            uint64_t lr = arm_thread_state64_get_lr(*old);
            uint64_t npc = 0;
            // Prefer returning to LR when it points at real code. Scanning forward for a `ret` can
            // land in the NEXT function (these traps sit at the very end of *_fail() functions) and
            // that is what kept the thread pinned on the trap.
            char tmp[128];
            sbh_img_of((uintptr_t)lr, tmp, sizeof(tmp));
            if (lr && lr != pc && tmp[0] != '0') npc = lr;
            if (!npc) {
                npc = (pc + 4);
            }
            arm_thread_state64_set_pc_fptr(*neu, (void*)npc);
            return KERN_SUCCESS;
        }
    }
    return KERN_FAILURE;
}

static void* sbh_arm_loop(void* a) {
    (void)a;
    // Hardware breakpoints are per-thread; threads created after the initial arming never get them,
    // and that is exactly where SpringBoard's FrontBoardServices asserts run. Re-arm continuously.
    for (int i = 0; i < 6000; i++) { sbh_apply_debug_state(); usleep(1500); }
    return NULL;
}
static void* sbh_exc_thread(void* arg);
static void sbh_install_exc_port(void) {
    if (g_exc_port != MACH_PORT_NULL) return;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_exc_port) != KERN_SUCCESS) return;
    mach_port_insert_right(mach_task_self(), g_exc_port, g_exc_port, MACH_MSG_TYPE_MAKE_SEND);
    kern_return_t er = task_set_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT, g_exc_port,
                             EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
    { char b[96]; int n=snprintf(b,sizeof(b),"[exc] port installed kr=%d\n", er); write(2,b,n); WW(b); }
    pthread_t t; pthread_create(&t, NULL, sbh_exc_thread, NULL);
}
static void start_arm_loop(void) {
    pthread_t t; pthread_create(&t, NULL, sbh_arm_loop, NULL); pthread_detach(t);
    CLOG("[jitless] arm loop started");
}

static void* sbh_exc_thread(void* arg) {
    (void)arg;
    mach_msg_server(mach_exc_server, 8192,
                    g_exc_port, MACH_MSG_OPTION_NONE);
    return NULL;
}

static void sbh_apply_debug_state(void) {
    thread_act_array_t ths = NULL; mach_msg_type_number_t cnt = 0;
    if (task_threads(mach_task_self(), &ths, &cnt) != KERN_SUCCESS) return;
    for (unsigned i = 0; i < cnt; i++)
        thread_set_state(ths[i], KG_ARM_DEBUG_STATE64, (thread_state_t)&g_dbg, KG_ARM_DEBUG_STATE64_COUNT);
}

static void sbh_jitless_hook(void* target, void* replacement) {
    if (g_hook_count >= KG_MAXHOOKS || !target) return;
    if (g_exc_port == MACH_PORT_NULL) {
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_exc_port) != KERN_SUCCESS)
            { WW("[jitless] port alloc failed\n"); return; }
        mach_port_insert_right(mach_task_self(), g_exc_port, g_exc_port, MACH_MSG_TYPE_MAKE_SEND);
        kern_return_t er = task_set_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT, g_exc_port,
                                 EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
        char b[96]; int bn = snprintf(b, sizeof(b), "[jitless] exception port set kr=%d\n", er);
        write(2, b, bn); WW(b);
        pthread_t t; pthread_create(&t, NULL, sbh_exc_thread, NULL);
    }
    g_hooks[g_hook_count].target = (uint64_t)target;
    g_hooks[g_hook_count].replacement = (uint64_t)replacement;
    g_dbg.bvr[g_hook_count] = (uint64_t)target;
    g_dbg.bcr[g_hook_count] = 0x1e5;
    g_hook_count++;
    sbh_apply_debug_state();
    char b2[128]; int b2n = snprintf(b2, sizeof(b2), "[jitless] hook %d target=%p -> %p\n",
                                     g_hook_count, target, replacement);
    write(2, b2, b2n); WW(b2);
}

static int sbh_probe_sbmain(int argc, char** argv, char** envp) {
    WW("[probe] SBSystemAppMain entered (hook) -- returning\n");
    return 0;
}
static void sbh_skip_sb_init(void) { /* empty: LR still holds dyld's return address */ }

static void sbh_i_assert_rtn(const char*, const char*, int, const char*);
static void sbh_i_abort(void);
static CFTypeRef sbh_SecTaskCopyValueForEntitlement(void*, CFStringRef, CFErrorRef*);
static bool sbh_SecTaskGetPlatformBinary(void* task);
static int sbh_csops(int, unsigned int, void*, unsigned long);
static int sbh_csops_audittoken(int, unsigned int, void*, unsigned long, void*);
static CFTypeRef (*g_orig_SecTaskCopyValueForEntitlement)(void*, CFStringRef, CFErrorRef*);
static int (*g_orig_csops)(int, unsigned int, void*, unsigned long);
static int (*g_orig_csops_audittoken)(int, unsigned int, void*, unsigned long, void*);
static void sbh_patch_springboard_image(const struct mach_header* mh, intptr_t slide) {
    Dl_info di; memset(&di, 0, sizeof(di));
    if (!dladdr((const void*)mh, &di) || !di.dli_fname) return;
    const char* p = strrchr(di.dli_fname, '/');
    const char* base = p ? p + 1 : di.dli_fname;
    if (strcmp(base, "SpringBoard") != 0) return;
    /* JIT-less hook of the SBStaticInitializer entry: no memory is modified at all.
     * The offset moves between OS builds — pick by kern.osversion:
     *   24A5390f (27.0 beta) → 0x938e24
     *   24A446   (27.0.1)    → 0x944ac4   (from the crash log's symbolicated frame) */
    uintptr_t off = 0;
    {
        char osv[64]; size_t osvlen = sizeof(osv);
        int mib[2] = { CTL_KERN, KERN_OSVERSION };
        if (sysctl(mib, 2, osv, &osvlen, NULL, 0) == 0) {
            CLOG("[sbhome] kern.osversion=%s", osv);
            if (strncmp(osv, "24A446", 6) == 0)        off = 0x944ac4;
            else if (strncmp(osv, "24A5390f", 8) == 0) off = 0x938e24;
        }
    }
    if (!off) off = 0x944ac4;   /* newest known build default */

    // Prefer the SYMBOL entry (build-independent): the crash-log offset is a return
    // address INSIDE the function, not its entry. dlsym finds nothing (no export), so
    // locate the initializer's ENTRY via the image's init sections: SBStaticInitializer
    // IS a static initializer, so its entry is listed in __init_offsets / __mod_init_func;
    // take the largest init entry <= the known return-address offset.
    void* sbinit = dlsym(RTLD_DEFAULT, "SBStaticInitializer");
    if (!sbinit) {
        { // walk the loaded image's segments/sections
          const struct mach_header_64* h64 = (const struct mach_header_64*)mh;
          const uint8_t* lp = (const uint8_t*)mh + sizeof(*h64);
          uint64_t textVm = 0;   // shared-cache images have a non-zero preferred base
          { const uint8_t* lp2 = lp;
            for (uint32_t c = 0; c < h64->ncmds; c++) {
                const struct segment_command_64* sc2 = (const struct segment_command_64*)lp2;
                if (sc2->cmd == LC_SEGMENT_64 && strncmp(sc2->segname, "__TEXT", 16) == 0) { textVm = sc2->vmaddr; break; }
                lp2 += sc2->cmdsize;
            } }
          uint64_t entry = 0;
          for (uint32_t c = 0; c < h64->ncmds; c++) {
              const struct segment_command_64* sc = (const struct segment_command_64*)lp;
              if (sc->cmd == LC_SEGMENT_64) {
                  const struct section_64* sec = (const struct section_64*)((const uint8_t*)sc + sizeof(*sc));
                  for (uint32_t s = 0; s < sc->nsects; s++, sec++) {
                      if ((strncmp(sec->sectname, "__init_offsets", 16) == 0 ||
                           strncmp(sec->sectname, "__mod_init_func", 16) == 0) && sec->size) {
                          // content address = mh + (section vmaddr - preferred base)
                          const uint8_t* base = (const uint8_t*)mh + (uint64_t)(sec->addr - textVm);
                          uint64_t cnt2 = sec->size / 4;
                          for (uint64_t k = 0; k < cnt2; k++) {
                              uint32_t ent; memcpy(&ent, base + k*4, 4);
                              if (ent <= 0x944ac4 && (uint64_t)ent > (uint64_t)entry) entry = ent;
                          }
                      }
                  }
              }
              lp += sc->cmdsize;
          }
          if (entry) {
              CLOG("[sbhome] SBStaticInitializer entry=mh+%#llx (from init offsets)", (unsigned long long)entry);
              sbinit = (void*)((uintptr_t)mh + entry);
          }
        }
    }
    if (sbinit) {
        CLOG("[sbhome] hooking SBStaticInitializer entry=%p", sbinit);
        sbh_jitless_hook(sbinit, (void*)sbh_skip_sb_init);
    } else {
        CLOG("[sbhome] SBStaticInitializer entry NOT found; offset fallback mh+%#llx", (unsigned long long)off);
        sbh_jitless_hook((void*)((uintptr_t)mh + off), (void*)sbh_skip_sb_init);
    }

    // Belt & braces: neutralise the assert/abort path for EVERY caller (incl. later-loaded
    // images and shared-cache code the __DATA,__interpose table can miss). HW hooks only —
    // no memory is modified.
    {
        void* ar = dlsym(RTLD_DEFAULT, "__assert_rtn");
        if (ar) sbh_jitless_hook(ar, (void*)sbh_i_assert_rtn);
        void* ab = dlsym(RTLD_DEFAULT, "abort");
        if (ab) sbh_jitless_hook(ab, (void*)sbh_i_abort);
    }

    // Per-image fishhook rebind for the JUST-LOADED SpringBoard image: the global
    // rebind_symbols ran before this image existed, so its symbol tables were never
    // patched. rebind_symbols_image patches THIS image before its initializers run.
    {
        struct rebinding rb2[] = {
            { "SecTaskCopyValueForEntitlement", (void*)sbh_SecTaskCopyValueForEntitlement, (void**)&g_orig_SecTaskCopyValueForEntitlement },
            { "SecTaskGetPlatformBinary",       (void*)sbh_SecTaskGetPlatformBinary,       NULL },
            { "csops",                          (void*)sbh_csops,                          (void**)&g_orig_csops },
            { "csops_audittoken",               (void*)sbh_csops_audittoken,               (void**)&g_orig_csops_audittoken },
        };
        int rr2 = rebind_symbols_image((void*)mh, slide, rb2, 4);
        CLOG("[sbhome] rebind_symbols_image(SpringBoard)=%d", rr2);
    }
}
static void sbh_prog(const char* fmt, ...);
static void sbh_prog(const char* fmt, ...) {
    char buf[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    write(2, "[KAGURA] ", 9); write(2, buf, n);
    static int fd = -1;
    if (fd < 0) {
        char p[512];
        snprintf(p, sizeof(p), "%s/progress.txt", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
        fd = open(p, O_WRONLY|O_CREAT|O_APPEND, 0644);
    }
    if (fd >= 0) write(fd, buf, n);
}

static bool sbh_os_variant_has_internal_content(const char* subsystem) { return true; }
extern int KGGuestUIHandleExit(int code);
static void sbh_die(const char* what) {
    if (KGGuestUIHandleExit(1)) return;   /* guest UI is launching: unwind instead of dying */
    sbh_prog("[prog] %s called\n", what);
    write(2, "[KAGURA] ", 9); write(2, what, strlen(what)); write(2, " called\n", 8);
    void* bt[40]; int f = backtrace(bt, 40);
    for (int i = 0; i < f && i < 20; i++) {
        Dl_info di; memset(&di, 0, sizeof(di));
        const char* img = "?";
        if (dladdr(bt[i], &di) && di.dli_fname) { const char* p = strrchr(di.dli_fname, '/'); img = p ? p+1 : di.dli_fname; }
        char buf[192];
        int m = snprintf(buf, sizeof(buf), "[KAGURA]   bt %2d %-26s %s %p\n", i, img, di.dli_sname ? di.dli_sname : "-", bt[i]);
        write(2, buf, m); sbh_prog("%s", buf);
    }
    _exit(0);
}
static void sbh_abort(void) { sbh_die("abort"); }
static void sbh__exit(int c) { sbh_die("_exit"); }
static void sbh_assert_rtn(const char* fn, const char* file, int line, const char* msg) {
    WW("[assert] ignored\n");
    return;   /* return instead of aborting: lets SpringBoard finish its initializers */
}
// SpringBoard's static initializers can call exit() when a precondition fails; log the caller.
static void sbh_exit(int code) {
    if (KGGuestUIHandleExit(code)) return;   /* guest UI is launching: unwind instead of dying */
    char buf[192];
    int n = snprintf(buf, sizeof(buf), "[KAGURA] exit(%d) called\n", code);
    write(2, buf, n);
    void* bt[40]; int f = backtrace(bt, 40);
    for (int i = 0; i < f && i < 20; i++) {
        Dl_info di; memset(&di, 0, sizeof(di));
        const char* img = "?";
        if (dladdr(bt[i], &di) && di.dli_fname) { const char* p = strrchr(di.dli_fname, '/'); img = p ? p+1 : di.dli_fname; }
        int m = snprintf(buf, sizeof(buf), "[KAGURA]   exitbt %2d %-26s %s %p\n", i, img,
                         di.dli_sname ? di.dli_sname : "-", bt[i]);
        write(2, buf, m);
    }
    _exit(code);
}
// SpringBoard's SBStaticInitializer asserts `platformBinary`; a stock app is not one.
static bool sbh_SecTaskGetPlatformBinary(void* task) { return true; }
// SpringBoardHome's SBStaticInitializer asserts `platformBinary`, which is derived from the
// "platform-application" entitlement. Our device build is signed with an empty entitlement set,
// so answer directly. (Unknown keys return NULL — identical to the current 1/12 state.)
static CFTypeRef (*g_orig_SecTaskCopyValueForEntitlement)(void*, CFStringRef, CFErrorRef*);

// ---- dyld __DATA,__interpose: works with chained fixups, no code patching (device-safe) ----
extern int csops(int, unsigned int, void*, size_t);
extern void __assert_rtn(const char*, const char*, int, const char*);
static void (*g_real_assert_rtn)(const char*, const char*, int, const char*);
static int g_in_assert;
extern int getpid(void);
extern void abort(void);
static void (*g_real_abort)(void);
static volatile int g_in_abort;
static void sbh_i_abort(void) {
    /* returning from abort() lets __assert_rtn's caller continue past the assertion */
    WW("[KAGURA] abort ignored\n");
    g_in_abort++;
    if (g_in_abort > 8 && g_real_abort) g_real_abort();
}
static int (*g_real_getpid)(void);
static int sbh_i_getpid(void) { WW("[interpose] getpid called\n"); return g_real_getpid ? g_real_getpid() : 1; }
static void sbh_i_assert_rtn(const char* fn, const char* file, int line, const char* msg) {
    /* do not die: let the caller continue past the assertion when we are the ones being asserted */
    CLOG("[KAGURA] assert %s:%d fn=%s msg=%s", file ?: "-", line, fn ?: "-", msg ?: "-");
    if (g_in_assert >= 64 && g_real_assert_rtn) { g_real_assert_rtn(fn, file, line, msg); return; }
    g_in_assert++;
    write(2, "[KAGURA] assert ignored\n", 25);
    g_in_assert--;
    return;
}
extern int csops_audittoken(int, unsigned int, void*, size_t, void*);
typedef struct { const void* replacement; const void* replacee; } sbh_interpose_t;
static void sbh_bindfs_init(void);
static int sbh_fs_openat(int, const char*, int, ...);
static int sbh_fs_faccessat(int, const char*, int, int);
static int sbh_fs_fstatat(int, const char*, struct stat*, int);
static int sbh_fs_statfs(const char*, struct statfs*);
static ssize_t sbh_fs_readlinkat(int, const char*, char*, size_t);
static DIR* sbh_fs_opendir(const char*);
static int sbh_fs_mkdir(const char*, mode_t);
static int sbh_fs_unlinkat(int, const char*, int);
static int sbh_fs_renameat(int, const char*, int, const char*);


// Every new thread must get the HW breakpoints before it runs user code, otherwise JIT-less hooks
// silently do not fire on dispatch worker threads (which is where SpringBoard's asserts happen).
struct sbh_pc_arg { void* (*fn)(void*); void* arg; };
static int (*g_real_pthread_create)(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*);
// The FrontBoardServices assert runs inside a dispatch_sync'd block on a worker thread, which never
// has our HW breakpoints. Running the block inline on the caller's thread makes our hooks apply.
extern void dispatch_sync(dispatch_queue_t, dispatch_block_t);
static void (*g_real_dispatch_sync)(dispatch_queue_t, dispatch_block_t);
static void sbh_i_dispatch_sync(dispatch_queue_t q, dispatch_block_t b) {
    if (KGRGetenv("KAGURA_SYNCINLINE")) {
        CLOG("[sy] dispatch_sync inline");
        b();
        return;
    }
    if (g_real_dispatch_sync && (void*)g_real_dispatch_sync != (void*)sbh_i_dispatch_sync) g_real_dispatch_sync(q, b);
    else b();
}
extern void dispatch_async(dispatch_queue_t, dispatch_block_t);
static void (*g_real_dispatch_async)(dispatch_queue_t, dispatch_block_t);
static void sbh_i_dispatch_async(dispatch_queue_t q, dispatch_block_t b) {
    if (KGRGetenv("KAGURA_ASYNCLINEL")) { CLOG("[sy] dispatch_async inline"); b(); return; }
    if (g_real_dispatch_async && (void*)g_real_dispatch_async != (void*)sbh_i_dispatch_async) g_real_dispatch_async(q, b);
    else b();
}static void* sbh_pc_tramp(void* p) {
    sbh_apply_debug_state();
    struct sbh_pc_arg* a = (struct sbh_pc_arg*)p;
    void* (*fn)(void*) = a->fn; void* arg = a->arg; free(a);
    return fn(arg);
}
static int sbh_i_pthread_create(pthread_t* t, const pthread_attr_t* at, void* (*fn)(void*), void* arg) {
    CLOG("[pc] pthread_create fn=%p hooks=%d", (void*)fn, g_hook_count);
    struct sbh_pc_arg* a = (struct sbh_pc_arg*)malloc(sizeof(*a));
    a->fn = fn; a->arg = arg;
    if (g_real_pthread_create && (void*)g_real_pthread_create != (void*)sbh_i_pthread_create)
        return g_real_pthread_create(t, at, sbh_pc_tramp, a);
    return pthread_create(t, at, sbh_pc_tramp, a);
}

static int (*g_real_csops)(int, unsigned int, void*, size_t);
static int sbh_i_csops(int pid, unsigned int ops, void* addr, size_t size) {
    int r;
    if (g_real_csops && (void*)g_real_csops != (void*)sbh_i_csops)
        r = g_real_csops(pid, ops, addr, size);
    else
        r = (int)syscall(169 /*SYS_csops*/, pid, ops, addr, size);
    if (ops == 0 /*CS_OPS_STATUS*/ && addr && size >= 4) *(uint32_t*)addr |= 0x04000000u | 1u;
    return r;
}
static int (*g_real_csops_at)(int, unsigned int, void*, size_t, void*);
static int sbh_i_csops_at(int pid, unsigned int ops, void* addr, size_t size, void* tok) {
    int r;
    if (g_real_csops_at && (void*)g_real_csops_at != (void*)sbh_i_csops_at)
        r = g_real_csops_at(pid, ops, addr, size, tok);
    else
        r = (int)syscall(170 /*SYS_csops_audittoken*/, pid, ops, addr, size, tok);
    if (ops == 0 && addr && size >= 4) *(uint32_t*)addr |= 0x04000000u | 1u;
    return r;
}
static CFTypeRef (*g_real_SecTaskCopyValueForEntitlement)(void*, CFStringRef, CFErrorRef*);
static CFTypeRef sbh_i_SecTaskCopyValueForEntitlement(void* t, CFStringRef e, CFErrorRef* err) {
    if (e && CFGetTypeID(e) == CFStringGetTypeID()) {
        if (KGRGetenv("KAGURA_ENTALL")) {
            CLOG("[ent] %@ -> true (all)", e);
            return kCFBooleanTrue;
        }
        if (CFEqual(e, CFSTR("platform-application"))) return kCFBooleanTrue;
        if (CFEqual(e, CFSTR("get-task-allow")))       return kCFBooleanTrue;
    }
    return g_real_SecTaskCopyValueForEntitlement ? g_real_SecTaskCopyValueForEntitlement(t, e, err) : NULL;
}
__attribute__((constructor(101))) static void sbh_probe_names(void) {
    const char* names[] = {"csops","_csops","__csops","csops_audittoken","_csops_audittoken",
                           "abort","__assert_rtn","getpid","SecTaskGetPlatformBinary",
                           "proc_pidinfo","proc_pidpath", NULL};
    for (int i = 0; names[i]; i++) {
        void* d = dlsym(RTLD_DEFAULT, names[i]);
        char b[128];
        int n = snprintf(b, sizeof(b), "[probe] %s -> %p\n", names[i], d);
        write(2, b, n);
    }
}
__attribute__((constructor(101))) static void sbh_resolve_reals(void) {
    g_real_csops    = (int(*)(int,unsigned int,void*,size_t))dlsym(RTLD_NEXT, "csops");
    g_real_csops_at = (int(*)(int,unsigned int,void*,size_t,void*))dlsym(RTLD_NEXT, "csops_audittoken");
    g_real_SecTaskCopyValueForEntitlement = (CFTypeRef(*)(void*,CFStringRef,CFErrorRef*))dlsym(RTLD_NEXT, "SecTaskCopyValueForEntitlement");
    g_real_pthread_create = (int(*)(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*))dlsym(RTLD_NEXT, "pthread_create");
    g_real_dispatch_sync = (void(*)(dispatch_queue_t,dispatch_block_t))dlsym(RTLD_NEXT, "dispatch_sync");
    g_real_dispatch_async = (void(*)(dispatch_queue_t,dispatch_block_t))dlsym(RTLD_NEXT, "dispatch_async");
}
static const sbh_interpose_t sbh_interposes[] __attribute__((used))
__attribute__((section("__DATA,__interpose"))) = {
    { (const void*)sbh_i_csops,                         (const void*)csops },
    { (const void*)sbh_i_csops_at,                      (const void*)csops_audittoken },
    { (const void*)sbh_i_SecTaskCopyValueForEntitlement,(const void*)SecTaskCopyValueForEntitlement },
    { (const void*)sbh_i_assert_rtn,                    (const void*)__assert_rtn },
    { (const void*)sbh_fs_openat,                       (const void*)openat },
    { (const void*)sbh_fs_faccessat,                    (const void*)faccessat },
    { (const void*)sbh_fs_fstatat,                      (const void*)fstatat },
    { (const void*)sbh_fs_statfs,                       (const void*)statfs },
    { (const void*)sbh_fs_readlinkat,                   (const void*)readlinkat },
    { (const void*)sbh_fs_opendir,                      (const void*)opendir },
    { (const void*)sbh_fs_mkdir,                        (const void*)mkdir },
    { (const void*)sbh_fs_unlinkat,                     (const void*)unlinkat },
    { (const void*)sbh_fs_renameat,                     (const void*)renameat },
    { (const void*)sbh_i_getpid,                        (const void*)getpid },
    { (const void*)sbh_i_abort,                         (const void*)abort },
    { (const void*)sbh_i_pthread_create,                (const void*)pthread_create },
};
// csops(CS_OPS_STATUS) -> pretend CS_PLATFORM_BINARY
#define KG_CS_OPS_STATUS 0u
#define KG_CS_PLATFORM_BINARY 0x00000400u
static int (*g_orig_csops)(int, unsigned int, void*, unsigned long);
static int sbh_csops(int pid, unsigned int ops, void* addr, unsigned long size) {
    static int logged = 0; if (!logged) { logged = 1; CLOG("[csops] sbh_csops called! ops=%u size=%lu", ops, size); }
    int r = g_orig_csops ? g_orig_csops(pid, ops, addr, size) : -1;
    if (ops == KG_CS_OPS_STATUS && addr && size >= 4) *(uint32_t*)addr |= KG_CS_PLATFORM_BINARY;
    return r;
}
static int (*g_orig_csops_audittoken)(int, unsigned int, void*, unsigned long, void*);
static int sbh_csops_audittoken(int pid, unsigned int ops, void* addr, unsigned long size, void* tok) {
    static int logged = 0; if (!logged) { logged = 1; CLOG("[csops] sbh_csops_audittoken called! ops=%u size=%lu", ops, size); }
    int r = g_orig_csops_audittoken ? g_orig_csops_audittoken(pid, ops, addr, size, tok) : -1;
    if (ops == KG_CS_OPS_STATUS && addr && size >= 4) *(uint32_t*)addr |= KG_CS_PLATFORM_BINARY;
    return r;
}
static int (*g_orig_proc_pidinfo)(int, int, uint64_t, void*, int);
static const char* sbh_proc_pidpath(int pid, void* buf, uint32_t size);
static int (*g_orig_BSSelfTaskHasEntitlement)(CFStringRef);
static int sbh_BSSelfTaskHasEntitlement(CFStringRef e) {
    if (e && CFGetTypeID(e) == CFStringGetTypeID()) {
        if (CFEqual(e, CFSTR("platform-application"))) return 1;
        if (CFEqual(e, CFSTR("get-task-allow")))       return 1;
    }
    return g_orig_BSSelfTaskHasEntitlement ? g_orig_BSSelfTaskHasEntitlement(e) : 0;
}
static int (*g_orig_BSSelfTaskHasEntitlementValue)(CFStringRef, void*);
static int sbh_BSSelfTaskHasEntitlementValue(CFStringRef e, void* out) {
    if (e && CFGetTypeID(e) == CFStringGetTypeID() && CFEqual(e, CFSTR("platform-application"))) return 1;
    return g_orig_BSSelfTaskHasEntitlementValue ? g_orig_BSSelfTaskHasEntitlementValue(e, out) : 0;
}
typedef CFTypeRef (*SecTaskCopyValueForEntitlement_t)(void*, CFStringRef, CFErrorRef*);
static CFTypeRef sbh_SecTaskCopyValueForEntitlement(void* task, CFStringRef ent, CFErrorRef* err) {
    if (ent && CFGetTypeID(ent) == CFStringGetTypeID()) {
        static int n = 0; if (n < 12) { n++; CLOG("[fhs] SecTask entitlement query: %p", ent); }
        if (CFEqual(ent, CFSTR("platform-application"))) return kCFBooleanTrue;
    }
    if (g_orig_SecTaskCopyValueForEntitlement)
        return g_orig_SecTaskCopyValueForEntitlement(task, ent, err);
    SecTaskCopyValueForEntitlement_t orig =
        (SecTaskCopyValueForEntitlement_t)trampFor("SecTaskCopyValueForEntitlement");
    return orig ? orig(task, ent, err) : NULL;
}
static uint64_t sbh_IOHIDEventGetIntegerValueWithOptions(void* ev, uint32_t field, uint32_t opts) { return 0; }
static uint64_t sbh_IOHIDEventGetIntegerValue(void* ev, uint32_t field) { return 0; }
static int sbh_IOHIDEventGetType(void* ev) { return 0; }
// The simulator cannot service a second HID event system client; creating/arming one faults
// inside IOKit (__IOHIDEventSystemClientQueueCallback). Neutralise creation and callbacks.
static void* sbh_IOHIDEventSystemClientQueueCallback(void* ctx, void* data, unsigned long size, int type, unsigned int gen) { return NULL; }
static void* sbh_IOHIDEventSystemClientCreate(void* a) { return NULL; }
static void* sbh_IOHIDEventSystemClientCreateWithType(void* a, int t, void* b) { return NULL; }
static void  sbh_IOHIDEventSystemClientScheduleWithRunLoop(void* c, void* rl, void* mode) { }
static void  sbh_IOHIDEventSystemClientRegisterEventCallback(void* c, void* cb, void* ctx) { }
static void  sbh_IOHIDEventSystemClientUnscheduleWithRunLoop(void* c, void* rl, void* mode) { }
// game-controller HID observer registration is irrelevant here and faults (SIGBUS) in our hosted app
static void sbh_IOHIDManagerSetDeviceMatchingMultiple(void* mgr, void* matching) { }
static void sbh_IOHIDManagerSetDeviceMatching(void* mgr, void* matching) { }
static void sbh_os_unfair_lock_assert_owner(void) { }
static void sbh_os_unfair_lock_assert_not_owner(void) { }

static void install_springboardts_parity(void) {
    CLOG("[hook] parity begin");
    if (KGRGetenv("KAGURA_OSVARIANT")) hookCFunc("os_variant_has_internal_content", (void*)sbh_os_variant_has_internal_content);
    hookCFunc("SecTaskGetPlatformBinary", (void*)sbh_SecTaskGetPlatformBinary);

    /* assertions are neutralised via __DATA,__interpose (see sbh_i_assert_rtn) --
       never by patching libsystem code in place: executing a modified system page is a
       CODESIGNING kill on device. */

    if (KGRGetenv("KAGURA_HIDHOOK")) {
        hookCFunc("SecTaskCopyValueForEntitlement", (void*)sbh_SecTaskCopyValueForEntitlement);
        hookCFunc("IOHIDEventGetIntegerValueWithOptions", (void*)sbh_IOHIDEventGetIntegerValueWithOptions);
        hookCFunc("IOHIDEventGetIntegerValue", (void*)sbh_IOHIDEventGetIntegerValue);
        hookCFunc("__IOHIDEventSystemClientQueueCallback", (void*)sbh_IOHIDEventSystemClientQueueCallback);
        hookCFunc("IOHIDEventSystemClientScheduleWithRunLoop", (void*)sbh_IOHIDEventSystemClientScheduleWithRunLoop);
        hookCFunc("IOHIDEventSystemClientRegisterEventCallback", (void*)sbh_IOHIDEventSystemClientRegisterEventCallback);
        hookCFunc("IOHIDEventSystemClientUnscheduleWithRunLoop", (void*)sbh_IOHIDEventSystemClientUnscheduleWithRunLoop);
    }
    if (KGRGetenv("KAGURA_EXITHOOK")) {
        hookCFunc("exit", (void*)sbh_exit);
        hookCFunc("abort", (void*)sbh_abort);
        hookCFunc("_exit", (void*)sbh__exit);
    }
    CLOG("[hook] parity done");
}

// step 1: proper lock-screen disable (SpringBoardTS parity)
static void set_springboard_defaults(void) {
    NSUserDefaults* d = [[NSUserDefaults alloc] initWithSuiteName:@"com.apple.springboard"];
    if (!d) { CLOG("[def] no defaults"); return; }
    [d setBool:YES forKey:@"SBDontLockAfterCrash"];
    [d setBool:YES forKey:@"SBDontLockEver"];
    BOOL ok = [d synchronize];
    CLOG("[def] SBDontLockEver=%d SBDontLockAfterCrash=%d sync=%d", [d boolForKey:@"SBDontLockEver"], [d boolForKey:@"SBDontLockAfterCrash"], ok);
}


// dump a backtrace from a signal handler (works even when no crash report is produced)
static void sbh_crash_handler(int sig, siginfo_t* info, void* uap) {
    char path[512];
    const char* tmp = getenv("TMPDIR"); if (!tmp) tmp = "/tmp";
    char cpath[512];
    snprintf(cpath, sizeof(cpath), "%s/progress.txt", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    int fd = open(cpath, O_WRONLY|O_CREAT|O_APPEND, 0644);
    char hdr[256];
    int n1 = snprintf(hdr, sizeof(hdr), "\n=== SIGNAL %d addr=%p ===\n", sig, info ? info->si_addr : NULL);
    if (fd >= 0) write(fd, hdr, n1);
    if (g_last_tweak_name[0]) {
        const char *home = getenv("HOME");
        if (home) {
            char marker[640];
            int mn = snprintf(marker, sizeof(marker), "%s/Documents/tweaks/.kagura_pending", home);
            int mf = open(marker, O_WRONLY|O_CREAT|O_TRUNC, 0644);
            if (mf >= 0) { write(mf, g_last_tweak_name, strlen(g_last_tweak_name)); close(mf); }
        }
    }
    write(2, "[KAGURA] ", 9); write(2, hdr, n1);
    void* frames[80];
    int n = backtrace(frames, 80);
    for (int i = 0; i < n; i++) {
        Dl_info di; memset(&di, 0, sizeof(di));
        uintptr_t pc = (uintptr_t)frames[i];
        const char* img = "?";
        if (dladdr(frames[i], &di) && di.dli_fname) {
            const char* p = strrchr(di.dli_fname, '/');
            img = p ? p + 1 : di.dli_fname;
        }
        char line[256];
        uintptr_t base = (uintptr_t)di.dli_fbase;
        int m = snprintf(line, sizeof(line), "%2d  %-24s pc=%#llx  off=%#llx  sym=%s\n",
                         i, img, (unsigned long long)pc,
                         (unsigned long long)(base ? pc - base : 0),
                         (di.dli_sname ? di.dli_sname : "-"));
        if (fd >= 0) write(fd, line, m);
        if (i < 16) { write(2, "[KAGURA] ", 9); write(2, line, m); }
        if (img && strstr(img, "SpringBoard") && fd >= 0) {
            uintptr_t start = pc > 96 ? pc - 96 : 0;
            char db[1400]; int p2 = snprintf(db, sizeof(db), "DUMP %s %#llx ", img, (unsigned long long)start);
            for (int k = 0; k < 400 && p2 < (int)sizeof(db)-8; k++)
                p2 += snprintf(db + p2, sizeof(db) - p2, "%02x", *(unsigned char*)(start + k));
            p2 += snprintf(db + p2, sizeof(db) - p2, "\n");
            write(fd, db, p2);
        }
    }
    if (fd >= 0) close(fd);
    signal(sig, SIG_DFL);
    raise(sig);
}
static void install_crash_handler(void) {
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sbh_crash_handler; sa.sa_flags = SA_SIGINFO;
    for (int sig = 1; sig < 32; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        sigaction(sig, &sa, NULL);
    }
    CLOG("[crash] handlers installed");
}

// ---------------- a1 mode: normal UIKit scene, then host SpringBoard's home screen ----------------
@interface KGA1SceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow* window;
@end

@implementation KGA1SceneDelegate
- (void)scene:(UIScene*)scene willConnectToSession:(UISceneSession*)session options:(UISceneConnectionOptions*)opts {
    CLOG("[a1] willConnect role=%@ sceneClass=%@", session.role, NSStringFromClass([scene class]));
    if (![scene isKindOfClass:[UIWindowScene class]]) { CLOG("[a1] scene is not UIWindowScene"); return; }
    UIWindowScene* ws = (UIWindowScene*)scene;
    self.window = [[UIWindow alloc] initWithWindowScene:ws];
    self.window.frame = ws.coordinateSpace.bounds;
    self.window.backgroundColor = nil;
    [self.window makeKeyAndVisible];
    CLOG("[a1] window=%p frame=%p", self.window, NSStringFromCGRect(self.window.frame));

    Class ic = NSClassFromString(@"SBIconController");
    CLOG("[a1] SBIconController=%p", ic);
    if (ic) {
        SEL ss = sel_registerName("sharedInstance");
        id home = [ic respondsToSelector:ss] ? ((id(*)(id,SEL))objc_msgSend)(ic, ss) : nil;
        CLOG("[a1] SBIconController.sharedInstance=%p", home);
        if (home) {
            const char* sels[] = {"homeScreenViewController", "iconListView", "contentView", "view", NULL};
            for (int i = 0; sels[i]; i++) {
                SEL s2 = sel_registerName(sels[i]);
                if ([home respondsToSelector:s2]) {
                    id v = ((id(*)(id,SEL))objc_msgSend)(home, s2);
                    CLOG("[a1] iconController -%s => %p (%s)", sels[i], v, v ? class_getName([v class]) : "-");
                    if (v && [v isKindOfClass:[UIView class]] && !self.window.rootViewController) {
                        UIViewController* vc = [[UIViewController alloc] init];
                        vc.view.backgroundColor = [UIColor clearColor];
                        [vc.view addSubview:(UIView*)v];
                        self.window.rootViewController = vc;
                        CLOG("[a1] attached %s", sels[i]);
                        break;
                    }
                }
            }
        }
    }
    Class hs = NSClassFromString(@"SBHomeScreenViewController");
    CLOG("[a1] SBHomeScreenViewController=%p", hs);
}
@end

@interface KGA1AppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation KGA1AppDelegate
- (BOOL)application:(UIApplication*)app didFinishLaunchingWithOptions:(NSDictionary*)o {
    CLOG("[a1] didFinishLaunching appClass=%@", NSStringFromClass([app class]));
    return YES;
}
- (UISceneConfiguration*)application:(UIApplication*)app configurationForConnectingSceneSession:(UISceneSession*)s options:(UISceneConnectionOptions*)o {
    CLOG("[a1] configurationForConnecting role=%@", s.role);
    UISceneConfiguration* c = [[UISceneConfiguration alloc] initWithName:@"Default Configuration" sessionRole:s.role];
    c.delegateClass = [KGA1SceneDelegate class];
    return c;
}
@end

static void KGEarlyMark(const char* tag);
static void sbh_a1_run(int argc, char** argv) {
    KGEarlyMark("a1: calling UIApplicationMain");
    WW("[a1] UIApplicationMain with KGA1AppDelegate\n");
    UIApplicationMain(argc, argv, nil, @"KGA1AppDelegate");
}

// a2: no scene, no UIApplicationMain. Plain UIWindow + SpringBoard's own views.
static void sbh_a2_run(void) {
    WW("[a2] step1: window\n");
    UIWindow* w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[UIViewController alloc] init];
    root.view.backgroundColor = [UIColor colorWithRed:0.10 green:0.12 blue:0.20 alpha:1.0];
    w.rootViewController = root;
    [w makeKeyAndVisible];
    CLOG("[a2] step1 done window=%p", w);

    WW("[a2] step2: SBIconController full init\n");
    Class icc = NSClassFromString(@"SBIconController");
    id ic = nil;
    if (icc) {
        SEL initSel = sel_registerName("initWithApplicationController:applicationPlaceholderController:analyticsClient:iconRepository:lockScreenCoordinator:");
        @try {
            ic = ((id(*)(id,SEL,id,id,id,id,id))objc_msgSend)([icc alloc], initSel, nil, nil, nil, nil, nil);
        } @catch (NSException* e) { CLOG("[a2] step2 init threw: %@", e.reason); }
    }
    CLOG("[a2] step2 done iconController=%p (%s)", ic, ic?class_getName([ic class]):"-");

    id model = nil, folder = nil;
    if (ic) {
        @try { model = ((id(*)(id,SEL))objc_msgSend)(ic, sel_registerName("iconModel")); } @catch (NSException* e) {}
        @try { folder = ((id(*)(id,SEL))objc_msgSend)(ic, sel_registerName("rootFolder")); } @catch (NSException* e) {}
        CLOG("[a2] step2 model=%p (%s) folder=%p (%s)", model, model?class_getName([model class]):"-",
             folder, folder?class_getName([folder class]):"-");
        if (model && [model respondsToSelector:sel_registerName("icons")]) {
            id arr = nil; @try { arr = ((id(*)(id,SEL))objc_msgSend)(model, sel_registerName("icons")); } @catch (NSException* e) {}
            CLOG("[a2] step2 model.icons=%lu", (unsigned long)[arr count]);
        }
    }

    WW("[a2] step3: SBRootFolderController\n");
    Class rfc = NSClassFromString(@"SBRootFolderController");
    id r = nil;
    if (rfc) {
        SEL is1 = sel_registerName("initWithFolder:");
        if (folder && [rfc instancesRespondToSelector:is1]) {
            @try { r = ((id(*)(id,SEL,id))objc_msgSend)([rfc alloc], is1, folder); CLOG("[a2] rfc initWithFolder"); } @catch (NSException* e) { CLOG("[a2] initWithFolder threw"); }
        }
        if (!r) { @try { r = ((id(*)(id,SEL))objc_msgSend)([rfc alloc], sel_registerName("init")); } @catch (NSException* e) {} }
    }
    CLOG("[a2] step3 done rfc=%p (%s)", r, r?class_getName([r class]):"-");

    WW("[a2] step4: attach + layout + capture\n");
    UIView* hv = nil;
    if (r) { @try { hv = ((id(*)(id,SEL))objc_msgSend)(r, sel_registerName("view")); } @catch (NSException* e) {} }
    if (!hv) {
        Class hs = NSClassFromString(@"SBHomeScreenViewController");
        if (hs) { @try { id hvc = ((id(*)(id,SEL))objc_msgSend)([hs alloc], sel_registerName("init"));
                        hv = ((id(*)(id,SEL))objc_msgSend)(hvc, sel_registerName("view")); } @catch (NSException* e) {} }
    }
    CLOG("[a2] hostView=%p (%s)", hv, hv?class_getName([hv class]):"-");
    if (hv) {
        hv.frame = root.view.bounds;
        hv.autoresizingMask = UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
        [root.view addSubview:hv];
        [hv setNeedsLayout]; [hv layoutIfNeeded];
    }
    [root.view setNeedsLayout]; [root.view layoutIfNeeded];
    CLOG("[a2] root subviews=%lu", (unsigned long)root.view.subviews.count);
    for (UIView* sv in root.view.subviews) {
        CLOG("[a2] sub %s xy=%.0f,%.0f wh=%.0f,%.0f subviews=%lu", class_getName([sv class]),
             sv.frame.origin.x, sv.frame.origin.y, sv.frame.size.width, sv.frame.size.height, (unsigned long)sv.subviews.count);
        if (sv.layer) { NSString* f=[NSString stringWithFormat:@"a2-%s.png",class_getName([sv class])];
                        capture_layer_to(sv.layer,f); CLOG("[a2] captured %s",(const char*)[f UTF8String]); }
        for (UIView* s2 in sv.subviews) {
            CLOG("[a2]  - %s xy=%.0f,%.0f wh=%.0f,%.0f subviews=%lu", class_getName([s2 class]),
                 s2.frame.origin.x, s2.frame.origin.y, s2.frame.size.width, s2.frame.size.height, (unsigned long)s2.subviews.count);
            if (s2.layer) { NSString* f=[NSString stringWithFormat:@"a2-%s.png",class_getName([s2 class])];
                            capture_layer_to(s2.layer,f); CLOG("[a2] captured %s",(const char*)[f UTF8String]); }
        }
    }
    if (hv && hv.layer) capture_layer_to(hv.layer, @"a2home.png");
    CLOG("[a2] done");
}

// ---------------- JIT test/自前コード実行 ----------------
#include <sys/mman.h>
#include <ptrauth.h>
typedef unsigned long long sbh_mv_addr_t;
typedef unsigned long long sbh_mv_size_t;
static int (*g_mv_allocate)(unsigned int, sbh_mv_addr_t*, sbh_mv_size_t, int) = NULL;
static int (*g_mv_protect)(unsigned int, sbh_mv_addr_t, sbh_mv_size_t, int, int) = NULL;
static int  (*g_jit_supported)(void) = NULL;
static void (*g_jit_protect)(int)   = NULL;
static int sbh_jit_test(void) {
    if (!g_jit_supported) {
        g_jit_supported = (int(*)(void))dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_supported_np");
        g_jit_protect   = (void(*)(int))dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np");
    }
    size_t pg = 0x4000;
    {
        uint32_t realSt = 0;
        long kr0 = syscall(169 /*csops*/, getpid(), 0 /*CS_OPS_STATUS*/, &realSt, 4u);
        CLOG("[jit] REAL csops status=%#x (rc=%ld) CS_DEBUGGED=%d CS_VALID=%d CS_PLATFORM=%d",
             realSt, kr0, (realSt>>28)&1, realSt&1, (realSt>>26)&1);
    }
    uint8_t* p = (uint8_t*)mmap(NULL, pg, PROT_READ|PROT_WRITE|PROT_EXEC,
                                MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0);
    if (p == MAP_FAILED) {
        CLOG("[jit] mmap MAP_JIT failed errno=%d; trying mach_vm_allocate VM_FLAGS_MAP_JIT", errno);
#if defined(__APPLE__)
        if (!g_mv_allocate) {
            g_mv_allocate = (int(*)(unsigned int,sbh_mv_addr_t*,sbh_mv_size_t,int))dlsym(RTLD_DEFAULT, "mach_vm_allocate");
            g_mv_protect  = (int(*)(unsigned int,sbh_mv_addr_t,sbh_mv_size_t,int,int))dlsym(RTLD_DEFAULT, "mach_vm_protect");
        }
        CLOG("[jit] mach_vm syms alloc=%p protect=%p", g_mv_allocate, g_mv_protect);
        sbh_mv_addr_t a = 0;
        if (g_mv_allocate) {
            int kr = g_mv_allocate(mach_task_self(), &a, pg, 0x1 /*ANYWHERE*/ | 0x8000 /*MAP_JIT*/);
            CLOG("[jit] mach_vm_allocate(MAP_JIT) kr=%d addr=%#llx", kr, (unsigned long long)a);
            if (kr != 0) { a = 0; kr = g_mv_allocate(mach_task_self(), &a, pg, 0x1); CLOG("[jit] mach_vm_allocate(plain) kr=%d addr=%#llx", kr, (unsigned long long)a); }
            if (kr == 0 && g_mv_protect) {
                int p1 = g_mv_protect(mach_task_self(), a, pg, 0, 0x1|0x2);
                uint32_t code[] = { 0x52800540u, 0xD65F03C0u };
                memcpy((void*)(uintptr_t)a, code, sizeof(code));
                sys_icache_invalidate((void*)(uintptr_t)a, sizeof(code));
                int p2 = g_mv_protect(mach_task_self(), a, pg, 0, 0x1|0x4);
                CLOG("[jit] protect rw=%d rx=%d", p1, p2);
                int rr = -1;
                void* raw = (void*)(uintptr_t)a;
                void* signed_fn = ptrauth_sign_unauthenticated(raw, ptrauth_key_function_pointer, 0);
                CLOG("[jit] calling signed fn %p (raw %p)", signed_fn, raw);
                @try { rr = ((int(*)(void))signed_fn)(); } @catch (NSException* e) { CLOG("[jit] threw"); }
                CLOG("[jit] mach path called generated code -> %d (expect 42)", rr);
            }
        }
#endif
        return -1;
    }
    CLOG("[jit] mmap ok %p supported=%d protect=%p", p, g_jit_supported?g_jit_supported():-1, g_jit_protect);
    if (g_jit_protect) g_jit_protect(0);
    uint32_t code[] = { 0x52800540u, 0xD65F03C0u };   // mov w0,#42 ; ret
    memcpy(p, code, sizeof(code));
    sys_icache_invalidate(p, sizeof(code));
    if (g_jit_protect) g_jit_protect(1);
    int r = -1;
    @try { r = ((int(*)(void))p)(); } @catch (NSException* e) { CLOG("[jit] call threw"); }
    CLOG("[jit] called generated code -> %d (expect 42)", r);
    return r;
}

// ---- iOS 26/27 universal JIT protocol (TXM/SPTM aware, driven by an external debugger) ----
// The app executes `brk #0xf00d` with x16=1 (prepare region, x0=addr x1=len) or x16=0 (detach).
// The attached debugger catches the brk, "blesses" every 0x4000 page (RSP `M<addr>,1:69`) and
// resumes. See StikDebug/StikJIT Resources/universal.js + Sources/ScriptRunner.swift.
__attribute__((noinline, optnone, naked))
void sbh_jit26_prepare(void* addr, size_t len) {
    __asm__ volatile(
        "mov x16, #1\n"
        "brk #0xf00d\n"
        "ret\n");
}
__attribute__((noinline, optnone, naked))
void sbh_jit26_detach(void) {
    __asm__ volatile(
        "mov x16, #0\n"
        "brk #0xf00d\n"
        "ret\n");
}
// x16=3: copy `len` (x2) bytes from the app's RW buffer (x1) into the blessed RX page (x0).
// The debugger reads the source over the debug connection and writes it into the RX mapping.
__attribute__((noinline, optnone, naked))
void sbh_jit26_copy(void* dst, const void* src, size_t len) {
    __asm__ volatile(
        "mov x16, #3\n"
        "brk #0xf00d\n"
        "ret\n");
}

static int sbh_wait_csdebugged(int seconds) {
    for (int i = 0; i < seconds * 20; i++) {
        uint32_t st = 0;
        syscall(169, getpid(), 0, &st, 4u);
        if (st & (1u<<28)) return 1;      // CS_DEBUGGED
        usleep(50000);
    }
    return 0;
}

static int g_jit26_no_write = 0;
static int sbh_jit26_test(void) {
    CLOG("[jit26] waiting for CS_DEBUGGED (debugger)");
    int ok = sbh_wait_csdebugged(60);
    CLOG("[jit26] CS_DEBUGGED=%d", ok);
    if (!ok) return -1;
    size_t pg = 0x4000;
    uint8_t* p = NULL;      // RX (blessed)
    uint8_t* w = NULL;      // RW alias of the same physical pages (W^X)
    if (KGRGetenv("KAGURA_JIT26_ALIAS")) {
        char name[64]; snprintf(name, sizeof(name), "/sbhjit26_%d", (int)getpid());
        shm_unlink(name);
        int fd = shm_open(name, O_RDWR|O_CREAT|O_EXCL, 0600);
        CLOG("[jit26] shm fd=%d errno=%d", fd, errno);
        if (fd >= 0) {
            ftruncate(fd, pg);
            w = (uint8_t*)mmap(NULL, pg, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
            p = (uint8_t*)mmap(NULL, pg, PROT_READ|PROT_EXEC,  MAP_SHARED, fd, 0);
            CLOG("[jit26] rw alias=%p rx alias=%p errno=%d", w, p, errno);
            if (!w || w == MAP_FAILED || !p || p == MAP_FAILED) { w = NULL; p = NULL; }
        }
    }
    if (!w && KGRGetenv("KAGURA_JIT26_REQ")) {
        void* got = NULL;
        __asm__ volatile("mov x16, #1\n" "mov x0, #0\n" "mov x1, %1\n"
                         "brk #0xf00d\n" "mov %0, x0\n"
                         : "=r"(got) : "r"(pg) : "x0","x1","x16","memory");
        CLOG("[jit26] debugger-allocated RX = %p", got);
        w = p = (uint8_t*)got;
        // write the payload into a normal RW buffer and have the debugger copy it into the RX page
        uint32_t code[] = { 0x52800540u, 0xD65F03C0u };   // mov w0,#42 ; ret
        void* rwbuf = mmap(NULL, pg, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
        memcpy(rwbuf, code, sizeof(code));
        sys_icache_invalidate(rwbuf, sizeof(code));
        CLOG("[jit26] copying %zu bytes %p -> %p via debugger", sizeof(code), rwbuf, p);
        sbh_jit26_copy(p, rwbuf, sizeof(code));
        g_jit26_no_write = 1;
    }
    if (!w) {
        p = (uint8_t*)mmap(NULL, pg, PROT_READ|PROT_WRITE|PROT_EXEC,
                           MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0);
        if (p == MAP_FAILED) {
            CLOG("[jit26] mmap MAP_JIT failed errno=%d; using plain RW mapping", errno);
            p = (uint8_t*)mmap(NULL, pg, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
        }
        w = p;
        CLOG("[jit26] own region=%p errno=%d", p, errno);
        if (p == MAP_FAILED) return -1;
    }
    uint32_t code[] = { 0x52800540u, 0xD65F03C0u };   // mov w0,#42 ; ret
    if (!g_jit26_no_write) {
        memcpy(w, code, sizeof(code));                // write through the RW alias
        sys_icache_invalidate(w, sizeof(code));
        CLOG("[jit26] code written via %p; asking debugger to bless RX %p", w, p);
        sbh_jit26_prepare(p, pg);                     // bless the RX alias
    }
    CLOG("[jit26] blessed (or debugger-provided); calling generated code at %p", p);
    int r = -1;
    void* f = ptrauth_sign_unauthenticated(p, ptrauth_key_function_pointer, 0);
    @try { r = ((int(*)(void))f)(); } @catch (NSException* e) {}
    CLOG("[jit26] executed -> %d (expect 42)", r);
    return r;
}


// ---- a3: put a real icon on the home screen (SpringBoard classes, no SB boot, no scene) ----
static void sbh_a3_run(void) {
    WW("[a3] start\n");
    UIWindow* w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[UIViewController alloc] init];
    root.view.backgroundColor = [UIColor colorWithRed:0.10 green:0.12 blue:0.20 alpha:1.0];
    w.rootViewController = root;
    [w makeKeyAndVisible];
    CLOG("[a3] window=%p", w);

    Class rfc = NSClassFromString(@"SBRootFolderController");
    id r = nil;
    if (rfc) { @try { r = ((id(*)(id,SEL))objc_msgSend)([rfc alloc], sel_registerName("init")); } @catch (NSException* e) { CLOG("[a3] rfc init threw %@", e.reason); } }
    CLOG("[a3] rfc=%p", r);
    UIView* rv = nil;
    if (r) { @try { rv = ((id(*)(id,SEL))objc_msgSend)(r, sel_registerName("view")); } @catch (NSException* e) {} }
    CLOG("[a3] rfc.view=%p (%s)", rv, rv?class_getName([rv class]):"-");
    id folder = nil;
    const char* fget[] = {"folder", "_folder", "rootFolder", "folderController", NULL};
    for (int fi = 0; fget[fi] && !folder; fi++) {
        SEL sg = sel_registerName(fget[fi]);
        if (r && [r respondsToSelector:sg]) { @try { folder = ((id(*)(id,SEL))objc_msgSend)(r, sg); } @catch (NSException* e) {} }
        CLOG("[a3] rfc -%s => %p", fget[fi], folder);
    }
    CLOG("[a3] folder=%p (%s)", folder, folder?class_getName([folder class]):"-");
    if (folder) {
        id icons = nil, lists = nil;
        @try { icons = ((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("icons")); } @catch (NSException* e) {}
        @try { lists = ((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("iconLists")); } @catch (NSException* e) {}
        CLOG("[a3] icons=%lu iconLists=%lu", (unsigned long)[icons count], (unsigned long)[lists count]);
        if ([lists count]) {
            id l0 = [lists objectAtIndex:0];
            CLOG("[a3] list[0]=%p (%s)", l0, class_getName([l0 class]));
            const char* fsel[] = {"firstIconList", "dock", "ignoredList", NULL};
            for (int fi = 0; fsel[fi]; fi++) {
                SEL s2 = sel_registerName(fsel[fi]);
                if ([folder respondsToSelector:s2]) {
                    id v = nil; @try { v = ((id(*)(id,SEL))objc_msgSend)(folder, s2); } @catch (NSException* e) {}
                    CLOG("[a3]  folder -%s => %p (%s)", fsel[fi], v, v?class_getName([v class]):"-");
                }
            }
        }
        id model = nil;
        @try { model = ((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("model")); } @catch (NSException* e) {}
        CLOG("[a3] model=%p (%s)", model, model?class_getName([model class]):"-");
    }
    Class icc = NSClassFromString(@"SBIconController");
    id ic = nil;
    if (icc) { @try { ic = ((id(*)(id,SEL))objc_msgSend)([icc alloc], sel_registerName("init")); } @catch (NSException* e) {} }
    CLOG("[a3] iconController=%p", ic);
    // dock icon list view -> its list model
    id dlv = nil;
    const char* dget[] = {"dockIconListView", "dockListView", NULL};
    for (int i = 0; dget[i] && !dlv; i++) {
        SEL sg = sel_registerName(dget[i]);
        if (r && [r respondsToSelector:sg]) { @try { dlv = ((id(*)(id,SEL))objc_msgSend)(r, sg); } @catch (NSException* e) {} }
        CLOG("[a3] rfc -%s => %p", dget[i], dlv);
    }
    id lmodel = nil;
    if (dlv) {
        const char* mget[] = {"model", "iconListModel", "listModel", NULL};
        for (int i = 0; mget[i] && !lmodel; i++) {
            SEL sg = sel_registerName(mget[i]);
            if ([dlv respondsToSelector:sg]) { @try { lmodel = ((id(*)(id,SEL))objc_msgSend)(dlv, sg); } @catch (NSException* e) {} }
            CLOG("[a3] dlv -%s => %p (%s)", mget[i], lmodel, lmodel?class_getName([lmodel class]):"-");
        }
    }
    CLOG("[a3] dock model=%p", lmodel);
    if (ic) {
        const char* cget[] = {"iconModel", "rootFolder", "rootFolderController", NULL};
        for (int i = 0; cget[i]; i++) {
            SEL sg = sel_registerName(cget[i]);
            if ([ic respondsToSelector:sg]) {
                id v = nil; @try { v = ((id(*)(id,SEL))objc_msgSend)(ic, sg); } @catch (NSException* e) {}
                CLOG("[a3] ic -%s => %p (%s)", cget[i], v, v?class_getName([v class]):"-");
            }
        }
    }
    Class appIcon = NSClassFromString(@"SBApplicationIcon");
    Class leaf = NSClassFromString(@"SBIcon");
    CLOG("[a3] SBApplicationIcon=%p SBIcon=%p", appIcon, leaf);
    // find the store classes
    {
        const char* stores[] = {"SBIconModelStore","SBHIconModelStore","SBIconModelMemoryStore",
                                "SBIconModelPropertyListFileStore","SBIconModelStoreMemory",
                                "SBHIconModelMemoryStore", NULL};
        for (int i = 0; stores[i]; i++) {
            Class sc = NSClassFromString([NSString stringWithUTF8String:stores[i]]);
            CLOG("[a3] store class %s = %p", stores[i], sc);
            if (sc) sbh_dump_methods(sc, stores[i]);
        }
        unsigned int cnt = 0;
        int n = objc_getClassList(NULL, 0);
        if (n > 0) {
            Class* cls = (Class*)malloc(sizeof(Class) * n);
            n = objc_getClassList(cls, n);
            for (int i = 0; i < n; i++) {
                const char* nm = class_getName(cls[i]);
                if (strstr(nm, "IconModel") && (strstr(nm, "Store") || strstr(nm, "Memory")))
                    CLOG("[a3] candidate store: %s", nm);
            }
            free(cls);
        }
        (void)cnt;
    }
    // try to stand up an icon model ourselves
    Class hm = NSClassFromString(@"SBHIconModel");
    Class im = NSClassFromString(@"SBIconModel");
    CLOG("[a3] SBHIconModel=%p SBIconModel=%p", hm, im);
    for (Class mc = hm; mc; mc = class_getSuperclass(mc)) {
        if (mc == [NSObject class]) break;
        Method mi = class_getInstanceMethod(mc, sel_registerName("initWithStore:iconRepository:"));
        if (mi) { CLOG("[a3] %s has initWithStore:iconRepository:", class_getName(mc)); break; }
    }
    if (im) {
        id mdl = nil;
        id store = nil;
        const char* storeNames[] = {"SBIconModelMemoryStore","SBIconModelPropertyListFileStore","SBDefaultIconModelStore",NULL};
        for (int i = 0; storeNames[i] && !store; i++) {
            Class sc = NSClassFromString([NSString stringWithUTF8String:storeNames[i]]);
            if (!sc) continue;
            @try { store = ((id(*)(id,SEL))objc_msgSend)([sc alloc], sel_registerName("init")); } @catch (NSException* e) { CLOG("[a3] store %s init threw", storeNames[i]); }
            CLOG("[a3] store %s instance=%p", storeNames[i], store);
        }
        SEL isel = sel_registerName("initWithStore:iconRepository:");
        if ([im instancesRespondToSelector:isel]) {
            @try { mdl = ((id(*)(id,SEL,id,id))objc_msgSend)([im alloc], isel, store, nil); } @catch (NSException* e) { CLOG("[a3] model init threw %@", e.reason); }
        }
        if (store && [store respondsToSelector:sel_registerName("setCurrentState:")]) {
            @try { ((void(*)(id,SEL,id))objc_msgSend)(store, sel_registerName("setCurrentState:"), @{}); CLOG("[a3] setCurrentState:@{}"); } @catch (NSException* e) { CLOG("[a3] setCurrentState threw"); }
        }
        CLOG("[a3] SBIconModel instance=%p", mdl);
        if (mdl) {
            @try { ((void(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("loadAllIcons")); CLOG("[a3] loadAllIcons ok"); } @catch (NSException* e) { CLOG("[a3] loadAllIcons threw %@", e.reason); }
            id rf = nil; @try { rf = ((id(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("rootFolder")); } @catch (NSException* e) {}
            CLOG("[a3] model.rootFolder=%p (%s)", rf, rf?class_getName([rf class]):"-");
            if (rf) {
                id dk = nil; @try { dk = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("dock")); } @catch (NSException* e) {}
                CLOG("[a3] rootFolder.dock=%p (%s)", dk, dk?class_getName([dk class]):"-");
                if (r) { @try { ((void(*)(id,SEL,id))objc_msgSend)(r, sel_registerName("setModel:"), mdl); CLOG("[a3] rfc setModel: ok"); } @catch (NSException* e) { CLOG("[a3] setModel threw"); } }
            }
        }
    }
    if (leaf) sbh_dump_methods(leaf, "SBIcon");
    sbh_dump_methods(NSClassFromString(@"SBRootFolderController"), "SBRootFolderController");
    sbh_dump_methods(NSClassFromString(@"SBRootFolder"), "SBRootFolder");
    const char* more2[] = {"SBIconModelPropertyListFileStore","SBIconModel","SBIconState","SBHIconModel","SBFolder","SBFolderController","SBIconListGridLayout",NULL};
    for (int mi = 0; more2[mi]; mi++) sbh_dump_methods(NSClassFromString([NSString stringWithUTF8String:more2[mi]]), more2[mi]);
    Class lm = NSClassFromString(@"SBIconListModel");
    if (lm) sbh_dump_methods(lm, "SBIconListModel");
    if (root.view) { [root.view setNeedsLayout]; [root.view layoutIfNeeded]; }
    CLOG("[a3] done");
}


// ================= Substrate / ElleKit compatible API (so tweaks load unmodified) ==============
// MSHookMessageEx  -> ObjC method swizzle (metadata only; proven to work on device)
// MSHookFunction   -> HW-breakpoint hook + a JIT trampoline returned in *old so tweaks can call
//                     through to the original implementation.
typedef struct { const void* replacement; const void* replacee; } KGInterpose;

typedef void (*MSHookFunction_t)(void* symbol, void* hook, void** old);
typedef void (*MSHookMessageEx_t)(Class klass, SEL selector, void* hook, void** old);

// -- a tiny trampoline builder: copy N non-PC-relative instructions, then branch back -----------
static int sbh_insn_is_pcrel(uint32_t w) {
    if ((w & 0x7C000000u) == 0x14000000u) return 1;   // B / BL
    if ((w & 0x7E000000u) == 0x34000000u) return 1;   // CBZ/CBNZ
    if ((w & 0x7E000000u) == 0x36000000u) return 1;   // TBZ/TBNZ
    if ((w & 0x1F000000u) == 0x10000000u) return 1;   // ADR / ADRP
    if ((w & 0x3B000000u) == 0x18000000u) return 1;   // LDR literal
    if ((w & 0xFF000010u) == 0x54000000u) return 1;   // B.cond
    return 0;
}
static void* sbh_make_trampoline(void* target) {
    if (!target) return NULL;
    uint32_t* src = (uint32_t*)target;
    int n = 0;
    for (; n < 8; n++) if (sbh_insn_is_pcrel(src[n])) break;   // stop before a pc-relative insn
    if (n < 2) return NULL;                                     // too risky
    size_t bytes = (size_t)(n + 2) * 4;
    void* mem = mmap(NULL, 0x4000, PROT_READ|PROT_WRITE|PROT_EXEC,
                     MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0);
    if (mem == MAP_FAILED) mem = mmap(NULL, 0x4000, PROT_READ|PROT_WRITE|PROT_EXEC,
                                      MAP_PRIVATE|MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) return NULL;
    uint32_t* d = (uint32_t*)mem;
    for (int i = 0; i < n; i++) d[i] = src[i];                 // (prologue has no pc-rel by construction)
    uint64_t cont = (uint64_t)(uintptr_t)target + (uint64_t)n * 4;
    d[n]   = 0x58000051u;                                      // ldr x17, #8
    d[n+1] = 0xD61F0220u;                                      // br  x17
    __builtin_memcpy(&d[n+2], &cont, 8);
    sys_icache_invalidate(mem, bytes + 8);
    CLOG("[ms] trampoline %p -> %p (copied %d insn)", mem, target, n);
    return mem;
}

// KGEllekit is loaded after these declarations. The host wrappers stay exported so
// tweaks resolve them first; each call is guarded/logged and forwarded to ElleKit.
static void (*g_ek_MSHookFunction)(void*, void*, void**);
static void (*g_ek_MSHookMessageEx)(Class, SEL, void*, void**);
static void* (*g_ek_MSFindSymbol)(void*, const char*);
static void* (*g_ek_MSGetImageByName)(const char*);
static int g_tweak_hook_count = 0;
static int g_tweak_hook_missing = 0;
static Class g_legacy_icon_image_target;
static _Thread_local BOOL g_legacy_icon_image_request;

static void sbh_legacy_MSHookFunction(void* symbol, void* hook, void** old) {
    CLOG("[ms] legacy MSHookFunction(%p, %p)", symbol, hook);
    if (old) *old = sbh_make_trampoline(symbol);
    sbh_jitless_hook(symbol, hook);
}
static void sbh_legacy_MSHookMessageEx(Class klass, SEL selector, void* hook, void** old) {
    CLOG("[ms] legacy MSHookMessageEx(%s, %s)", klass?class_getName(klass):"?", sel_getName(selector));
    Method m = klass ? class_getInstanceMethod(klass, selector) : NULL;
    if (!m) m = klass ? class_getClassMethod(klass, selector) : NULL;
    if (!m) { CLOG("[ms]   method not found"); if (old) *old = NULL; return; }
    if (old) *old = (void*)method_getImplementation(m);
    method_setImplementation(m, (IMP)hook);
}

__attribute__((visibility("default"))) void KGHookFunction(void* symbol, void* hook, void** old) {
    if (!symbol || !hook) { CLOG("[hook] invalid MSHookFunction symbol=%p hook=%p", symbol, hook); if (old) *old = NULL; return; }
    g_tweak_hook_count++;
    if (KGRGetenv("KAGURA_HOOK_LOG")) CLOG("[hook] F %p -> %p", symbol, hook);
    if (g_ek_MSHookFunction) {
        @try { g_ek_MSHookFunction(symbol, hook, old); return; }
        @catch (NSException *e) { CLOG("[hook] MSHookFunction exception: %s", e.reason.UTF8String); }
    }
    sbh_legacy_MSHookFunction(symbol, hook, old);
}

__attribute__((visibility("default"))) void KGHookMessageEx(Class klass, SEL selector, void* hook, void** old) {
    if (!klass || !selector || !hook) {
        CLOG("[hook] invalid MSHookMessageEx class=%p sel=%s hook=%p", klass, selector ? sel_getName(selector) : "?", hook);
        if (old) *old = NULL;
        return;
    }
    // iOS 27 retains a legacy application-icon class that is no longer used by
    // the home model. Redirect only the ABI-compatible image API to its live
    // counterpart. This is an OS API adapter, independent of the calling tweak.
    const char *iconBridge = KGRGetenv("KAGURA_ICON_API_BRIDGE");
    if ((!iconBridge || strcmp(iconBridge, "0") != 0) &&
        !strcmp(class_getName(klass), "SBApplicationIcon") &&
        (selector == sel_registerName("iconImageWithInfo:") ||
         selector == sel_registerName("genericIconImageWithInfo:"))) {
        Class modern = NSClassFromString(@"SBHApplicationIcon");
        Method legacyMethod = class_getInstanceMethod(klass, selector);
        Method modernMethod = class_getInstanceMethod(modern, selector);
        if (legacyMethod && modernMethod && KGMethodSignaturesMatch(
            method_getTypeEncoding(legacyMethod), method_getTypeEncoding(modernMethod))) {
            CLOG("[icon-api] redirect %s %s -> %s", class_getName(klass), sel_getName(selector), class_getName(modern));
            klass = modern;
            if (selector == sel_registerName("iconImageWithInfo:")) g_legacy_icon_image_target = modern;
        }
    }
    Method method = class_getInstanceMethod(klass, selector);
    if (!method) method = class_getClassMethod(klass, selector);
    if (!method) {
        g_tweak_hook_missing++;
        CLOG("[hook] MISSING %s %s", class_getName(klass), sel_getName(selector));
        if (old) *old = NULL;
        return;
    }
    g_tweak_hook_count++;
    if (KGRGetenv("KAGURA_HOOK_LOG")) CLOG("[hook] M %s %s", class_getName(klass), sel_getName(selector));
    if (g_ek_MSHookMessageEx) {
        @try { g_ek_MSHookMessageEx(klass, selector, hook, old); return; }
        @catch (NSException *e) { CLOG("[hook] MSHookMessageEx exception: %s", e.reason.UTF8String); }
    }
    sbh_legacy_MSHookMessageEx(klass, selector, hook, old);
}

__attribute__((visibility("default"))) void* KGHookFindSymbol(void* image, const char* name) {
    if (!name) return NULL;
    if (g_ek_MSFindSymbol) {
        @try { return g_ek_MSFindSymbol(image, name); }
        @catch (NSException *e) { CLOG("[hook] MSFindSymbol exception: %s", e.reason.UTF8String); }
    }
    void* h = image ? (void*)image : RTLD_DEFAULT;
    void* p = dlsym(h, name);
    CLOG("[ms] legacy MSFindSymbol(%s) -> %p", name, p);
    return p;
}
__attribute__((visibility("default"))) void* KGHookGetImageByName(const char* path) {
    if (!path) return NULL;
    if (g_ek_MSGetImageByName) {
        @try { return g_ek_MSGetImageByName(path); }
        @catch (NSException *e) { CLOG("[hook] MSGetImageByName exception: %s", e.reason.UTF8String); }
    }
    return dlopen(path, RTLD_NOW);
}


// Public Substrate entry points. The CydiaSubstrate shim in Fonts/ calls the KGHook*
// variants so every tweak hook is visible to the guard/logger regardless of how the
// tweak linked substrate.
__attribute__((visibility("default"))) void MSHookFunction(void* symbol, void* hook, void** old) {
    KGHookFunction(symbol, hook, old);
}
__attribute__((visibility("default"))) void MSHookMessageEx(Class klass, SEL selector, void* hook, void** old) {
    KGHookMessageEx(klass, selector, hook, old);
}
__attribute__((visibility("default"))) void* MSFindSymbol(void* image, const char* name) {
    return KGHookFindSymbol(image, name);
}
__attribute__((visibility("default"))) void* MSGetImageByName(const char* path) {
    return KGHookGetImageByName(path);
}


// ---- KGEllekit + SpringBoard compatibility ------------------------------------------------
static id g_sbh_icon_manager;
static id g_sbh_rfc;
static id g_sbh_model;
static BOOL sbh_editing_now(void);
static int g_tweaks_loaded = 0;
static BOOL g_tweak_bundle_spoof = NO;
static BOOL g_springboard_notified = NO;
static NSBundle *g_main_bundle = nil;
static NSString *(*g_orig_bundleIdentifier)(id, SEL) = NULL;
static NSString *g_tweak_process_name = nil;
static NSString *(*g_orig_processName)(id, SEL) = NULL;
static NSArray *(*g_orig_processArguments)(id, SEL) = NULL;

static Class sbh_compat_class(const char *name, Class superclass) {
    Class cls = NSClassFromString([NSString stringWithUTF8String:name]);
    if (cls) return cls;
    cls = objc_allocateClassPair(superclass ?: NSObject.class, name, 0);
    if (cls) { objc_registerClassPair(cls); CLOG("[compat] created class %s", name); }
    return cls;
}
static void sbh_add_instance_method(Class cls, SEL sel, id block, const char *types) {
    if (cls && sel && block && !class_getInstanceMethod(cls, sel))
        class_addMethod(cls, sel, imp_implementationWithBlock(block), types);
}
static void sbh_add_class_method(Class cls, SEL sel, id block, const char *types) {
    if (cls && sel && block && !class_getClassMethod(cls, sel))
        class_addMethod(object_getClass(cls), sel, imp_implementationWithBlock(block), types);
}
static NSString *sbh_bundleIdentifier(id self, SEL _cmd) {
    if (g_tweak_bundle_spoof && self == g_main_bundle) return @"com.apple.springboard";
    return g_orig_bundleIdentifier ? g_orig_bundleIdentifier(self, _cmd) : nil;
}
static void sbh_install_bundle_identity_spoof(void) {
    if (g_orig_bundleIdentifier) return;
    g_main_bundle = [NSBundle mainBundle];
    Method method = class_getInstanceMethod(NSBundle.class, sel_registerName("bundleIdentifier"));
    if (method) {
        g_orig_bundleIdentifier = (NSString *(*)(id, SEL))method_getImplementation(method);
        method_setImplementation(method, (IMP)sbh_bundleIdentifier);
        CLOG("[compat] tweak bundle identity spoof installed");
    }
}
static NSString *sbh_process_name(id self, SEL _cmd) {
    // Tweak libraries choose their hook set from the live process identity at
    // constructor time. setProcessName: alone is not reliable on iOS 27 because
    // NSProcessInfo is backed by _NSSwiftProcessInfo, so present the emulated
    // identity through the accessors callers actually use.
    if (g_tweak_process_name) return g_tweak_process_name;
    return g_orig_processName ? g_orig_processName(self, _cmd) : nil;
}
static NSArray *sbh_process_arguments(id self, SEL _cmd) {
    NSArray *original = g_orig_processArguments ? g_orig_processArguments(self, _cmd) : nil;
    if (!g_tweak_process_name) return original;
    NSMutableArray *arguments = original ? [original mutableCopy] : [NSMutableArray array];
    // Some libraries derive the executable identity from arguments[0].
    // lastPathComponent instead of processName. Present the executable path the
    // emulated process would have while leaving every other argument untouched.
    NSString *path = @"/System/Library/CoreServices/SpringBoard.app/SpringBoard";
    if (arguments.count) arguments[0] = path;
    else [arguments addObject:path];
    return arguments;
}
static void sbh_install_process_identity_spoof(void) {
    if (g_orig_processName) return;
    NSString *current = NSProcessInfo.processInfo.processName;
    NSArray *arguments = NSProcessInfo.processInfo.arguments;
    NSString *executable = arguments.count ? [arguments[0] lastPathComponent] : nil;
    Class concrete = object_getClass(NSProcessInfo.processInfo);
    if (!KGReplaceInstanceMethod(concrete, sel_registerName("processName"),
                                 (IMP)sbh_process_name, (void **)&g_orig_processName, "@@:")) {
        CLOG("[compat] process identity provider unavailable on %s", class_getName(concrete));
        return;
    }
    if (!KGReplaceInstanceMethod(concrete, sel_registerName("arguments"),
                                 (IMP)sbh_process_arguments, (void **)&g_orig_processArguments, "@@:")) {
        CLOG("[compat] process arguments provider unavailable on %s", class_getName(concrete));
    }
    g_tweak_process_name = @"SpringBoard";
    CLOG("[compat] process identity %s/%s -> SpringBoard on %s",
         current.UTF8String ?: "-", executable.UTF8String ?: "-", class_getName(concrete));
}
static void sbh_notify_springboard_class(void) {
    if (g_springboard_notified) return;
    g_springboard_notified = YES;
    Class cls = NSClassFromString(@"SpringBoard");
    if (!cls) { CLOG("[compat] SpringBoard class absent"); return; }
    id target = nil;
    CLOG("[compat] SpringBoard class=%s super=%s", class_getName(cls), class_getName(class_getSuperclass(cls)));
    target = class_createInstance(cls, 0);
    CLOG("[compat] SpringBoard instance=%p class=%s responds=%d", target,
         target ? class_getName([target class]) : "-",
         target ? (int)[target respondsToSelector:sel_registerName("applicationDidFinishLaunching:")] : 0);
    if (!target) {
        target = [UIApplication sharedApplication];
        CLOG("[compat] SpringBoard shared=%p class=%s responds=%d", target,
             target ? class_getName([target class]) : "-",
             target ? (int)[target respondsToSelector:sel_registerName("applicationDidFinishLaunching:")] : 0);
    }
    SEL sel = sel_registerName("applicationDidFinishLaunching:");
    if (target && [target respondsToSelector:sel]) {
        @try {
            ((void(*)(id,SEL,id))objc_msgSend)(target, sel, [UIApplication sharedApplication]);
            CLOG("[compat] SpringBoard lifecycle delivered to %s", class_getName([target class]));
        } @catch (NSException *e) { CLOG("[compat] SpringBoard lifecycle exception: %s", e.reason.UTF8String); }
    } else {
        IMP imp = class_getMethodImplementation(cls, sel);
        if (imp) {
            @try {
                ((void(*)(id,SEL,id))imp)([UIApplication sharedApplication], sel, [UIApplication sharedApplication]);
                CLOG("[compat] SpringBoard lifecycle invoked directly (%s)", class_getName(cls));
            } @catch (NSException *e) { CLOG("[compat] SpringBoard direct lifecycle exception: %s", e.reason.UTF8String); }
        }
    }
}
static void *sbh_dlopen_tweak(const char *path) {
    BOOL oldSpoof = g_tweak_bundle_spoof;
    g_tweak_bundle_spoof = YES;
    @try {
        return dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    } @finally {
        g_tweak_bundle_spoof = oldSpoof;
    }
}
static void sbh_clear_tweak_pending(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSString *path = [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/tweaks/.kagura_pending"];
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
}
static void sbh_install_springboard_compat(void) {
    sbh_install_bundle_identity_spoof();
    sbh_install_process_identity_spoof();
    // KAGURA is not SpringBoard's UIApplication, so the real SpringBoard
    // applicationDidFinishLaunching: cannot run here (it starts system services
    // and blocks). Replace only its original implementation with a no-op before
    // tweaks hook it; their %orig then returns and their post-launch code runs.
    Class springBoardClass = NSClassFromString(@"SpringBoard");
    if (springBoardClass) {
        Method launchMethod = class_getInstanceMethod(springBoardClass, sel_registerName("applicationDidFinishLaunching:"));
        if (launchMethod) {
            method_setImplementation(launchMethod, imp_implementationWithBlock(^(id self, id application) {}));
            CLOG("[compat] neutralized SpringBoard applicationDidFinishLaunching:");
        }
    }
    Class controller = NSClassFromString(@"SBIconController");
    BOOL created = NO;
    if (!controller) {
        controller = objc_allocateClassPair(NSObject.class, "SBIconController", 0);
        created = YES;
    }
    if (controller) {
        if (!class_getClassMethod(controller, sel_registerName("sharedInstance"))) {
            class_addMethod(object_getClass(controller), sel_registerName("sharedInstance"),
                            imp_implementationWithBlock(^id(id _self) {
                static id shared = nil;
                static dispatch_once_t once;
                dispatch_once(&once, ^{ shared = [controller new]; });
                return shared;
            }), "@@:");
        }
        struct { const char *name; const char *types; id block; } methods[] = {
            {"iconManager", "@@:", ^id(id _self) { return g_sbh_icon_manager; }},
            {"rootFolderController", "@@:", ^id(id _self) { return g_sbh_rfc; }},
            {"iconModel", "@@:", ^id(id _self) { return g_sbh_model; }},
            {"model", "@@:", ^id(id _self) { return g_sbh_model; }},
            {"rootFolder", "@@:", ^id(id _self) {
                @try { return ((id(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("rootFolder")); }
                @catch (NSException *e) { return nil; }
            }},
            {"isEditing", "B@:", ^BOOL(id _self) { return sbh_editing_now(); }},
            {"setEditing:", "v@:B", ^(id _self, BOOL editing) {
                @try {
                    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
                        ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), editing);
                } @catch (NSException *e) {}
            }},
        };
        for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
            SEL sel = sel_registerName(methods[i].name);
            if (!class_getInstanceMethod(controller, sel))
                class_addMethod(controller, sel, imp_implementationWithBlock(methods[i].block), methods[i].types);
        }
        if (created) {
            objc_registerClassPair(controller);
            CLOG("[compat] created SBIconController shim");
        } else {
            CLOG("[compat] completed SBIconController methods");
        }
    }
    Class listView = NSClassFromString(@"SBIconListView");
    if (listView && !NSClassFromString(@"SBIconList")) {
        Class legacyList = objc_allocateClassPair(listView, "SBIconList", 0);
        if (legacyList) { objc_registerClassPair(legacyList); CLOG("[compat] created SBIconList alias"); }
    }
    if (listView && !class_getInstanceMethod(listView, sel_registerName("maximumIconCount"))) {
        class_addMethod(listView, sel_registerName("maximumIconCount"), imp_implementationWithBlock(^NSUInteger(id _self) { return 24; }), "Q@:");
        CLOG("[compat] added SBIconListView maximumIconCount");
    }
    Class folderView = NSClassFromString(@"SBFolderView");
    Class rootFolderView = NSClassFromString(@"SBRootFolderView");
    const char *folderSelectors[] = {"scrollViewDidScroll:", "scrollViewWillBeginDragging:", "scrollViewDidEndDragging:willDecelerate:", "scrollViewDidEndDecelerating:", "updateVisibleColumnRangeWithTotalLists:columnsPerList:iconVisibilityHandling:", NULL};
    for (int i = 0; rootFolderView && folderSelectors[i]; i++) {
        SEL sel = sel_registerName(folderSelectors[i]);
        Method own = class_getInstanceMethod(rootFolderView, sel);
        Method base = class_getInstanceMethod(folderView, sel);
        CLOG("[compat] SBRootFolderView %s own=%d base=%d", folderSelectors[i], own != NULL, base != NULL);
    }
    for (int i = 0; folderView && folderSelectors[i]; i++) {
        SEL sel = sel_registerName(folderSelectors[i]);
        CLOG("[compat] SBFolderView %s=%d", folderSelectors[i], class_getInstanceMethod(folderView, sel) != NULL);
    }

    // ---- common SpringBoard class/method shims -------------------------------------------
    // Empty shims keep a hook installation from turning into an invalid nil-class hook.
    // Methods that the host actually routes through get real forwarding implementations.
    Class folderBackground = sbh_compat_class("SBFolderIconBackgroundView", UIView.class);
    sbh_add_instance_method(folderBackground, sel_registerName("wallpaperRelativeBounds"),
        ^CGRect(id self) { return ((UIView *)self).bounds; },
        "{CGRect={CGPoint=dd}{CGSize=dd}}@:");
    sbh_add_instance_method(folderBackground, sel_registerName("initWithDefaultSize"), ^id(id self) {
        return ((id(*)(id,SEL,CGRect))objc_msgSend)(self, sel_registerName("initWithFrame:"), CGRectZero);
    }, "@@:");
    // iOS 27 removed the folder-icon background accessors. Legacy icon layers
    // still retrieve/install one; keep per-instance storage so the accessor is
    // stable instead of raising an unrecognized-selector exception.
    Class folderImageView = NSClassFromString(@"SBFolderIconImageView");
    if (folderImageView) {
        static char folderBackgroundKey;
        sbh_add_instance_method(folderImageView, sel_registerName("backgroundView"), ^id(id self) {
            return objc_getAssociatedObject(self, &folderBackgroundKey);
        }, "@@:");
        sbh_add_instance_method(folderImageView, sel_registerName("setBackgroundView:"), ^(id self, id view) {
            objc_setAssociatedObject(self, &folderBackgroundKey, view, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }, "v@:@");
        sbh_add_instance_method(folderImageView, sel_registerName("iconBackgroundView"), ^id(id self) {
            return objc_getAssociatedObject(self, &folderBackgroundKey);
        }, "@@:");
        sbh_add_instance_method(folderImageView, sel_registerName("setIconBackgroundView:"), ^(id self, id view) {
            objc_setAssociatedObject(self, &folderBackgroundKey, view, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }, "v@:@");
    }
    Class pagedScroll = sbh_compat_class("SBPagedScrollView", UIScrollView.class);
    sbh_add_instance_method(pagedScroll, sel_registerName("currentPageIndex"), ^unsigned long long(id self) { return 0; }, "Q@:");
    sbh_add_instance_method(pagedScroll, sel_registerName("pageRelativeScrollOffset"), ^double(id self) { return 0; }, "d@:");
    sbh_add_instance_method(pagedScroll, sel_registerName("_updateCurrentPageForScrollOffset"), ^(id self) {}, "v@:");
    Class uiController = sbh_compat_class("SBUIController", NSObject.class);
    sbh_add_class_method(uiController, sel_registerName("sharedInstance"), ^id(id self) {
        static id shared = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{ shared = [uiController new]; });
        return shared;
    }, "@@:");
    sbh_add_instance_method(uiController, sel_registerName("finishLaunching"), ^(id self) {}, "v@:");
    Class dbBase = sbh_compat_class("SBDashBoardViewControllerBase", UIViewController.class);
    Class dbPresentation = sbh_compat_class("SBDashBoardPresentationViewController", dbBase);
    Class dbPage = sbh_compat_class("SBDashBoardPageViewController", dbPresentation);
    Class dbToday = sbh_compat_class("SBDashBoardTodayPageViewController", dbPage);
    Class hsToday = sbh_compat_class("SBHomeScreenTodayViewController", UIViewController.class);
    sbh_add_instance_method(dbToday, sel_registerName("viewDidLoad"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("viewDidLoad"));
    }, "v@:");
    sbh_add_instance_method(hsToday, sel_registerName("viewDidLoad"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("viewDidLoad"));
    }, "v@:");
    Class teachable = sbh_compat_class("SBDashBoardTeachableMomentsContainerView", UIView.class);
    sbh_add_instance_method(teachable, sel_registerName("_layoutControlCenterGrabber"), ^(id self) {}, "v@:");
    sbh_add_instance_method(teachable, sel_registerName("_layoutControlCenterGlyph"), ^(id self) {}, "v@:");
    sbh_add_instance_method(teachable, sel_registerName("_layoutCallToActionLabel"), ^(id self) {}, "v@:");
    Class quickActions = sbh_compat_class("SBDashBoardQuickActionsButton", UIButton.class);
    sbh_add_instance_method(quickActions, sel_registerName("layoutSubviews"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("layoutSubviews"));
    }, "v@:");
    sbh_compat_class("SBFolderIconView", NSClassFromString(@"SBIconView") ?: UIView.class);
    Class rootList = sbh_compat_class("SBRootIconListView", NSClassFromString(@"SBIconListView") ?: UIView.class);
    sbh_add_instance_method(rootList, sel_registerName("didMoveToWindow"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("didMoveToWindow"));
    }, "v@:");
    sbh_add_instance_method(rootList, sel_registerName("addSubview:"), ^(id self, UIView *view) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL, UIView *))objc_msgSendSuper)(&sup, sel_registerName("addSubview:"), view);
    }, "v@:@");
    sbh_add_instance_method(rootList, sel_registerName("gridSize"), ^KGGridSize(id self) { return (KGGridSize){0, 0}; }, "{KGGridSize=SS}@:");
    Class dockModel = sbh_compat_class("SBDockIconListModel", NSClassFromString(@"SBIconListModel") ?: NSObject.class);
    sbh_add_instance_method(dockModel, sel_registerName("gridSize"), ^KGGridSize(id self) { return (KGGridSize){4, 1}; }, "{KGGridSize=SS}@:");
    sbh_add_instance_method(dockModel, sel_registerName("setGridSize:"), ^(id self, KGGridSize grid) {}, "v@:{KGGridSize=SS}");
    sbh_add_instance_method(dockModel, sel_registerName("changeGridSize:options:"), ^(id self, KGGridSize grid, NSUInteger options) {}, "v@:{KGGridSize=SS}Q");
    Class dbPageControl = sbh_compat_class("SBDashBoardPageControl", UIPageControl.class);
    sbh_add_instance_method(dbPageControl, sel_registerName("initWithFrame:"), ^id(id self, CGRect frame) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        return ((id(*)(struct objc_super *, SEL, CGRect))objc_msgSendSuper)(&sup, sel_registerName("initWithFrame:"), frame);
    }, "@@:{CGRect={CGPoint=dd}{CGSize=dd}}");

    if (listView) {
        sbh_add_instance_method(listView, sel_registerName("showIconImagesFromColumn:toColumn:totalColumns:visibleIconsJitter:"),
            ^(id self, int from, int to, int total, BOOL jitter) {}, "v@:iiiB");
    }
    if (folderView) {
        sbh_add_instance_method(folderView, sel_registerName("updateVisibleColumnRangeWithTotalLists:columnsPerList:iconVisibilityHandling:"),
            ^(id self, unsigned long long lists, unsigned long long columns, long long handling) {}, "v@:QQq");
    }
    Class rootFolder = NSClassFromString(@"SBRootFolderView");
    sbh_add_instance_method(rootFolder, sel_registerName("_trailingCustomPageCount"), ^NSUInteger(id self) { return 0; }, "Q@:");
    Class wake = NSClassFromString(@"SBScreenWakeAnimationController");
    sbh_add_instance_method(wake, sel_registerName("backlightFadeDuration"), ^double(id self) { return 0.35; }, "d@:");
    if (controller) {
        sbh_add_instance_method(controller, sel_registerName("iconAllowsBadging:"), ^BOOL(id self, id icon) { return YES; }, "B@:@");
        sbh_add_instance_method(controller, sel_registerName("setIsEditing:"), ^(id self, BOOL editing) {
            @try {
                if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
                    ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), editing);
            } @catch (NSException *e) {}
        }, "v@:B");
        sbh_add_instance_method(controller, sel_registerName("isAppLibraryAllowed"), ^BOOL(id self) { return NO; }, "B@:");
        sbh_add_instance_method(controller, sel_registerName("maxIconCountForDock"), ^NSUInteger(id self) { return 4; }, "Q@:");
    }
    Class flyIn = NSClassFromString(@"SBCoverSheetIconFlyInAnimator");
    sbh_add_instance_method(flyIn, sel_registerName("_labelAlphaForFraction:"), ^double(id self, double fraction) { return 1.0; }, "d@:d");
    Class pageControl = NSClassFromString(@"SBIconListPageControl");
    sbh_add_instance_method(pageControl, sel_registerName("_indicatorViewEnabled:index:"), ^id(id self, BOOL enabled, long long index) { return nil; }, "@@:Bq");
    sbh_add_instance_method(pageControl, sel_registerName("_transitionIndicator:toEnabled:index:"), ^(id self, id indicator, BOOL enabled, long long index) {}, "v@:@Bq");
    CLOG("[compat] SpringBoard shims installed");
}

static void sbh_install_substrate_compat(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *frameworkDir = [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/Frameworks/CydiaSubstrate.framework"];
    NSString *substrate = [frameworkDir stringByAppendingPathComponent:@"CydiaSubstrate"];
    NSString *ellekit = [[NSBundle mainBundle] pathForResource:@"KGEllekit" ofType:@"dylib" inDirectory:@"Fonts"];
    NSString *shim = [[NSBundle mainBundle] pathForResource:@"KGCydiaSubstrate" ofType:@"dylib" inDirectory:@"Fonts"];
    NSString *bridgeTarget = shim.length ? shim : ellekit;
    NSError *error = nil;
    if (ellekit.length) {
        [fm createDirectoryAtPath:frameworkDir withIntermediateDirectories:YES attributes:nil error:&error];
        // Do not copy KGEllekit here: loading a second copy registers duplicate Swift
        // classes and crashes. A symlink makes dyld reuse the already-loaded image.
        if (!KGRefreshHostLink(substrate, bridgeTarget, &error))
            CLOG("[compat] substrate bridge unavailable: %s", error.localizedDescription.UTF8String);
    }

    // Generic compatibility libraries: every folder under Resources/CompatLibraries
    // carries a manifest.json describing the dylib and the virtual paths tweaks
    // expect. Adding a new support library is just another folder.
    NSString *compatRoot = [[NSBundle mainBundle] pathForResource:@"CompatLibraries" ofType:nil];
    NSString *homePathForCompat = [NSString stringWithUTF8String:home];
    NSArray<NSString *> *compatRoots = @[
        [homePathForCompat stringByAppendingPathComponent:@"Documents/bindfs/var/jb"],
        [homePathForCompat stringByAppendingPathComponent:@"Documents/bindfs"],
    ];
    NSMutableArray<NSDictionary *> *compatBridges = [NSMutableArray array];
    for (NSString *libraryFolder in [fm contentsOfDirectoryAtPath:compatRoot error:nil]) {
        NSString *folder = [compatRoot stringByAppendingPathComponent:libraryFolder];
        NSData *manifestData = [NSData dataWithContentsOfFile:
            [folder stringByAppendingPathComponent:@"manifest.json"]];
        NSDictionary *manifest = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData
                                                                                options:0 error:nil] : nil;
        if (![manifest isKindOfClass:NSDictionary.class]) continue;
        NSString *binaryName = manifest[@"binary"];
        if (![binaryName isKindOfClass:NSString.class] || !binaryName.length) continue;
        NSString *binaryPath = [folder stringByAppendingPathComponent:binaryName];
        if (![fm fileExistsAtPath:binaryPath]) continue;
        for (NSString *root in compatRoots) {
            for (NSString *library in manifest[@"libraries"] ?: @[]) {
                if (![library isKindOfClass:NSString.class]) continue;
                NSString *directory = [root stringByAppendingPathComponent:@"usr/lib"];
                [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
                if (!KGRefreshHostLink([directory stringByAppendingPathComponent:library], binaryPath, &error))
                    CLOG("[compat] %s/%s bridge unavailable: %s", libraryFolder.UTF8String,
                         library.UTF8String, error.localizedDescription.UTF8String);
            }
            for (NSString *name in manifest[@"frameworks"] ?: @[]) {
                if (![name isKindOfClass:NSString.class]) continue;
                NSString *directory = [root stringByAppendingPathComponent:
                    [NSString pathWithComponents:@[@"Library", @"Frameworks",
                        [name stringByAppendingPathExtension:@"framework"]]]];
                [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
                if (!KGRefreshHostLink([directory stringByAppendingPathComponent:name], binaryPath, &error))
                    CLOG("[compat] %s.framework bridge unavailable: %s", name.UTF8String,
                         error.localizedDescription.UTF8String);
                NSString *plist = [directory stringByAppendingPathComponent:@"Info.plist"];
                if (![fm fileExistsAtPath:plist]) {
                    NSMutableDictionary *info = [@{
                        @"CFBundleName": name,
                        @"CFBundleExecutable": name,
                        @"CFBundlePackageType": @"FMWK",
                        @"CFBundleVersion": manifest[@"frameworkVersion"] ?: @"1.0",
                        @"CFBundleShortVersionString": manifest[@"frameworkVersion"] ?: @"1.0",
                    } mutableCopy];
                    if (manifest[@"frameworkIdentifier"])
                        info[@"CFBundleIdentifier"] = manifest[@"frameworkIdentifier"];
                    [info writeToFile:plist atomically:YES];
                }
            }
        }
        [compatBridges addObject:@{ @"name": libraryFolder, @"binary": binaryPath }];
        CLOG("[compat] %s bridged (%s)", libraryFolder.UTF8String, binaryName.UTF8String);
    }
    NSArray *tweakDirs = @[
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/TweakInject"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/tweaks"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/Tweaks"],
        // Support libraries have the same @loader_path bridge dependencies as
        // injected dylibs. Refresh links after every app-bundle relocation.
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/usr/lib"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/usr/lib"],
        [NSString stringWithUTF8String:home],
    ];
    for (NSString *directory in tweakDirs) {
        [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *jbroot = [directory stringByAppendingPathComponent:@".jbroot"];
        NSString *jbrootTarget = [[NSString stringWithUTF8String:home]
            stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
        if (!KGRefreshHostLink(jbroot, jbrootTarget, &error))
            CLOG("[compat] root bridge unavailable: %s", error.localizedDescription.UTF8String);
        if (ellekit.length) {
            NSString *bridge = [directory stringByAppendingPathComponent:@".KGEllekit"];
            if (!KGRefreshHostLink(bridge, bridgeTarget, &error))
                CLOG("[compat] hook bridge unavailable: %s", error.localizedDescription.UTF8String);
            NSString *substrateBridge = [directory stringByAppendingPathComponent:@".KGCydiaSubstrate"];
            if (!KGRefreshHostLink(substrateBridge, bridgeTarget, &error))
                CLOG("[compat] substrate bridge unavailable: %s", error.localizedDescription.UTF8String);
            for (NSDictionary *compat in compatBridges) {
                NSString *bridgeName = [@"." stringByAppendingFormat:@"KG%@", compat[@"name"]];
                NSString *bridgePath = [directory stringByAppendingPathComponent:bridgeName];
                if (!KGRefreshHostLink(bridgePath, compat[@"binary"], &error))
                    CLOG("[compat] %s bridge unavailable: %s", bridgeName.UTF8String,
                         error.localizedDescription.UTF8String);
            }
        }
        NSString *libprefsLink = [directory stringByAppendingPathComponent:@"libprefs"];
        NSString *libprefsTarget = [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/usr/lib/libprefs.dylib"];
        if ([fm fileExistsAtPath:libprefsTarget] && !KGRefreshHostLink(libprefsLink, libprefsTarget, &error))
            CLOG("[compat] preferences bridge unavailable: %s", error.localizedDescription.UTF8String);
    }
    // Library code/signatures are immutable during startup. Installation owns
    // signing; the runtime owns only host compatibility links.
}
static void sbh_load_kgellekit(void) {
    if (NSClassFromString(@"KGEllekitLoaded")) return;
    NSString *path = [[NSBundle mainBundle] pathForResource:@"KGEllekit" ofType:@"dylib" inDirectory:@"Fonts"];
    if (!path.length) { CLOG("[ellekit] KGEllekit.dylib missing"); return; }
    void *handle = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
    CLOG("[ellekit] dlopen %s => %p %s", path.UTF8String, handle, handle ? "" : dlerror());
    if (handle) {
        g_ek_MSHookFunction = dlsym(handle, "MSHookFunction");
        g_ek_MSHookMessageEx = dlsym(handle, "MSHookMessageEx");
        g_ek_MSFindSymbol = dlsym(handle, "MSFindSymbol");
        g_ek_MSGetImageByName = dlsym(handle, "MSGetImageByName");
        CLOG("[ellekit] MSHookFunction=%p MSHookMessageEx=%p", g_ek_MSHookFunction, g_ek_MSHookMessageEx);
        Class marker = objc_allocateClassPair(NSObject.class, "KGEllekitLoaded", 0);
        if (marker) objc_registerClassPair(marker);
    }
}

// ---- tweak loader: dlopen every dylib in Documents/tweaks and run its constructors ------------
// Snowboard.dylib dlopen()s /usr/lib/SnowBoardBase.dylib, a rootful path that does
// not exist in a rootless bootstrap. prepareTweakAtPath rewrites that string to
// @rpath/SnowboardBase.dylib, which resolves through Snowboard.dylib's own
// @loader_path/.jbroot/usr/lib rpath. Sign the base first and load it explicitly so
// dyld reuses this image when Snowboard later asks for its install name.
static void sbh_install_snowboard_prefs_hook(NSString *prefsPath);
static void sbh_log_snowboard_state(void);
static void sbh_theme_state_diagnostic(CFNotificationCenterRef center, void *observer,
                                     CFStringRef name, const void *object, CFDictionaryRef userInfo) {
    dispatch_async(dispatch_get_main_queue(), ^{ sbh_log_snowboard_state(); });
}
void sbh_register_icon_image_provider(UIImage *(*provider)(id icon));

static NSString *sbh_icon_bundle_id(id icon);
static NSString *gSnowBoardHostPrefsPath;
void sbh_register_icon_image_provider(UIImage *(*provider)(id icon));

static UIImage *sbh_snowboard_icon_image(id icon) {
    NSString *bid = sbh_icon_bundle_id(icon);
    CLOG("[snowboard] provider called bid=%s", bid.UTF8String ?: "-");
    if (!bid.length) return nil;
    NSDictionary *prefs = gSnowBoardHostPrefsPath.length
        ? [NSDictionary dictionaryWithContentsOfFile:gSnowBoardHostPrefsPath]
        : nil;
    CLOG("[snowboard] provider enabled=%s", prefs ? ([prefs[@"Enabled"] boolValue] ? "YES" : "NO") : "unknown");
    if (prefs && ![prefs[@"Enabled"] boolValue]) return nil;
    Class loader = NSClassFromString(@"SnowBoardThemeLoader");
    if (!loader) { CLOG("[snowboard] provider no loader"); return nil; }
    id shared = ((id(*)(id,SEL))objc_msgSend)(loader, sel_registerName("sharedInstance"));
    if (!shared) { CLOG("[snowboard] provider no shared"); return nil; }
    int scale = (int)[UIScreen mainScreen].scale;
    NSArray *selectors = @[@"imageForBundleIdentifier:withScale:",
                          @"imagePathForBundleIdentifier:withScale:",
                          @"imageForBundleIdentifier:withScale:withOverrides:"];
    for (NSString *name in selectors) {
        SEL sel = sel_registerName(name.UTF8String);
        if (![shared respondsToSelector:sel]) { CLOG("[snowboard] %s not supported", name.UTF8String); continue; }
        Method m = class_getInstanceMethod(loader, sel);
        CLOG("[snowboard] %s type=%s", name.UTF8String, m ? method_getTypeEncoding(m) : "-");
        id result = nil;
        if ([name isEqualToString:@"imageForBundleIdentifier:withScale:withOverrides:"]) {
            // Runtime encoding: @32@0:8@16i24B28; overrides is BOOL, not an object.
            result = ((id(*)(id,SEL,NSString*,int,BOOL))objc_msgSend)(shared, sel, bid, scale, YES);
        } else {
            result = ((id(*)(id,SEL,NSString*,int))objc_msgSend)(shared, sel, bid, scale);
        }
        CLOG("[snowboard] %s result=%p desc=%s", name.UTF8String, result, [result description].UTF8String ?: "-");
        if ([result isKindOfClass:UIImage.class]) return result;
        if ([result isKindOfClass:NSString.class]) {
            NSString *path = (NSString *)result;
            NSString *loadPath = path;
            if ([path hasPrefix:@"/var/jb/"]) {
                NSString *suffix = [path substringFromIndex:7];
                loadPath = [[[NSString stringWithUTF8String:getenv("HOME")] stringByAppendingPathComponent:@"Documents/bindfs/var/jb"] stringByAppendingString:suffix];
            } else if ([path hasPrefix:@"/Library/"]) {
                NSString *suffix = [path substringFromIndex:1];
                loadPath = [[[NSString stringWithUTF8String:getenv("HOME")] stringByAppendingPathComponent:@"Documents/bindfs"] stringByAppendingPathComponent:suffix];
            }
            UIImage *img = [UIImage imageWithContentsOfFile:loadPath];
            CLOG("[snowboard] path load %s (mapped %s) => %p size=%s", path.UTF8String, loadPath.UTF8String, img, img ? NSStringFromCGSize(img.size).UTF8String : "-");
            if (img) return img;
        }
    }
    return nil;
}

static void sbh_stage_snowboard_base(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *bootstrap = [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *base = [bootstrap stringByAppendingPathComponent:@"usr/lib/SnowBoardBase.dylib"];
    if (![fm fileExistsAtPath:base]) {
        CLOG("[snowboard] SnowBoardBase.dylib missing at %s", base.UTF8String);
        return;
    }

    // Dependency adapter only: never patch or re-sign installed tweak binaries.
    // The installer must supply a loadable dependency; failures remain explicit.
    // Support-library constructors must see the same process identity as their
    // parent tweak. Loading here with plain dlopen selects non-home hook groups
    // before the launcher can establish the SpringBoard identity.
    void *handle = sbh_dlopen_tweak(base.fileSystemRepresentation);
    CLOG("[snowboard] base dlopen %s => %p %s", base.UTF8String, handle, handle ? "" : dlerror());
    NSString *bindfs = [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString *prefs = [[bindfs stringByAppendingPathComponent:@"var/mobile/Library/Preferences"]
        stringByAppendingPathComponent:@"com.spark.snowboardprefs.plist"];
    // Legacy experiments are not part of normal startup. Let the unmodified
    // tweak own preferences and image hooks instead of bypassing its pipeline.
    if (KGRGetenv("KAGURA_LEGACY_THEME_PROVIDER")) {
        sbh_install_snowboard_prefs_hook(prefs);
        sbh_register_icon_image_provider(sbh_snowboard_icon_image);
    }
    if (KGRGetenv("KAGURA_SB_STATE")) {
        static dispatch_once_t diagnosticOnce;
        dispatch_once(&diagnosticOnce, ^{
            CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL,
                sbh_theme_state_diagnostic, CFSTR("com.spark.snowboard.refreshComplete"), NULL,
                CFNotificationSuspensionBehaviorDeliverImmediately);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ sbh_log_snowboard_state(); });
    }
}

// Read-only theme diagnostics. Never mutates preferences, themes or live icon
// views; used to distinguish "theme not loaded" from "hook not consulted".
static void sbh_log_snowboard_state(void) {
    Class loader = NSClassFromString(@"SnowBoardThemeLoader");
    if (!loader) { CLOG("[sb] ThemeLoader absent"); return; }
    id shared = ((id(*)(id,SEL))objc_msgSend)(loader, sel_registerName("sharedInstance"));
    CLOG("[sb] shared=%p", shared);
    if (!shared) return;
    id loaded = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("loadedThemes"));
    id active = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("activeThemes"));
    id spring = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("springboardTheme"));
    CLOG("[sb] loaded=%s", [loaded description].UTF8String ?: "-");
    CLOG("[sb] active=%s", [active description].UTF8String ?: "-");
    CLOG("[sb] springboard=%s", [spring description].UTF8String ?: "-");
    Class prefs = NSClassFromString(@"SnowBoardPreferencesManager");
    if (prefs && [prefs respondsToSelector:sel_registerName("getPrefs")]) {
        id dict = ((id(*)(id,SEL))objc_msgSend)(prefs, sel_registerName("getPrefs"));
        CLOG("[sb] prefs=%s", [dict description].UTF8String ?: "-");
    }
}

// Diagnostics for the SnowBoard runtime. These are intentionally cheap and only
// read state; they make a failed theme handoff visible in kagura.log.
static NSString *gSnowBoardHostPrefsPath;
static id (*gSnowBoardOriginalGetPrefs)(id, SEL);
static id (*gSnowBoardOriginalGetPref)(id, SEL, id);
static void (*gSnowBoardOriginalSavePrefs)(id, SEL, id);

static NSMutableDictionary *KGSnowBoardHostPrefs(void) {
    if (!gSnowBoardHostPrefsPath.length) return [NSMutableDictionary dictionary];
    NSDictionary *dictionary = [NSDictionary dictionaryWithContentsOfFile:gSnowBoardHostPrefsPath];
    return dictionary ? [dictionary mutableCopy] : [NSMutableDictionary dictionary];
}

static void KGSnowBoardHostWrite(NSDictionary *prefs) {
    if (!gSnowBoardHostPrefsPath.length || ![prefs isKindOfClass:NSDictionary.class]) return;
    [[NSFileManager defaultManager] createDirectoryAtPath:gSnowBoardHostPrefsPath.stringByDeletingLastPathComponent
                              withIntermediateDirectories:YES attributes:nil error:nil];
    [prefs writeToFile:gSnowBoardHostPrefsPath atomically:YES];
    notify_post("com.spark.snowboard.refresh");
    notify_post("com.spark.snowboard.refreshNow");
}

static id KGSnowBoardHostGetPrefs(id self, SEL _cmd) {
    NSMutableDictionary *merged = [NSMutableDictionary dictionary];
    if (gSnowBoardOriginalGetPrefs) {
        id original = gSnowBoardOriginalGetPrefs(self, _cmd);
        if ([original isKindOfClass:NSDictionary.class]) [merged addEntriesFromDictionary:original];
    }
    [merged addEntriesFromDictionary:KGSnowBoardHostPrefs()];
    CLOG("[snowboard] hooked getPrefs merged=%s", [merged description].UTF8String);
    return merged;
}

static id KGSnowBoardHostGetPref(id self, SEL _cmd, id key) {
    NSDictionary *prefs = KGSnowBoardHostPrefs();
    if ([key isKindOfClass:NSString.class] && prefs[key]) return prefs[key];
    return gSnowBoardOriginalGetPref ? gSnowBoardOriginalGetPref(self, _cmd, key) : nil;
}

static void KGSnowBoardHostSavePrefs(id self, SEL _cmd, id prefs) {
    if (gSnowBoardOriginalSavePrefs) gSnowBoardOriginalSavePrefs(self, _cmd, prefs);
    if ([prefs isKindOfClass:NSDictionary.class]) {
        KGSnowBoardHostWrite(prefs);
        CLOG("[snowboard] hooked savePrefs=%s", [prefs description].UTF8String);
    }
}

static void sbh_install_snowboard_prefs_hook(NSString *prefsPath) {
    gSnowBoardHostPrefsPath = [prefsPath copy];
    Class manager = NSClassFromString(@"SnowBoardPreferencesManager");
    if (!manager) { CLOG("[snowboard] prefs manager absent"); return; }
    Method method = class_getClassMethod(manager, sel_registerName("getPrefs"));
    if (method) {
        gSnowBoardOriginalGetPrefs = (id(*)(id,SEL))method_getImplementation(method);
        method_setImplementation(method, (IMP)KGSnowBoardHostGetPrefs);
    }
    method = class_getClassMethod(manager, sel_registerName("getPrefForKey:"));
    if (method) {
        gSnowBoardOriginalGetPref = (id(*)(id,SEL,id))method_getImplementation(method);
        method_setImplementation(method, (IMP)KGSnowBoardHostGetPref);
    }
    method = class_getClassMethod(manager, sel_registerName("savePrefs:"));
    if (method) {
        gSnowBoardOriginalSavePrefs = (void(*)(id,SEL,id))method_getImplementation(method);
        method_setImplementation(method, (IMP)KGSnowBoardHostSavePrefs);
    }
    CLOG("[snowboard] prefs hook installed path=%s get=%p save=%p", gSnowBoardHostPrefsPath.UTF8String,
         gSnowBoardOriginalGetPrefs, gSnowBoardOriginalSavePrefs);
}

static void sbh_apply_icon_treatment(id iv);
static id sbh_icv_icon(UIView* icv);
static UIImage *(*g_sbh_icon_image_provider)(id icon);
static UIView* g_sbh_homeView; // tentative; defined with the home globals below

// Read-only investigation of the live icon rendering graph: which classes exist
// on iOS 27, what the icon views really are, and where their displayed image
// object lives (themed pulls are 220x220, stock renders 60x60 - sizes identify
// the source without guessing). Gated behind KAGURA_ICON_PROBE.
static void sbh_probe_icon_rendering(void) {
    UIView *root = g_sbh_homeView.window ?: UIApplication.sharedApplication.keyWindow;
    if (!root) { CLOG("[probe] no window"); return; }
    const char *interesting[] = {"SBIconNode", "SBIconNodeImageView", "SBIconLegacyImageView",
                                 "SBHIconView", "SBIconImageListView", "SBIconContentImageView",
                                 "SBUIIconImageView", "SBIconViewMap", NULL};
    CLOG("[probe] class presence:");
    for (int i = 0; interesting[i]; i++)
        CLOG("[probe]   %s = %d", interesting[i], NSClassFromString(@(interesting[i])) != nil);
    NSMutableArray *stack = [NSMutableArray arrayWithObject:root];
    int views = 0, detailed = 0;
    while (stack.count) {
        UIView *v = stack.lastObject; [stack removeLastObject];
        [stack addObjectsFromArray:v.subviews];
        NSString *cls = NSStringFromClass(v.class);
        if (![cls containsString:@"Icon"]) continue;
        views++;
        if (detailed >= 10) continue;
        detailed++;
        CLOG("[probe] view[%d] %s frame=%s alpha=%.1f", detailed, cls.UTF8String,
             NSStringFromCGRect(v.frame).UTF8String, (double)v.alpha);
        unsigned int ivn = 0; Ivar *ivs = class_copyIvarList(object_getClass(v), &ivn);
        BOOL layerView = [cls containsString:@"LayerView"];
        for (unsigned int ii = 0; ii < ivn; ii++) {
            const char *iname = ivar_getName(ivs[ii]);
            const char *te = ivar_getTypeEncoding(ivs[ii]);
            if (!iname || !te || te[0] != '@') continue; // objects only; primitives crash object_getIvar reads
            if (!layerView && !strstr(iname, "mage") && !strstr(iname, "ode") && !strstr(iname, "ache") && !strstr(iname, "conView")) continue;
            @try {
                id val = object_getIvar(v, ivs[ii]);
                CLOG("[probe]   ivar %s = %s", iname, val ? NSStringFromClass([val class]).UTF8String : "nil");
            } @catch (NSException *e) { CLOG("[probe]   ivar %s read threw", iname); }
        }
        if (ivs) free(ivs);
        if (layerView) {
            id contents = ((id(*)(id, SEL))objc_msgSend)(v.layer, sel_registerName("contents"));
            CLOG("[probe]   layer.contents=%s cg=%d", contents ? NSStringFromClass([contents class]).UTF8String : "nil",
                 contents && ((id(*)(id, SEL))objc_msgSend)(contents, sel_registerName("CGImage")) ? 1 : 0);
        }
        if ([cls isEqualToString:@"SBIconView"]) {
            const char *cands[] = {"updateImageAnimated:", "setIcon:", "reloadImage", "iconImageDidChange",
                                   "prepareForReuse", "image", "setImage:", "iconImageView", NULL};
            for (int i = 0; cands[i]; i++)
                CLOG("[probe]   SBIconView responds %s = %d", cands[i],
                     [v respondsToSelector:sel_registerName(cands[i])]);
        }
        SEL imageSel = sel_registerName("image");
        if ([v respondsToSelector:imageSel]) {
            UIImage *im = ((UIImage *(*)(id, SEL))objc_msgSend)(v, imageSel);
            CLOG("[probe]   image size=%s cg=%d", im ? NSStringFromCGSize(im.size).UTF8String : "nil",
                 im && im.CGImage ? 1 : 0);
        }
        SEL dispSel = sel_registerName("displayedImage");
        if ([v respondsToSelector:dispSel]) {
            UIImage *im = ((UIImage *(*)(id, SEL))objc_msgSend)(v, dispSel);
            CLOG("[probe]   displayedImage size=%s cg=%d", im ? NSStringFromCGSize(im.size).UTF8String : "nil",
                 im && im.CGImage ? 1 : 0);
        }
    }
    CLOG("[probe] icon-ish views=%d detailed=%d", views, detailed);
}

// SnowBoardBase + the theme loader come up after the icon views have already
// pulled their stock images. updateImageAnimated: alone does not re-query the
// cache - only a full setIcon: reconfiguration does (entering edit mode proved
// it), so sweep the icon views and re-set each image view with its icon.
static void sbh_refresh_icon_images(void) {
    UIView *rootView = g_sbh_homeView.window ?: UIApplication.sharedApplication.keyWindow;
    Class iconViewClass = NSClassFromString(@"SBIconView");
    if (!rootView || !iconViewClass) { CLOG("[snowboard] refresh: no window/class"); return; }
    NSMutableArray *stack = [NSMutableArray arrayWithObject:rootView];
    int n = 0;
    while (stack.count) {
        UIView *v = stack.lastObject; [stack removeLastObject];
        [stack addObjectsFromArray:v.subviews];
        if (![v isKindOfClass:iconViewClass]) continue;
        @try {
            // The visible artwork lives in SBHIconLayerView, which only rebuilds
            // on view-level reconfiguration (what edit mode triggers). Reset the
            // view and re-set its icon so the layer re-queries the themed cache.
            // Never prepare a live, model-owned icon view for reuse: doing so
            // clears more state than setIcon: can safely restore.
            id icon = sbh_icv_icon(v);
            SEL setIcon = sel_registerName("setIcon:");
            if (icon && [v respondsToSelector:setIcon]) ((void (*)(id, SEL, id))objc_msgSend)(v, setIcon, icon);
            n++;
        } @catch (NSException *e) { CLOG("[snowboard] refresh threw %s", e.reason.UTF8String); }
    }
    CLOG("[snowboard] icon refresh via SBIconView reconfigure: %d views", n);
}

static void sbh_debug_snowboard_state(void) {
    Class loader = NSClassFromString(@"SnowBoardThemeLoader");
    if (!loader) { CLOG("[snowboard] ThemeLoader class absent"); return; }
    id shared = ((id(*)(id,SEL))objc_msgSend)(loader, sel_registerName("sharedInstance"));
    CLOG("[snowboard] ThemeLoader=%p shared=%p", loader, shared);
    if (!shared) return;
    id loaded = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("loadedThemes"));
    CLOG("[snowboard] loadedThemes=%s", [loaded description].UTF8String);
    id active = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("activeThemes"));
    CLOG("[snowboard] activeThemes=%s", [active description].UTF8String);
    id sbTheme = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("springboardTheme"));
    CLOG("[snowboard] springboardTheme=%s", [sbTheme description].UTF8String);
    Class prefs = NSClassFromString(@"SnowBoardPreferencesManager");
    if (prefs) {
        id dict = ((id(*)(id,SEL))objc_msgSend)(prefs, sel_registerName("getPrefs"));
        CLOG("[snowboard] prefs=%s", [dict description].UTF8String);
    }
    const char *home = getenv("HOME");
    if (home) {
        NSString *path = [[[[NSString stringWithUTF8String:home]
            stringByAppendingPathComponent:@"Documents/bindfs/var/mobile/Library/Preferences"]
            stringByAppendingPathComponent:@"com.spark.snowboardprefs.plist"] copy];
        NSError *readError = nil;
        NSData *fileData = [NSData dataWithContentsOfFile:path options:0 error:&readError];
        NSDictionary *filePrefs = fileData
            ? [NSPropertyListSerialization propertyListWithData:fileData options:0 format:NULL error:&readError]
            : nil;
        NSArray *fileThemes = [filePrefs isKindOfClass:NSDictionary.class] ? filePrefs[@"LoadedThemes"] : nil;
        CLOG("[snowboard] prefs path=%s exists=%d bytes=%llu error=%s", path.UTF8String,
             [NSFileManager.defaultManager fileExistsAtPath:path], (unsigned long long)fileData.length,
             (readError.localizedDescription ?: @"-").UTF8String);
        CLOG("[snowboard] filePrefs=%s themes=%s", [filePrefs description].UTF8String, [fileThemes description].UTF8String);
        if (fileThemes.count) {
            ((void(*)(id,SEL,id))objc_msgSend)(shared, sel_registerName("setLoadedThemes:"), fileThemes);
            ((void(*)(id,SEL))objc_msgSend)(shared, sel_registerName("reload"));
            id nowLoaded = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("loadedThemes"));
            id nowActive = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("activeThemes"));
            id nowSpring = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("springboardTheme"));
            CLOG("[snowboard] after reload loadedThemes=%s activeThemes=%s springboardTheme=%s",
                 [nowLoaded description].UTF8String, [nowActive description].UTF8String, [nowSpring description].UTF8String);
            if (!nowSpring && [nowLoaded isKindOfClass:NSArray.class] && [nowLoaded count]) {
                ((void(*)(id,SEL,id))objc_msgSend)(shared, sel_registerName("setSpringboardTheme:"), [nowLoaded firstObject]);
                nowSpring = ((id(*)(id,SEL))objc_msgSend)(shared, sel_registerName("springboardTheme"));
                CLOG("[snowboard] forced springboardTheme=%s", [nowSpring description].UTF8String);
            }
        }
    }
    // Icon refresh + edit-mode toggle are opt-in diagnostics now: they mutate
    // live icon views and made the home unstable. Set KAGURA_ICON_REFRESH=1 to
    // exercise them deliberately.
    if (KGRGetenv("KAGURA_ICON_PROBE")) {
        for (double d = 5; d <= 35; d += 10) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (g_sbh_icon_image_provider) sbh_probe_icon_rendering();
            });
        }
    }
    if (!g_sbh_icon_image_provider || !KGRGetenv("KAGURA_ICON_REFRESH")) return;
    for (double d = 0.6; d <= 2.4; d += 0.9) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_refresh_icon_images();
        });
    }
    // Edit-mode toggling is the one reconfiguration path proven to make icon
    // views re-render on this host. A quick YES/NO cycle at launch forces
    // SpringBoard's own image pipeline to pick up the themed artwork.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
            ((void(*)(id, SEL, BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), YES);
        if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("setEditing:animated:")])
            @try { ((void(*)(id, SEL, BOOL, BOOL))objc_msgSend)(g_sbh_rfc, sel_registerName("setEditing:animated:"), YES, NO); } @catch (NSException *e) {}
        CLOG("[snowboard] edit toggle ON (theme apply)");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("setEditing:animated:")])
            @try { ((void(*)(id, SEL, BOOL, BOOL))objc_msgSend)(g_sbh_rfc, sel_registerName("setEditing:animated:"), NO, YES); } @catch (NSException *e) {}
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
            ((void(*)(id, SEL, BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), NO);
        CLOG("[snowboard] edit toggle OFF");
        sbh_refresh_icon_images();
    });
}

// Common injection lifecycle for bundled and installed tweaks. Load before the
// first icon view is constructed; no live-view resets or periodic refreshes.
static NSSet *g_shared_preference_domains;
static NSString *g_shared_preference_container;
static IMP g_original_preference_source_init;
static id sbh_shared_preference_source(id self, SEL command, CFStringRef domain,
                                      CFStringRef user, BOOL byHost, CFStringRef container, id preferences) {
    if (domain && [g_shared_preference_domains containsObject:(__bridge NSString *)domain]) {
        user = kCFPreferencesCurrentUser;
        container = (__bridge CFStringRef)g_shared_preference_container;
        CLOG("[preferences] shared domain=%s", [(__bridge NSString *)domain UTF8String]);
    }
    return ((id(*)(id,SEL,CFStringRef,CFStringRef,BOOL,CFStringRef,id))g_original_preference_source_init)
        (self, command, domain, user, byHost, container, preferences);
}
static void sbh_share_installed_preference_domains(void) {
    NSString *root = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
    g_shared_preference_domains = KGInstalledPreferenceDomains(root);
    g_shared_preference_container = [root stringByAppendingPathComponent:@"var/mobile"];
    [NSFileManager.defaultManager createDirectoryAtPath:
        [g_shared_preference_container stringByAppendingPathComponent:@"Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    Class cls = NSClassFromString(@"CFPrefsPlistSource");
    SEL selector = sel_registerName("initWithDomain:user:byHost:containerPath:containingPreferences:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 7) return;
    // CFString pointers and Objective-C objects share the pointer ABI. Reject
    // changed runtime signatures instead of installing an incompatible hook.
    char type[32];
    method_getReturnType(method, type, sizeof(type));
    if (type[0] != '@') return;
    for (unsigned i = 2; i < 7; i++) {
        method_getArgumentType(method, i, type, sizeof(type));
        if (i == 4 ? (type[0] != 'B' && type[0] != 'c') : (type[0] != '@' && type[0] != '^')) return;
    }
    if (!g_original_preference_source_init && KGReplaceInstanceMethod(cls, selector,
        (IMP)sbh_shared_preference_source, &g_original_preference_source_init, method_getTypeEncoding(method))) {
        CLOG("[preferences] sharing %lu installed domains", (unsigned long)g_shared_preference_domains.count);
        for (NSString *domain in g_shared_preference_domains) {
            NSString *path = [[g_shared_preference_container stringByAppendingPathComponent:@"Library/Preferences"]
                stringByAppendingPathComponent:[domain stringByAppendingString:@".plist"]];
            NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:path];
            if (![saved isKindOfClass:NSDictionary.class] || !saved.count) continue;
            NSUserDefaults *defaults = [[NSUserDefaults alloc] initWithSuiteName:domain];
            BOOL matches = YES;
            for (NSString *key in saved) {
                if (![[defaults objectForKey:key] isEqual:saved[key]]) { matches = NO; break; }
            }
            CLOG("[preferences] shared readback domain=%s matches=%d keys=%lu", domain.UTF8String,
                matches, (unsigned long)saved.count);
        }
    }
}
static int sbh_load_tweaks(void) {
    if (g_tweaks_loaded) return 0;
    g_tweaks_loaded = 1;
    sbh_install_springboard_compat();
    if (KGRGetenv("KAGURA_NO_TWEAKS")) {
        CLOG("[tw] diagnostic mode: all tweak injection disabled");
        return 0;
    }
    sbh_load_kgellekit();
    sbh_install_substrate_compat();
    sbh_share_installed_preference_domains();
    NSString *home = NSHomeDirectory();
    NSString *documents = [home stringByAppendingPathComponent:@"Documents"];
    // Explicit preparation diagnostic for imported copies only. Use the same
    // architecture/dependency/signing pipeline as preference-plugin installs;
    // never rewrite an installed package or enable a tweak from this path.
    const char *prepareName = KGRGetenv("KAGURA_PREPARE_TWEAK");
    if (prepareName && prepareName[0]) {
        NSString *name = @(prepareName);
        NSString *staging = [documents stringByAppendingPathComponent:@"Library/KAGURA/PreparedTweaks"];
        NSString *path = [staging stringByAppendingPathComponent:name];
        NSString *resolved = path.stringByResolvingSymlinksInPath;
        NSError *error = nil;
        BOOL valid = [name isEqualToString:name.lastPathComponent] && ![name hasPrefix:@"."] &&
            [name.pathExtension isEqualToString:@"dylib"] &&
            [resolved.stringByDeletingLastPathComponent isEqualToString:staging.stringByResolvingSymlinksInPath];
        BOOL ok = valid && [KGIPAInstaller prepareTweakAtPath:path error:&error];
        CLOG("[tweak-prepare] file=%s success=%d error=%s", name.UTF8String, ok,
            error.localizedDescription.UTF8String ?: (valid ? "-" : "invalid staging filename"));
    }
    NSString *state = [documents stringByAppendingPathComponent:@"tweaks"];
    NSString *pending = [state stringByAppendingPathComponent:@".kagura_pending"];
    NSString *disabledPath = [state stringByAppendingPathComponent:@".kagura_disabled"];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:nil];
    // A legacy pending marker is ambiguous: preserve it for recovery rather
    // than blaming whichever tweak happened to load last in another build.
    NSString *priorMarker = [NSString stringWithContentsOfFile:pending encoding:NSUTF8StringEncoding error:nil];
    NSString *failedConstructor = KGTweakNameFromCrashMarker(priorMarker);
    if ([fm fileExistsAtPath:pending]) {
        NSString *backup = [state stringByAppendingPathComponent:
            [@".kagura_pending.previous-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        [fm moveItemAtPath:pending toPath:backup error:nil];
        CLOG("[tw] preserved prior pending marker; no automatic attribution");
    }
    NSString *disabledText = [NSString stringWithContentsOfFile:disabledPath encoding:NSUTF8StringEncoding error:nil];
    NSMutableSet *disabled = [NSMutableSet set];
    for (NSString *line in [disabledText componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *name = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (name.length) [disabled addObject:name];
    }
    if (failedConstructor) {
        [disabled addObject:failedConstructor];
        [[[disabled.allObjects sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@"\n"]
            writeToFile:disabledPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CLOG("[tw] disabled failed constructor: %s", failedConstructor.UTF8String);
    }
    if (KGRGetenv("KAGURA_TWEAKS_RESET")) {
        [disabled removeAllObjects];
        [fm removeItemAtPath:disabledPath error:nil];
    }
    const char *onlyValue = KGRGetenv("KAGURA_TWEAKS_ONLY");
    NSArray *only = onlyValue ? KGParseTweakNames(onlyValue) : nil;
    // Explicit, process-local retry for isolated diagnostics. Never clears the
    // user's persisted disabled set and cannot enable an unselected tweak.
    for (NSString *name in KGParseTweakNames(KGRGetenv("KAGURA_TWEAKS_RETRY"))) {
        if (only && [only containsObject:name]) {
            [disabled removeObject:name];
            CLOG("[tw] session-only constructor retry: %s", name.UTF8String);
        }
    }
    const char *skipValue = KGRGetenv("KAGURA_TWEAKS_SKIP");
    NSArray *skip = skipValue ? KGParseTweakNames(skipValue) : @[@"Rail", @"PreferenceLoader"];
    NSMutableArray *directories = [NSMutableArray arrayWithObject:
        [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Tweaks"]];
    for (NSString *relative in @[@"", @"tweaks", @"bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries",
         @"bindfs/Library/MobileSubstrate/DynamicLibraries", @"bindfs/var/jb/Library/TweakInject",
         @"bindfs/Library/TweakInject", @"Tweaks"])
        [directories addObject:[documents stringByAppendingPathComponent:relative]];
    NSArray *installedRoots = @[
        [documents stringByAppendingPathComponent:@"bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries"],
        [documents stringByAppendingPathComponent:@"bindfs/var/jb/Library/TweakInject"],
        [documents stringByAppendingPathComponent:@"bindfs/Library/MobileSubstrate/DynamicLibraries"],
        [documents stringByAppendingPathComponent:@"bindfs/Library/TweakInject"]];
    NSDictionary *installed = KGReconcileInstalledTweaks(installedRoots,
        [documents stringByAppendingPathComponent:@"Library/KAGURA/InstalledTweaks"],
        [KGEnvironmentStore signingInfo][@"fingerprint"] ?: @"bundled-identity",
        ^BOOL(NSString *binary, NSError **error) {
            return [KGIPAInstaller prepareTweakAtPath:binary error:error];
        }, ^(NSString *message) { CLOG("[installed-tweaks] %s", message.UTF8String); });
    // Guest apps staged under a previous (or absent) signing identity keep that
    // team's signature; the appex then rejects them with "different Team IDs"
    // under library validation. Re-sign every staged app once per identity
    // change, keyed the same way as the tweak reconcile above. Staging stamps
    // key on payload bytes only, so they never notice an identity switch.
    {
        NSString *fingerprint = [KGEnvironmentStore signingInfo][@"fingerprint"];
        NSString *markerPath = [documents stringByAppendingPathComponent:@"Library/KAGURA/.signed-apps-fingerprint"];
        NSString *have = [NSString stringWithContentsOfFile:markerPath encoding:NSUTF8StringEncoding error:nil];
        if (fingerprint.length && ![fingerprint isEqualToString:have]) {
            NSError *sweepError = nil;
            BOOL swept = YES;
            NSString *appsRoot = [documents stringByAppendingPathComponent:@"Applications"];
            for (NSString *entry in [NSFileManager.defaultManager contentsOfDirectoryAtPath:appsRoot error:nil]) {
                if (![entry.pathExtension isEqualToString:@"app"]) continue;
                swept = swept && [KGEnvironmentStore signMachOFilesAt:
                    [appsRoot stringByAppendingPathComponent:entry] error:&sweepError];
            }
            if (swept) {
                [fingerprint writeToFile:markerPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
                CLOG("[guest-sign] staged apps re-signed for %s", fingerprint.UTF8String);
            } else {
                CLOG("[guest-sign] re-sign sweep failed: %s",
                     sweepError.localizedDescription.UTF8String ?: "-");
            }
        }
    }
    NSMutableArray *loadPaths = [installed[@"paths"] mutableCopy];
    NSSet *managedNames = installed[@"managedNames"];
    for (NSString *path in KGDiscoverTweakPaths(directories))
        if (![managedNames containsObject:path.lastPathComponent]) [loadPaths addObject:path];
    // Refresh generation-local adapters after app relocation, including cache hits.
    NSString *shim = [NSBundle.mainBundle pathForResource:@"KGCydiaSubstrate" ofType:@"dylib" inDirectory:@"Fonts"];
    for (NSString *binary in installed[@"paths"]) {
        CLOG("[installed-tweaks] selected prepared copy=%s", binary.UTF8String);
        NSString *directory = binary.stringByDeletingLastPathComponent;
        if (shim) KGRefreshHostLink([directory stringByAppendingPathComponent:@".KGCydiaSubstrate"], shim, nil);
        KGRefreshHostLink([directory stringByAppendingPathComponent:@".jbroot"],
            [documents stringByAppendingPathComponent:@"bindfs/var/jb"], nil);
        KGRefreshHostLink([directory stringByAppendingPathComponent:@"libprefs"],
            [documents stringByAppendingPathComponent:@"bindfs/var/jb/usr/lib/libprefs.dylib"], nil);
    }
    // PreferenceBundles are UI plugins, not injection directories.
    int loaded = 0;
    for (NSString *path in loadPaths) {
        NSString *name = path.lastPathComponent.stringByDeletingPathExtension;
        if ((!only || [only containsObject:name]) && [disabled containsObject:name])
            CLOG("[tw] skip disabled: %s", name.UTF8String);
        if ([name containsString:@"KGProbeTweak"] || !KGTweakNameIsEnabled(name, only, skip, disabled)) continue;
        NSString *plistPath = [path.stringByDeletingPathExtension stringByAppendingPathExtension:@"plist"];
        id filter = [fm fileExistsAtPath:plistPath] ? [NSDictionary dictionaryWithContentsOfFile:plistPath] : nil;
        if ([fm fileExistsAtPath:plistPath] && !filter) {
            CLOG("[tw] malformed injection filter: %s", name.UTF8String);
            continue;
        }
        NSSet *bundles = [NSSet setWithArray:@[@"com.apple.springboard", NSBundle.mainBundle.bundleIdentifier ?: @""]];
        NSSet *executables = [NSSet setWithArray:@[@"SpringBoard", NSProcessInfo.processInfo.processName]];
        if (!KGTweakFilterMatches(filter, bundles, executables, ^BOOL(NSString *cls) {
            return NSClassFromString(cls) != Nil;
        }, kCFCoreFoundationVersionNumber)) {
            CLOG("[tw] injection filter does not match host: %s", name.UTF8String);
            continue;
        }
        NSString *marker = [@"constructor-v2:" stringByAppendingString:name];
        [marker writeToFile:pending atomically:YES encoding:NSUTF8StringEncoding error:nil];
        snprintf(g_last_tweak_name, sizeof(g_last_tweak_name), "%s", marker.UTF8String);
        @try {
            // Legacy package dependency adapter; no theme selection, image
            // replacement, binary rewriting or preference mutation here.
            if ([name caseInsensitiveCompare:@"Snowboard"] == NSOrderedSame) sbh_stage_snowboard_base();
            void *handle = sbh_dlopen_tweak(path.fileSystemRepresentation);
            if (handle) loaded++;
            const char *error = handle ? "" : dlerror();
            CLOG("[tw] dlopen %s => %p %s", path.lastPathComponent.UTF8String, handle, error ?: "unknown loader error");
        } @catch (NSException *exception) {
            CLOG("[tw] constructor exception %s: %s", name.UTF8String, exception.reason.UTF8String);
        } @finally {
            g_last_tweak_name[0] = 0;
            [fm removeItemAtPath:pending error:nil];
        }
    }
    CLOG("[tw] loaded %d tweak(s), hooks=%d missing=%d", loaded, g_tweak_hook_count, g_tweak_hook_missing);
    return loaded;
}


// ==================== userland bindfs ========================================================
// Remap a set of prefixes into <container>/bindfs so SpringBoard's own state files and tweak
// preference paths resolve to our fabricated tree. Non-existent mappings fall through to the real
// path, so nothing else changes. Enabled with KAGURA_BINDFS (comma separated prefixes).
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>

static char  g_bindfs_root[512];
// Resolved in sbh_bindfs_rebind_c(); used by sbh_bind to test whether a mapped path exists. The
// __interpose originals (r_fstatat) never resolve on this OS, which silently disabled the mapping.
static int (*g_bindfs_real_stat)(const char*, struct stat*);
// Exposed to the guest side (LCGuestUI.m): the real directory the bindfs maps into, e.g.
// <app container>/Documents/bindfs. `/var/jb/...` becomes <root>/var/jb/... for spawned tools.
const char *KGBindfsRoot(void) { return g_bindfs_root; }
static char  g_bindfs_prefixes[16][256];
static int   g_bindfs_n = 0;

// Forward declaration: defined with the litehook rebinds below; used by both the
// rebind hooks (h_*) and the __interpose shims (sbh_fs_*) to trace entry points.
static void sbh_dbg_fs(const char* hook, const char* p, const char* q);

// prefix match WITH boundary: "/var/jbfoo" must NOT match "/var/jb"
static inline int sbh_prefixof(const char* path, const char* pre) {
    size_t L = strlen(pre);
    return L && strncmp(path, pre, L) == 0 && (path[L] == '/' || path[L] == 0);
}

static int (*r_openat)(int, const char*, int, ...);
static int (*r_faccessat)(int, const char*, int, int);
static int (*r_fstatat)(int, const char*, struct stat*, int);
static int (*r_statfs)(const char*, struct statfs*);
static ssize_t (*r_readlinkat)(int, const char*, char*, size_t);
static DIR* (*r_opendir)(const char*);
static int (*r_mkdir)(const char*, mode_t);
static int (*r_unlinkat)(int, const char*, int);
static int (*r_renameat)(int, const char*, int, const char*);

extern char g_sbhHostAppBundle[1024];   // snapshot from LCBootstrap.m (see main())

// Rootless libroot semantics: the jailbreak root (/var/jb) contains the bootstrap, but the
// DATA containers (/var/mobile, /var/containers, /private/var/tmp) live OUTSIDE it. Guests
// that compute rootfs(home) — Sileo does this for its database/Library paths — therefore ask
// for "/var/jb/var/mobile/Containers/.../SileoData/...", which must resolve to the real
// "/var/mobile/Containers/...". Strip the /var/jb prefix for those data roots.
static const char* sbh_bind_data(const char* path, char* buf, size_t n) {
    static const char* kDataRoots[] = {
        "/var/jb/var/mobile", "/var/jb/var/containers", "/var/jb/var/tmp",
        "/var/jb/private/var/mobile", "/var/jb/private/var/containers",
        "/var/jb/private/var/tmp", NULL
    };
    if (!path) return NULL;
    for (int i = 0; kDataRoots[i]; i++) {
        if (!sbh_prefixof(path, kDataRoots[i])) continue;
        snprintf(buf, n, "%s", path + 7);   // strip "/var/jb" -> real host path
        return buf;
    }
    return NULL;
}

// Sileo switches between two layouts. With the rootless marker visible, CommandPath.prefix is
// "/var/jb" and every path it computes carries that prefix — which only our hooks can resolve.
// Its database goes through libsqlite3 and its files through Foundation, and NEITHER can be
// intercepted on this OS (the dyld shared cache resolves those calls without a GOT slot, so
// litehook rebinding and __DATA,__interpose both miss them). Those callers need paths the KERNEL
// can resolve, so Sileo runs in the ROOTFUL layout instead: /usr/bin, /etc/apt, /var/lib/apt,
// /Library/dpkg. The bootstrap still lives at <bindfs>/var/jb on disk; the roots below are
// bridged into it so read-only callers see the same tree as the hooks do.
static int sbh_rootful_forced(void);
static const char* kRootfulRoots[] = {
    // NOTE: "/usr/lib" is deliberately absent — mapping it would shadow the system dylib paths
    // for hooked callers. Only the tool/state subtrees the bootstrap actually owns are bridged.
    "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/share/",
    "/bin/", "/sbin/", "/etc/", "/Library/",
    "/var/lib/", "/var/cache/", "/var/log/", "/var/db/", NULL
};
static const char* sbh_bind_rootful(const char* path, char* buf, size_t n, int force) {
    if (!g_bindfs_n || !path || path[0] != '/' || !g_bindfs_root[0]) return NULL;
    if (!sbh_rootful_forced()) return NULL;   // rootless is the default layout
    int managed = 0;
    for (int i = 0; kRootfulRoots[i]; i++) {
        size_t L = strlen(kRootfulRoots[i]);
        if (!strncmp(path, kRootfulRoots[i], L)) { managed = 1; break; }
    }
    if (!managed) return NULL;
    snprintf(buf, n, "%s/var/jb%s", g_bindfs_root, path);
    if (force) return buf;
    struct stat st;
    if (g_bindfs_real_stat && g_bindfs_real_stat(buf, &st) == 0) return buf;
    return NULL;
}

// The marker that selects the rootless layout. Rootless is the DEFAULT (Sileo's apt/dpkg paths
// must be /var/jb/...). KAGURA_FORCE_ROOTFUL=1 hides the marker instead, which switches Sileo to
// the rootful layout; that was the earlier workaround for a stock Sileo build whose database path
// could not be resolved by libsqlite3. Kept as a diagnostic fallback only.
static int sbh_rootful_forced(void) {
    static int forced = -1;
    if (forced < 0) forced = KGRGetenv("KAGURA_FORCE_ROOTFUL") ? 1 : 0;
    return forced;
}
static int sbh_hidden(const char* p) {
    if (!p || !sbh_rootful_forced()) return 0;
    static const char* kHidden[] = {
        "/var/jb/.procursus_strapped", "/private/var/jb/.procursus_strapped", NULL
    };
    for (int i = 0; kHidden[i]; i++) if (!strcmp(p, kHidden[i])) { errno = ENOENT; return 1; }
    return 0;
}

static const char* sbh_bind(const char* path, char* buf, size_t n) {
    if (!g_bindfs_n || !path) return path;
    const char *preferences = KGMapSharedPreferencesPath(path, g_bindfs_root, buf, n);
    if (preferences) return preferences;
    // NOTE: sbh_bind_data writes into the buffer it is given and returns that same pointer;
    // it must be the CALLER's buffer, otherwise we return a pointer into a dead stack frame
    // and the subsequent syscall sees garbage (the data-container paths are exactly the ones
    // Sileo uses, so this broke every /var/jb/var/mobile/... operation).
    if (sbh_bind_data(path, buf, n)) return buf;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(path, g_bindfs_prefixes[i])) continue;
        {
            snprintf(buf, n, "%s%s", g_bindfs_root, path);
            struct stat st;
            int probe = -1;
            if (g_bindfs_real_stat) probe = g_bindfs_real_stat(buf, &st);
            else if (r_fstatat) probe = r_fstatat(AT_FDCWD, buf, &st, 0);
            // stat follows symlinks. A dangling link is still an existing directory
            // entry, and lstat/readlink/rename must operate on the mapped link rather
            // than accidentally falling back to the real /var/jb path.
            if (probe != 0 && r_fstatat) probe = r_fstatat(AT_FDCWD, buf, &st, AT_SYMLINK_NOFOLLOW);
            if (probe == 0) {
                if (strstr(path, "jb") || strstr(path, "procursus") || strstr(path, "dopamine")) {
                    static int nlog = 0;
                    if (nlog < 40) { nlog++; CLOG("[fs] map %s -> %s", path, buf); }
                }
                return buf;
            }
            // No bundle fallback: the bindfs mirrors the bundled ProcursusBootstrap with
            // symlink leaves (sbh_link_bundled_bootstrap), so a missing mapped path is a
            // genuine ENOENT — passing the original through keeps that semantic intact.
            if (strstr(path, "procursus") || strstr(path, "dopamine")) {
                static int nlog2 = 0;
                if (nlog2 < 20) { nlog2++; CLOG("[fs] MISS %s (looked for %s)", path, buf); }
            }
            return path;                 // not present in the fake tree -> use the real one
        }
    }
    {   // rootful layout: /usr/bin, /etc/apt, /var/lib/apt, /Library/dpkg -> <bindfs>/var/jb/...
        const char* r = sbh_bind_rootful(path, buf, n, 0);
        if (r) return r;
    }
    return path;
}

// Exposed so the EXEC BRIDGE (compiled into the main executable, whose own libc calls are NOT
// reliably intercepted by litehook/interpose) can map guest paths explicitly. Callers:
//   applyActions' fd actions, EBLOG file dump. forceCreate: with O_CREAT, always map a bindfs
// prefix path into the fake tree even when the file does not exist yet (writes must stay local).
const char* KGBindfsMapPath(const char* path, char* buf, size_t n, int forceCreate) {
    // Data containers are never inside the jailbreak root (see sbh_bind_data).
    {
        char db[1024];
        const char* d = sbh_bind_data(path, db, sizeof(db));
        if (d) { if (d != path) snprintf(buf, n, "%s", d); return buf; }
    }
    // forceCreate (write/create intent) must ALWAYS land inside the fake tree:
    // sbh_bind may hand back the bundled-bootstrap path for directories that exist
    // in the bundle (e.g. /var/jb/usr/bin), which is read-only — creating a file
    // there fails. Reads keep the bootstrap fallback (needed for bundled sh, etc.).
    if (forceCreate && path && g_bindfs_n) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (sbh_prefixof(path, g_bindfs_prefixes[i])) {
                snprintf(buf, n, "%s%s", g_bindfs_root, path);
                return buf;
            }
        }
    }
    const char* q = sbh_bind(path, buf, n);
    if (q == path && (forceCreate || !g_bindfs_real_stat) && path && g_bindfs_n) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (sbh_prefixof(path, g_bindfs_prefixes[i])) {
                snprintf(buf, n, "%s%s", g_bindfs_root, path);
                return buf;
            }
        }
    }
    if (q == path && path && g_bindfs_n) {
        // Rootful tool/state paths (/usr/bin/dpkg, /var/lib/dpkg, /etc/apt) live in the same
        // bootstrap tree; the exec bridge and spawned guests must resolve them too.
        const char* r = sbh_bind_rootful(path, buf, n, forceCreate);
        if (r) return r;
    }
    return q;
}
static int sbh_fs_openat(int fd, const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    sbh_dbg_fs("sbh_fs_openat", p, NULL);
    if (!g_bindfs_n || !r_openat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    // O_CREAT on a not-yet-existing bindfs path MUST stay inside the fake tree: sbh_bind
    // returns the REAL path when the mapped file doesn't exist yet, which sends new-file
    // creation into the (read-only) bootstrap symlink. Force the mapped path for creates.
    if (q == p) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!sbh_prefixof(p, g_bindfs_prefixes[i])) continue;
            { snprintf(b, sizeof(b), "%s%s", g_bindfs_root, p); q = b; break; }
        }
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    } else CLOG("[fs] openat %s -> %s", p, q);
    return r_openat(fd, q, flags, m);
}
static int sbh_fs_faccessat(int fd, const char* p, int mode, int flags) {
    sbh_dbg_fs("sbh_fs_faccessat", p, NULL);
    if (sbh_hidden(p)) return -1;
    if (!g_bindfs_n || !r_faccessat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_faccessat(fd, q, mode, flags);
}
static int sbh_fs_fstatat(int fd, const char* p, struct stat* st, int flags) {
    sbh_dbg_fs("sbh_fs_fstatat", p, NULL);
    if (sbh_hidden(p)) return -1;
    if (!g_bindfs_n || !r_fstatat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_fstatat(fd, q, st, flags);
}
static int sbh_fs_statfs(const char* p, struct statfs* st) {
    if (!g_bindfs_n || !r_statfs) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_statfs(q, st);
}
static ssize_t sbh_fs_readlinkat(int fd, const char* p, char* out, size_t n) {
    if (!g_bindfs_n || !r_readlinkat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_readlinkat(fd, q, out, n);
}
static DIR* sbh_fs_opendir(const char* p) {
    sbh_dbg_fs("sbh_fs_opendir", p, NULL);
    if (!g_bindfs_n || !r_opendir) { errno = ENOSYS; return NULL; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q != p) CLOG("[fs] opendir %s -> %s", p, q);
    return r_opendir(q);
}
static int sbh_fs_mkdir(const char* p, mode_t m) {
    if (!g_bindfs_n || !r_mkdir) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q != p) { char dir[1024]; snprintf(dir, sizeof(dir), "%s", q);
                  for (char* c = dir + strlen(g_bindfs_root) + 1; *c; c++) if (*c == '/') { *c = 0; r_mkdir(dir, 0755); *c = '/'; } }
    return r_mkdir(q, m);
}
static int sbh_fs_unlinkat(int fd, const char* p, int f) {
    if (!g_bindfs_n || !r_unlinkat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_unlinkat(fd, q, f);
}
static int sbh_fs_renameat(int a, const char* o, int b2, const char* nn) {
    if (!g_bindfs_n || !r_renameat) { errno = ENOSYS; return -1; }
    char bo[1024], bn[1024];
    const char* qo = sbh_bind(o, bo, sizeof(bo));
    const char* qn = sbh_bind(nn, bn, sizeof(bn));
    return r_renameat(a, qo, b2, qn);
}



// ============ bundled Procursus bootstrap =====================================================
// The app data container is recreated on every install, so the bootstrap ships inside the app
// bundle and is linked into the bindfs as <bindfs>/var/jb on first launch.
// Depth-limited mirror of the bundle's ProcursusBootstrap into the bindfs, matching the
// backings a real bootstrap tarball would produce:
//  - binaries (bin/, sbin/, usr/) keep symlink leaves pointing at the CURRENT bundle path
//    (read-only content, zero data cost when the bundle moves between installs),
//  - mutable trees (var/, etc/, Library/, ...) are COPIES — dpkg hardlinks/replaces state
//    files there (status, apt lists, conffiles) and a symlink into the read-only bundle
//    would make every write fail with EPERM,
//  - directories become REAL directories (dpkg must be able to create files in them),
//  - an existing REAL file (previously installed by dpkg) always wins and is left alone.
// Re-running repoints stale symlinks (bundle UUID changes on every app reinstall) and
// copies files that are missing; dpkg-owned real files are never touched.
static void sbh_bindfs_copy(NSString *src, NSString *dst);
static int sbh_bindfs_mirror(NSString *src, NSString *dst, int depth, BOOL copyMode) {
    if (depth > 12) return 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *e = nil;
    NSArray *ents = [fm contentsOfDirectoryAtPath:src error:&e];
    if (!ents) return 0;
    int n = 0;
    for (NSString *name in ents) {
        NSString *s = [src stringByAppendingPathComponent:name];
        NSString *d = [dst stringByAppendingPathComponent:name];
        NSDictionary *ft = [fm attributesOfItemAtPath:s error:nil];
        if (!ft) continue;
        NSString *dtype = [fm attributesOfItemAtPath:d error:nil][NSFileType];
        if ([ft[NSFileType] isEqual: NSFileTypeDirectory]) {
            if (dtype && ![dtype isEqual: NSFileTypeDirectory]) {
                [fm removeItemAtPath:d error:nil];   // symlink/file in the way of a real dir
                dtype = nil;
            }
            if (!dtype && ![fm createDirectoryAtPath:d withIntermediateDirectories:NO attributes:nil error:nil]) continue;
            // policy: copies under var/, etc/, Library/, ... ; symlinks under bin/, sbin/, usr/
            BOOL subCopy = copyMode || (depth == 0 && ![name isEqual:@"usr"] &&
                                       ![name isEqual:@"bin"] && ![name isEqual:@"sbin"]);
            n += sbh_bindfs_mirror(s, d, depth + 1, subCopy);
        } else if (copyMode) {
            // mutable leaf: real file in the bindfs; dpkg-owned real files win, stale
            // symlinks from a previous run are replaced by a fresh copy.
            if (dtype && ![dtype isEqual: NSFileTypeSymbolicLink]) continue;
            if (dtype) [fm removeItemAtPath:d error:nil];
            if (![fm copyItemAtPath:s toPath:d error:nil]) continue;
            n++;
        } else {
            // read-only leaf (file or symlink in the bundle): real dpkg-installed files
            // win; stale symlinks from a previous bundle path are repointed; missing
            // entries are linked.
            if (dtype && ![dtype isEqual: NSFileTypeSymbolicLink]) continue;
            if (dtype) [fm removeItemAtPath:d error:nil];
            if (![fm createSymbolicLinkAtPath:d withDestinationPath:s error:nil]) continue;
            n++;
        }
    }
    return n;
}

static void sbh_bindfs_copy(NSString *src, NSString *dst) { sbh_bindfs_mirror(src, dst, 0, YES); }
__attribute__((unused)) static void sbh_bindfs_copy_unused_marker(void);   // keep the helper referenced
static void sbh_bindfs_copy_unused_marker(void) { if (0) sbh_bindfs_copy(@"x", @"y"); }

// True bindfs: the bundle's ProcursusBootstrap tree is materialized into the bindfs with
// symlink leaves, so /var/jb/... is a single self-contained tree — no union fallback needed,
// and reads of bundled tools resolve through the same mapping as writes.
static void sbh_link_bundled_bootstrap(void) {
    if (!g_bindfs_n || !g_sbhHostAppBundle[0]) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dst = [NSString stringWithFormat:@"%s/var/jb", g_bindfs_root];
    NSString *src = [KGEnvironmentStore componentPath:@"ProcursusBootstrap"];
    // /var/jb must be a REAL directory inside the bindfs: a symlink to the (per-install,
    // read-only) bundle breaks every write under /var/jb.
    NSDictionary *attr = [fm attributesOfItemAtPath:dst error:nil];
    if (attr && [attr[NSFileType] isEqual: NSFileTypeSymbolicLink]) {
        [fm removeItemAtPath:dst error:nil];
        attr = nil;
        CLOG("[fs] removed /var/jb symlink (writes must live in the bindfs)");
    }
    if (!attr) {
        [fm createDirectoryAtPath:dst withIntermediateDirectories:YES attributes:nil error:nil];
    }
    // Marker records the bundle path the symlinks point at. Reinstalling the app changes the
    // bundle UUID, so a mismatch (or a missing marker) triggers a full re-link.
    NSString *marker = [dst stringByAppendingPathComponent:@".sbh-bindfs-bundle.txt"];
    NSString *bundle = [NSString stringWithUTF8String:g_sbhHostAppBundle];
    NSString *expect = [NSString stringWithFormat:@"%@ %@ bindfs-v2", bundle, src];
    NSString *stored = [NSString stringWithContentsOfFile:marker encoding:NSUTF8StringEncoding error:nil];
    int nLinked = 0;
    if (![stored isEqualToString:expect]) {
        // relink: symlink mode needs the CURRENT bundle path; copy mode refreshes missing
        // state files and replaces stale symlinks from older policy runs.
        nLinked = sbh_bindfs_mirror(src, dst, 0, NO);
        [expect writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CLOG("[fs] bindfs bootstrap relinked v2: %d entries -> %s", nLinked, src.UTF8String);
    }
    // The bridge registers /var/jb/bin/busybox (in-process busy_entry), but the SHELL's PATH
    // search stat()s the path before exec'ing. The Procursus bundle does not ship busybox, so
    // point the path at libBusyBox.dylib by hand — the exec itself is intercepted by the
    // bridge, so the symlink's content never runs.
    {
        NSString *bin = [dst stringByAppendingPathComponent:@"bin"];
        [fm createDirectoryAtPath:bin withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *bb = [bin stringByAppendingPathComponent:@"busybox"];
        // Always (re)point at the CURRENT bundle: reinstalling the app changes the bundle
        // UUID, which leaves the old symlink dangling and the shell's stat() rejects it.
        NSString *target = [[NSString stringWithUTF8String:g_sbhHostAppBundle]
                            stringByAppendingPathComponent:@"libBusyBox.dylib"];
        NSString *oldTarget = [fm destinationOfSymbolicLinkAtPath:bb error:nil];
        if (oldTarget && ![oldTarget isEqualToString:target]) {
            [fm removeItemAtPath:bb error:nil];
            oldTarget = nil;
        }
        if (!oldTarget && [fm fileExistsAtPath:target]) {
            [fm createSymbolicLinkAtPath:bb withDestinationPath:target error:nil];
            CLOG("[fs] /var/jb/bin/busybox -> %s", target.UTF8String);
        }
    }
}

// ============ bindfs C API rebinding (litehook) ===============================================
// The __interpose table above is not applied by dyld for the main executable, so the common C file
// APIs are rebound explicitly. This is what makes /var/jb (and the SpringBoard prefixes) resolve for
// Swift/Foundation code that talks to stat()/access()/fopen() directly.
#include "litehook/src/litehook.h"

static int (*o_stat)(const char*, struct stat*);
static int (*o_lstat)(const char*, struct stat*);
static int (*o_access)(const char*, int);
static FILE* (*o_fopen)(const char*, const char*);
static int (*o_open)(const char*, int, ...);
static int (*o_openat)(int, const char*, int, ...);
static int (*o_unlink)(const char*);
static int (*o_mkdir)(const char*, mode_t);
static int (*o_mkdirat)(int, const char*, mode_t);
static int (*o_rmdir)(const char*);
static DIR* (*o_opendir)(const char*);
static ssize_t (*o_readlink)(const char*, char*, size_t);
// AT-variants. BusyBox and other ported tools resolve paths through the *at calls on
// Darwin; they are absent from the broken __interpose table (whose r_* originals never
// resolve here), so they need the same litehook rebinds as the plain names.
static int (*o_fstatat)(int, const char*, struct stat*, int);
static int (*o_faccessat)(int, const char*, int, int);
static int (*o_statfs)(const char*, struct statfs*);
static int (*o_statvfs)(const char*, struct statvfs*);
static ssize_t (*o_readlinkat)(int, const char*, char*, size_t);
static int (*o_unlinkat)(int, const char*, int);
static int (*o_renameat)(int, const char*, int, const char*);
static int (*o_chdir)(const char*);
static char* (*o_getcwd)(char*, size_t);
// apt canonicalizes every list/status path with realpath() and then adjusts ownership and
// mode with chmod(); neither went through the bindfs translation, so "update" ended with
// "flAbsPath on /var/jb/var/lib/dpkg/status failed" and a pile of chmod warnings.
static char* (*o_realpath)(const char*, char*);
static char* (*o_realpath_extsn)(const char*, char*);   // realpath$DARWIN_EXTSN: what libapt binds
static int (*o_utimes)(const char*, const struct timeval[2]);
static int (*o_mkstemp)(char*);
static int (*o_mkstemps)(char*, int);
static int (*o_select)(int, fd_set*, fd_set*, fd_set*, struct timeval*);
static int (*o_chmod)(const char*, mode_t);
static int (*o_fchmod)(int, mode_t);
static int (*o_rename)(const char*, const char*);

// Write-mode mapping: bindfs-prefix paths ALWAYS resolve into the fake tree for
// writers (create) even when the file/dir does not exist yet — otherwise dpkg's
// fopen("w")/mkdir()/rename() on a fresh bindfs path is handed the ORIGINAL
// /var/jb/... string to a real POSIX layer where it cannot exist.
static const char* sbh_bind_w(const char* path, char* buf, size_t n) {
    if (!g_bindfs_n || !path) return path;
    // See sbh_bind: the buffer passed to sbh_bind_data must be the caller's (never a local),
    // otherwise the returned pointer dangles and the write syscall targets garbage.
    if (sbh_bind_data(path, buf, n)) return buf;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(path, g_bindfs_prefixes[i])) continue;
        snprintf(buf, n, "%s%s", g_bindfs_root, path);
        return buf;
    }
    {   // rootful write: /usr/bin, /etc/apt, /var/lib/apt -> <bindfs>/var/jb/...
        const char* r = sbh_bind_rootful(path, buf, n, 1);
        if (r) return r;
    }
    return path;
}

// Small dedicated trace: the full host log is too large to pull off-device, and
// these lines are what identify a path-mapping failure during an install.
// The guest hooks run with a hooked getenv(), so HOME inside a guest is not the
// host container. Capture the log path once, at installation time.
static char g_kgfslog_path[768];
static int g_kgfslog_count;

static void KGFSLog(const char* format, ...) {
    if (!g_kgfslog_path[0] || g_kgfslog_count > 400) return;
    g_kgfslog_count++;
    const char* path = g_kgfslog_path;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    struct stat fst;
    if (fstat(fd, &fst) == 0 && fst.st_size > 1024 * 1024) ftruncate(fd, 0);
    char buffer[1200];
    va_list args; va_start(args, format);
    int n = vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    write(fd, "[fsx] ", 6);
    if (n > 0) { size_t len = (size_t)n < sizeof(buffer) ? (size_t)n : sizeof(buffer) - 1; write(fd, buffer, len); write(fd, "\n", 1); }
    close(fd);
}

static void sbh_dbg_fs(const char* hook, const char* p, const char* q) {
    // Focus on bindfs paths so PATH-search noise does not hide the interesting calls.
    if (!p || !strstr(p, "var/jb")) {
        if (!q || !strstr(q, "var/jb")) return;
    }
    static int n = 0;
    if (n++ > 3000) return;
    CLOG("[fsd] %s %s -> %s", hook, p ?: "-", q ?: "-");
}
// A guest that believes it created a directory (Sileo does
// FileManager.createDirectory, whose mkdir never reaches our hooks) will then open() a file
// inside it. Rather than let that fail with ENOENT, mirror the guest's intent: when a write
// create is going to land on a mapped path, make sure the parent chain exists first.
static void sbh_ensure_parent(const char* q) {
    if (!q || !o_mkdir) return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", q);
    char* s = strrchr(tmp, '/');
    if (!s || s == tmp) return;
    *s = 0;
    for (char* c = tmp + 1; *c; c++) {
        if (*c != '/') continue;
        *c = 0;
        o_mkdir(tmp, 0777);
        *c = '/';
    }
    o_mkdir(tmp, 0777);
}
static int h_stat(const char* p, struct stat* st) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_stat", p, q);
    {
        static int n = 0;
        if (n++ < 12 && p && strstr(p, "var/jb")) {
            Dl_info di; const char* f = "?";
            if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
                const char* s = strrchr(di.dli_fname, '/');
                f = s ? s + 1 : di.dli_fname;
            }
            CLOG("[fsd] h_stat caller=%s", f);
        }
    }
    return o_stat ? o_stat(q, st) : (errno = ENOSYS, -1);
}
static int h_lstat(const char* p, struct stat* st) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_lstat", p, q);
    return o_lstat ? o_lstat(q, st) : (errno = ENOSYS, -1);
}
static int h_access(const char* p, int m) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q == p && (m & W_OK)) q = sbh_bind_w(p, b, sizeof(b));   // writability asks about the fake tree
    sbh_dbg_fs("h_access", p, q);
    return o_access ? o_access(q, m) : (errno = ENOSYS, -1);
}
static FILE* h_fopen(const char* p, const char* mode) {
    char b[1024];
    const char* q = (mode && (mode[0] == 'w' || mode[0] == 'a')) ? sbh_bind_w(p, b, sizeof(b))
                                                                : sbh_bind(p, b, sizeof(b));
    if (mode && (mode[0] == 'w' || mode[0] == 'a') && q != p) sbh_ensure_parent(q);
    static int nlog = 0;
    if (nlog < 40) { nlog++; fprintf(stderr, "[fs] fopen %s (%s) -> %s\n", p, mode, q); }
    return o_fopen ? o_fopen(q, mode) : NULL;
}
static int h_open(const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_open", p, q);
    if (strstr(p, "dpkg-new") || strstr(p, "AltList"))
        KGFSLog("open flags=%d %s -> %s", flags, p, q);
    { static int n = 0; if (n++ < 40) {
        Dl_info di = {0}; const char* f = "?";
        if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
            const char* s = strrchr(di.dli_fname, '/'); f = s ? s + 1 : di.dli_fname;
        }
        CLOG("[fsd] h_open %s -> %s flags=0x%x caller=%s", p ?: "-", q ?: "-", flags, f);
    } }
    if (q == p && (flags & O_CREAT)) {
        q = sbh_bind_w(p, b, sizeof(b));
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    }
    if (q != p && (flags & O_CREAT)) sbh_ensure_parent(q);
    return o_open ? o_open(q, flags, m) : (errno = ENOSYS, -1);
}
static int h_openat(int fd, const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_openat", p, q);
    if (fd == AT_FDCWD && q != p && (flags & O_CREAT)) sbh_ensure_parent(q);
    if (strstr(p, "dpkg-new") || strstr(p, "AltList"))
        KGFSLog("openat fd=%d flags=%d %s -> %s", fd, flags, p, q);
    if (q == p && (flags & O_CREAT)) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!sbh_prefixof(p, g_bindfs_prefixes[i])) continue;
            snprintf(b, sizeof(b), "%s%s", g_bindfs_root, p); q = b; break;
        }
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    }
    return o_openat ? o_openat(fd, q, flags, m) : (errno = ENOSYS, -1);
}
static int h_unlink(const char* p) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_unlink ? o_unlink(q) : (errno = ENOSYS, -1);
}
static int h_mkdir(const char* p, mode_t m) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    static int n = 0; if (n++ < 200) CLOG("[fsd] h_mkdir %s -> %s", p ?: "-", q ?: "-");
    return o_mkdir ? o_mkdir(q, m) : (errno = ENOSYS, -1);
}
// Foundation's -[NSFileManager createDirectoryAtPath:] reaches the kernel through mkdirat,
// not mkdir — so without this the guest can never create its own directories and Sileo's
// data tree (Library/Sileo/{Database,Downloads,Networking}) is never made.
static int h_mkdirat(int fd, const char* p, mode_t m) {
    if (!p || fd != AT_FDCWD) return o_mkdirat ? o_mkdirat(fd, p, m) : (errno = ENOSYS, -1);
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    static int n = 0; if (n++ < 200) CLOG("[fsd] h_mkdirat %s -> %s", p ?: "-", q ?: "-");
    return o_mkdirat ? o_mkdirat(fd, q, m) : (errno = ENOSYS, -1);
}
static int h_rmdir(const char* p) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    sbh_dbg_fs("h_rmdir", p, q);
    return o_rmdir ? o_rmdir(q) : (errno = ENOSYS, -1);
}
// `cd` goes through chdir, which was not hooked: `ls /var/jb` worked (opendir is mapped) but
// `cd /var/jb && ...` failed with ENOENT because the kernel was handed the real /var/jb.
// getcwd is reverse-mapped so $PWD and the shell prompt show the guest-facing path.
static int h_chdir(const char* p) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_chdir", p, q);
    return o_chdir ? o_chdir(q) : (errno = ENOSYS, -1);
}
static char* h_getcwd(char* buf, size_t n) {
    char* r = o_getcwd ? o_getcwd(buf, n) : NULL;
    if (r && g_bindfs_root[0]) {
        size_t L = strlen(g_bindfs_root);
        if (!strncmp(r, g_bindfs_root, L)) {
            size_t rl = strlen(r + L);
            if (rl + 1 <= n) memmove(r, r + L, rl + 1);
        }
    }
    return r;
}
// realpath() must answer in the guest's own namespace: map on the way in, strip the bindfs
// root on the way out. apt stores the result and reopens it, and both open() and stat() are
// translated anyway, so either form works -- the guest view keeps logs and error messages
// readable and keeps path comparisons inside apt consistent.
static char* h_realpath(const char* p, char* resolved) {
    if (!o_realpath) { errno = ENOSYS; return NULL; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    char* r = o_realpath(q, NULL);
    if (!r) return NULL;
    const char* out = r;
    size_t L = g_bindfs_root[0] ? strlen(g_bindfs_root) : 0;
    if (L && !strncmp(r, g_bindfs_root, L)) out = r + L;
    char* result = NULL;
    if (resolved) {
        strlcpy(resolved, out, PATH_MAX);
        result = resolved;
    } else {
        result = strdup(out);
    }
    free(r);
    return result;
}
static int h_chmod(const char* p, mode_t m) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_chmod ? o_chmod(q, m) : (errno = ENOSYS, -1);
}
// mkstemp() must both create in the bindfs tree and hand back a name apt can reuse. Run it
// on the mapped template, then strip the root again: the guest and mapped names differ only
// by that prefix, so the caller's buffer (sized for the original template) is never
// overrun -- mkstemp's random suffix has the same length either way.
static int sbh_mkstemp_common(char* tmpl, int suffixlen) {
    if (!tmpl) { errno = EINVAL; return -1; }
    char b[1024];
    const char* q = sbh_bind_w(tmpl, b, sizeof(b));
    if (suffixlen == 0 ? !o_mkstemp : !o_mkstemps) { errno = ENOSYS; return -1; }
    if (q == tmpl) return suffixlen == 0 ? o_mkstemp(tmpl) : o_mkstemps(tmpl, suffixlen);
    char work[1024];
    strlcpy(work, q, sizeof(work));
    sbh_ensure_parent(work);
    int fd = suffixlen == 0 ? o_mkstemp(work) : o_mkstemps(work, suffixlen);
    if (fd < 0) return fd;
    const char* out = work;
    size_t L = g_bindfs_root[0] ? strlen(g_bindfs_root) : 0;
    if (L && !strncmp(work, g_bindfs_root, L)) out = work + L;
    strlcpy(tmpl, out, strlen(tmpl) + 1);
    return fd;
}
// apt blocks in select() until a method's pipe is readable; when a fetch wedges, the only
// way to tell "fd not in the set" from "data lost" is to see the set itself.
static int h_select(int nfds, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv) {
    static int n = 0;
    int k = __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED);
    if (k < 40) {
        char rb[600] = {0}, wb[600] = {0};
        size_t ro = 0, wo = 0;
        for (int fd = 0; fd < nfds && fd < FD_SETSIZE; fd++) {
            if (r && FD_ISSET(fd, r) && ro < sizeof(rb) - 8)
                ro += (size_t)snprintf(rb + ro, sizeof(rb) - ro, "%d ", fd);
            if (w && FD_ISSET(fd, w) && wo < sizeof(wb) - 8)
                wo += (size_t)snprintf(wb + wo, sizeof(wb) - wo, "%d ", fd);
        }
        Dl_info di = {0};
        const char *cf = "?";
        long co = -1;
        if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
            const char *bn = strrchr(di.dli_fname, '/');
            cf = bn ? bn + 1 : di.dli_fname;
            if (di.dli_fbase)
                co = (long)((uintptr_t)__builtin_return_address(0) - (uintptr_t)di.dli_fbase);
        }
        CLOG("[sel] #%d caller=%s+%ld n=%d tv=%ld.%06d R={%s} W={%s}", k, cf, co, nfds,
             tv ? (long)tv->tv_sec : -1L, tv ? (int)tv->tv_usec : -1, rb, wb);
    }
    return o_select ? o_select(nfds, r, w, e, tv) : (errno = ENOSYS, -1);
}
static int h_mkstemp(char* tmpl) { return sbh_mkstemp_common(tmpl, 0); }
static int h_mkstemps(char* tmpl, int suffixlen) { return sbh_mkstemp_common(tmpl, suffixlen); }
static int (*o_symlink)(const char*, const char*);
static int (*o_link)(const char*, const char*);

// dpkg extracts symlinks with symlink(2), which the C path shim never mapped:
// the link was created at the real /var/jb (absent) or left dangling, and the
// following utimensat then failed with ENOENT. Map both sides and store targets
// under /var/jb as relative paths so the kernel's own resolution stays inside
// the container (a physical absolute target would break on reinstall).
static const char* sbh_relative_virtual_target(const char* linkPath, const char* target,
                                               char* buffer, size_t size) {
    if (!linkPath || !target || strncmp(target, "/var/jb/", 8) != 0) return target;
    const char* linkRel = linkPath;
    if (!strncmp(linkRel, "/var/jb/", 8)) linkRel += 8;
    int depth = 0;
    for (const char* c = linkRel; *c; c++) if (*c == '/') depth++;
    NSMutableString* relative = [NSMutableString string];
    for (int i = 0; i < depth; i++) [relative appendString:@"../"];
    [relative appendString:@(target + 8)];
    if (relative.length >= size) return target;
    strlcpy(buffer, relative.UTF8String, size);
    return buffer;
}

static int h_symlink(const char* target, const char* p) {
    if (!o_symlink) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    char tb[1024];
    const char* t = sbh_relative_virtual_target(p, target, tb, sizeof(tb));
    int rc = o_symlink(t, q);
    KGFSLog("symlink %s -> %s (target %s) rc=%d errno=%d", p, q, t, rc, rc < 0 ? errno : 0);
    return rc;
}

static int h_link(const char* from, const char* to) {
    if (!o_link) { errno = ENOSYS; return -1; }
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_link(q1, q2);
}

static int (*o_lutimes)(const char*, const struct timeval[2]);

// dpkg sets symlink timestamps with lutimes(); it never calls utimensat. Without
// the path map the link under /var/jb is invisible and unpack aborts with
// "error setting timestamps".
static int h_lutimes(const char* p, const struct timeval tv[2]) {
    if (!o_lutimes) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_lutimes(q, tv);
    if (rc < 0 && errno == ENOENT && q != p) {
        int e = errno;
        rc = o_lutimes(p, tv);
        KGFSLog("lutimes %s -> %s rc=%d errno=%d", p, q, rc, rc < 0 ? e : 0);
    } else {
        KGFSLog("lutimes %s -> %s rc=%d", p, q, rc);
    }
    return rc;
}

static int h_utimes(const char* p, const struct timeval tv[2]) {
    if (!o_utimes) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_utimes(q, tv);
    if (rc < 0 && errno == ENOENT && q != p) {
        int mappedErrno = errno;
        rc = o_utimes(p, tv);
        struct stat st1, st2;
        int e1 = stat(p, &st1), e2 = stat(q, &st2);
        if (rc == 0) KGFSLog("utimes fallback ok %s", p);
        else KGFSLog("utimes ENOENT %s(e=%d) -> %s(e=%d) errno=%d", p, e1, q, e2, mappedErrno);
    }
    return rc;
}
static int (*o_utimensat)(int, const char*, const struct timespec[2], int);
static int (*o_utimensat_extsn)(int, const char*, const struct timespec[2], int);
// dpkg restores archive timestamps with utimensat(); without the path map it
// looks at the real /var/jb and fails with ENOENT after a successful unpack.
static int h_utimensat(int dirfd, const char* p, const struct timespec ts[2], int flags) {
    if (!o_utimensat) { errno = ENOSYS; return -1; }
    if (dirfd != AT_FDCWD || !p) return o_utimensat(dirfd, p, ts, flags);
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_utimensat(dirfd, q, ts, flags);
    if (rc < 0 && errno == ENOENT && q != p) {
        int mappedErrno = errno;
        rc = o_utimensat(dirfd, p, ts, flags);
        struct stat st1, st2;
        int e1 = stat(p, &st1), e2 = stat(q, &st2);
        if (rc == 0) KGFSLog("utimens fallback ok %s", p);
        else KGFSLog("utimens ENOENT %s(e=%d) -> %s(e=%d) errno=%d", p, e1, q, e2, mappedErrno);
    }
    return rc;
}
static int h_fchmod(int fd, mode_t m) {
    return o_fchmod ? o_fchmod(fd, m) : (errno = ENOSYS, -1);
}
static int h_rename(const char* from, const char* to) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind_w(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    if (q1 != from || q2 != to) sbh_ensure_parent(q2);
    return o_rename ? o_rename(q1, q2) : (errno = ENOSYS, -1);
}
static DIR* h_opendir(const char* p) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_opendir", p, q);
    return o_opendir ? o_opendir(q) : NULL;
}
static ssize_t h_readlink(const char* p, char* out, size_t n) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return o_readlink ? o_readlink(q, out, n) : (errno = ENOSYS, -1);
}

static int h_fstatat(int fd, const char* p, struct stat* st, int flags) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_fstatat", p, q);
    return o_fstatat ? o_fstatat(fd, q, st, flags) : (errno = ENOSYS, -1);
}
static int h_faccessat(int fd, const char* p, int m, int flags) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q == p && (m & W_OK)) q = sbh_bind_w(p, b, sizeof(b));
    sbh_dbg_fs("h_faccessat", p, q);
    return o_faccessat ? o_faccessat(fd, q, m, flags) : (errno = ENOSYS, -1);
}
static int h_statfs(const char* p, struct statfs* st) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_statfs", p, q);
    return o_statfs ? o_statfs(q, st) : (errno = ENOSYS, -1);
}
// apt asks statvfs() for free space on the archives directory before downloading.
static int h_statvfs(const char* p, struct statvfs* st) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_statvfs", p, q);
    return o_statvfs ? o_statvfs(q, st) : (errno = ENOSYS, -1);
}
static ssize_t h_readlinkat(int fd, const char* p, char* out, size_t n) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_readlinkat", p, q);
    return o_readlinkat ? o_readlinkat(fd, q, out, n) : (errno = ENOSYS, -1);
}
static int h_unlinkat(int fd, const char* p, int f) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_unlinkat ? o_unlinkat(fd, q, f) : (errno = ENOSYS, -1);
}
static int h_renameat(int a, const char* o, int b2, const char* nn) {
    char bo[1024], bn[1024];
    const char* qo = sbh_bind_w(o, bo, sizeof(bo));
    const char* qn = sbh_bind_w(nn, bn, sizeof(bn));
    return o_renameat ? o_renameat(a, qo, b2, qn) : (errno = ENOSYS, -1);
}

// Resolve the ORIGINAL implementation, skipping this image. The app has a
// __DATA,__interpose table whose replacees (sbh_fs_*) are themselves broken (their r_*
// originals are NULL), and dlsym(RTLD_DEFAULT) can hand those back — so use RTLD_NEXT,
// which searches the images after the main executable and lands on libsystem.
static void* sbh_real_fn(const char* name) {
    void* p = dlsym(RTLD_NEXT, name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static void sbh_bindfs_rebind_c(void) {
    if (!g_bindfs_n) return;
    {
        // Which image do the resolved "real" functions come from? If they land on OUR interposers
        // instead of libsystem, the rebind replacee can never match a shared-cache GOT slot.
        const char* nm[8] = { "stat", "open", "fopen", "opendir", "mkdir", "openat", "fstatat", "lstat" };
        for (int i = 0; i < 8; i++) {
            void* fn = dlsym(RTLD_NEXT, nm[i]);
            Dl_info di = {0};
            const char* img = "?"; const char* sym = "-";
            if (fn && dladdr(fn, &di) && di.dli_fname) {
                const char* s = strrchr(di.dli_fname, '/');
                img = s ? s + 1 : di.dli_fname;
                if (di.dli_sname) sym = di.dli_sname;
            }
            CLOG("[fs] fn %-9s = %p img=%s sym=%s", nm[i], fn, img, sym);
        }
    }
    o_stat = sbh_real_fn("stat");
    g_bindfs_real_stat = o_stat;
    o_lstat = sbh_real_fn("lstat");
    o_access = sbh_real_fn("access");
    o_fopen = sbh_real_fn("fopen");
    o_open = sbh_real_fn("open");
    o_openat = sbh_real_fn("openat");
    o_unlink = sbh_real_fn("unlink");
    o_mkdir = sbh_real_fn("mkdir");
    o_mkdirat = sbh_real_fn("mkdirat");
    o_rmdir = sbh_real_fn("rmdir");
    o_opendir = sbh_real_fn("opendir");
    o_readlink = sbh_real_fn("readlink");
    o_fstatat = sbh_real_fn("fstatat");
    o_faccessat = sbh_real_fn("faccessat");
    o_statfs = sbh_real_fn("statfs");
    o_statvfs = sbh_real_fn("statvfs");
    o_readlinkat = sbh_real_fn("readlinkat");
    o_unlinkat = sbh_real_fn("unlinkat");
    o_renameat = sbh_real_fn("renameat");
    o_chdir = sbh_real_fn("chdir");
    o_getcwd = sbh_real_fn("getcwd");
    o_realpath = sbh_real_fn("realpath");
    // libapt-pkg binds the Darwin extension variant, so rebinding plain "realpath" alone
    // leaves flAbsPath() unmapped and apt cannot find /var/jb/var/lib/dpkg/status.
    o_realpath_extsn = sbh_real_fn("realpath$DARWIN_EXTSN");
    o_lutimes = sbh_real_fn("lutimes");
    o_symlink = sbh_real_fn("symlink");
    o_link = sbh_real_fn("link");
    o_utimes = sbh_real_fn("utimes");
    o_utimensat = sbh_real_fn("utimensat");
    // libapt-pkg/dpkg bind the Darwin extension spelling for several syscalls
    // (realpath already needed this), so hook that variant as well.
    o_utimensat_extsn = sbh_real_fn("utimensat$DARWIN_EXTSN");
    o_mkstemp = sbh_real_fn("mkstemp");
    o_mkstemps = sbh_real_fn("mkstemps");
    o_select = sbh_real_fn("select");
    o_chmod = sbh_real_fn("chmod");
    o_fchmod = sbh_real_fn("fchmod");
    o_rename = sbh_real_fn("rename");
    {
        Dl_info di = {0};
        if (o_opendir && dladdr((void *)o_opendir, &di))
            CLOG("[fs] o_opendir=%p from %s", o_opendir, di.dli_fname ?: "?");
    }
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_stat, (void *)h_stat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lstat, (void *)h_lstat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_access, (void *)h_access, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fopen, (void *)h_fopen, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_open, (void *)h_open, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_openat, (void *)h_openat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_unlink, (void *)h_unlink, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkdir, (void *)h_mkdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkdirat, (void *)h_mkdirat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_rmdir, (void *)h_rmdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_opendir, (void *)h_opendir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_readlink, (void *)h_readlink, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fstatat, (void *)h_fstatat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_faccessat, (void *)h_faccessat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_statfs, (void *)h_statfs, NULL);
    if (o_statvfs) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_statvfs, (void *)h_statvfs, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_readlinkat, (void *)h_readlinkat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_unlinkat, (void *)h_unlinkat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_renameat, (void *)h_renameat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chdir, (void *)h_chdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_getcwd, (void *)h_getcwd, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_realpath, (void *)h_realpath, NULL);
    if (o_realpath_extsn && o_realpath_extsn != o_realpath)
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_realpath_extsn, (void *)h_realpath, NULL);
    if (o_lutimes) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lutimes, (void *)h_lutimes, NULL);
    KGFSLog("resolve symlink=%p lutimes=%p utimes=%p link=%p", o_symlink, o_lutimes, o_utimes, o_link);
    if (o_symlink) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_symlink, (void *)h_symlink, NULL);
    if (o_link) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_link, (void *)h_link, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimes, (void *)h_utimes, NULL);
    if (o_utimensat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimensat, (void *)h_utimensat, NULL);
    if (o_utimensat_extsn && o_utimensat_extsn != o_utimensat)
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimensat_extsn, (void *)h_utimensat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkstemp, (void *)h_mkstemp, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkstemps, (void *)h_mkstemps, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_select, (void *)h_select, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chmod, (void *)h_chmod, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fchmod, (void *)h_fchmod, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_rename, (void *)h_rename, NULL);
    if (!g_kgfslog_path[0]) {
        const char* hostHome = getenv("HOME");
        if (hostHome) snprintf(g_kgfslog_path, sizeof(g_kgfslog_path),
                               "%s/tmp/kagura-fs.log", hostHome);
        KGFSLog("hooks installed (symlink/lutimes tracing on)");
    }
    CLOG("[fs] C rebinds installed (stat=%p access=%p fopen=%p open=%p opendir=%p fstatat=%p faccessat=%p statfs=%p)",
         o_stat, o_access, o_fopen, o_open, o_opendir, o_fstatat, o_faccessat, o_statfs);
    {
        litehook_rebind_stats_t st = {0};
        litehook_get_rebind_stats(&st);
        CLOG("[fs] rebind stats attempts=%llu misses=%llu registered=%llu addImage=%llu applied=%llu sectionMatches=%llu writes=%llu unprotectFailures=%llu",
             st.attempts, st.sourceHeaderMisses, st.registered, st.addImageCallbacks,
             st.rebindApplications, st.sectionMatches, st.writes, st.unprotectFailures);
    }
    // Probe: rebind open/stat per image and report which images actually carry the slot.
    {
        // Full scan: in which (seg,sect) does a pointer to o_stat/o_open actually live?
        uint32_t nimg = _dyld_image_count();
        unsigned long long mStat = 0, mOpen = 0, scanned = 0, mHStat = 0;
        char seen[24][40]; int nSeen = 0;
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            if (!mh) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    {
                        const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                        for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                            if (sec->size < 8 || sec->size > (1u << 24)) continue;
                            uint8_t* data = NULL;
                            unsigned long sz = 0;
                            data = getsectiondata(mh, sg->segname, sec->sectname, &sz);
                            if (!data || sz < 8) continue;
                            scanned += sz;
                            unsigned long long localStat = 0, localOpen = 0, localHStat = 0;
                            for (unsigned long k = 0; k + 8 <= sz; k += 8) {
                                void* v = *(void**)(data + k);
                                if (v == o_stat) { mStat++; localStat++; }
                                else if (v == o_open) { mOpen++; localOpen++; }
                                else if (v == (void*)h_stat) localHStat++;
                            }
                            if (localStat || localOpen || localHStat) {
                                char key[40];
                                snprintf(key, sizeof(key), "%.16s.%.16s", sg->segname, sec->sectname);
                                int found = 0;
                                for (int q = 0; q < nSeen; q++) if (!strcmp(seen[q], key)) { found = 1; break; }
                                if (!found && nSeen < 24) snprintf(seen[nSeen++], 40, "%s", key);
                            }
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        CLOG("[fs] fullscan: images=%u scanned=%lluMB statPts=%llu openPts=%llu hStatPts=%llu", nimg,
             scanned >> 20, mStat, mOpen, mHStat);
        for (int q = 0; q < nSeen; q++) CLOG("[fs]   ptr lives in %s", seen[q]);
    }
    {
        // Which libsystem FS entry points do Foundation/libsqlite3 reference through a GOT slot?
        uint32_t nimg = _dyld_image_count();
        char seen[80][96]; int nSeen = 0;
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            const char* nm = _dyld_get_image_name(i);
            if (!mh || !nm) continue;
            const char* base = strrchr(nm, '/');
            base = base ? base + 1 : nm;
            if (!strstr(base, "Foundation") && !strstr(base, "sqlite") && !strstr(base, "UIKitCore")) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        const char* sn = sec->sectname;
                        if (strncmp(sn, "__got", 5) && strncmp(sn, "__auth_got", 10) &&
                            strncmp(sn, "__la_symbol_ptr", 15) && strncmp(sn, "__nl_symbol_ptr", 15)) continue;
                        unsigned long sz = 0;
                        uint8_t* data = getsectiondata(mh, sg->segname, sec->sectname, &sz);
                        if (!data) continue;
                        for (unsigned long k = 0; k + 8 <= sz; k += 8) {
                            void* v = *(void**)(data + k);
                            if (!v) continue;
                            Dl_info di = {0};
                            if (!dladdr(v, &di) || !di.dli_sname) continue;
                            const char* sym = di.dli_sname;
                            if (!strstr(sym, "open") && !strstr(sym, "stat") && !strstr(sym, "mkdir") &&
                                !strstr(sym, "access") && !strstr(sym, "readlink") && !strstr(sym, "unlink") &&
                                !strstr(sym, "rmdir")) continue;
                            char key[96];
                            snprintf(key, sizeof(key), "%s: %s", base, sym);
                            int dup = 0;
                            for (int q = 0; q < nSeen; q++) if (!strcmp(seen[q], key)) { dup = 1; break; }
                            if (!dup && nSeen < 80) snprintf(seen[nSeen++], 96, "%s", key);
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        CLOG("[fs] fs symbols referenced from Foundation/sqlite/UIKitCore (%d):", nSeen);
        for (int q = 0; q < nSeen; q++) CLOG("[fs]   %s", seen[q]);
    }
    {
        // Raw syscall: bypass every hook and ask the kernel whether /var/jb exists for real.
        errno = 0;
        int rfd = (int)syscall(SYS_open, "/var/jb", O_RDONLY, 0);
        int rerr = errno;
        CLOG("[fs] raw open(/var/jb) = %d errno=%d (%s)", rfd, rerr, strerror(rerr));
        if (rfd >= 0) {
            char p[PATH_MAX];
            if (fcntl(rfd, F_GETPATH, p) == 0) CLOG("[fs] raw /var/jb -> %s", p);
            close(rfd);
        }
        errno = 0;
        int cfd = (int)syscall(SYS_open, "/var/jb/.sbh_raw", O_CREAT | O_WRONLY, 0644);
        CLOG("[fs] raw create /var/jb/.sbh_raw = %d errno=%d (%s)", cfd, errno, strerror(errno));
        if (cfd >= 0) { close(cfd); syscall(SYS_unlink, "/var/jb/.sbh_raw"); }
        errno = 0;
        int ofd = (int)syscall(SYS_open, "/var/mobile/Containers/Data/Application", O_RDONLY, 0);
        CLOG("[fs] raw open(/var/mobile/Containers/Data/Application) = %d errno=%d (%s)", ofd, errno, strerror(errno));
        if (ofd >= 0) close(ofd);
    }
    {
        // Can the sandbox create /var/jb for real? If yes, every unhooked caller (Foundation,
        // libsqlite3, ...) resolves /var/jb paths and the whole mapping problem disappears.
        struct stat st;
        errno = 0;
        int r1 = lstat("/var/jb", &st);
        CLOG("[fs] probe lstat(/var/jb)=%d mode=%o uid=%d gid=%d errno=%d", r1,
             r1 == 0 ? (unsigned)st.st_mode : 0, r1 == 0 ? st.st_uid : -1,
             r1 == 0 ? st.st_gid : -1, errno);
        char rp[PATH_MAX]; errno = 0;
        char* rr = realpath("/var/jb", rp);
        CLOG("[fs] probe realpath(/var/jb)=%s errno=%d", rr ? rp : "(null)", errno);
        errno = 0;
        int fd = open("/var/jb/.sbh_probe", O_CREAT | O_WRONLY, 0644);
        CLOG("[fs] probe create /var/jb/.sbh_probe = %d errno=%d (%s)", fd, errno, strerror(errno));
        if (fd >= 0) { close(fd); unlink("/var/jb/.sbh_probe"); }
        DIR* d = opendir("/var/jb");
        if (d) {
            struct dirent* e; int n = 0;
            while ((e = readdir(d)) != NULL && n < 16) { CLOG("[fs]   /var/jb entry: %s", e->d_name); n++; }
            closedir(d);
        } else CLOG("[fs] probe opendir(/var/jb) failed errno=%d", errno);
        errno = 0;
        int sl = symlink("/var/mobile", "/var/jb/.sbh_probe_link");
        CLOG("[fs] probe symlink in /var/jb = %d errno=%d (%s)", sl, errno, strerror(errno));
        if (sl == 0) unlink("/var/jb/.sbh_probe_link");
    }
    {
        // Dump Foundation's section layout so we can see where its pointers actually live.
        uint32_t nimg = _dyld_image_count();
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            const char* nm = _dyld_get_image_name(i);
            if (!mh || !nm) continue;
            const char* base = strrchr(nm, '/');
            base = base ? base + 1 : nm;
            if (strcmp(base, "Foundation") && !strstr(base, "sqlite")) continue;
            CLOG("[fs] image %s ncmds=%u", nm, mh->ncmds);
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            int printed = 0;
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        if (printed++ < 40)
                            CLOG("[fs]   %.16s.%.16s size=%llu", sg->segname, sec->sectname,
                                 (unsigned long long)sec->size);
                    }
                }
                lcp += lc->cmdsize;
            }
        }
    }
    {
        // Which actual symbol do Foundation/sqlite call? Count GOT slots per candidate spelling.
        static const char* cands[] = {
            "open", "openat", "open$NOCANCEL", "openat$NOCANCEL", "__open_nocancel",
            "__openat_nocancel", "guarded_open_np", "open_dprotected_np",
            "openat_dprotected_np", "fopen_dprotected_np",
            "mkdir", "mkdirat", "mkdir$NOCANCEL", "mkdirat$NOCANCEL",
            "stat", "stat$INODE64", "lstat", "lstat$INODE64", "fstatat", "fstatat$INODE64",
            "access", "access$NOCANCEL", "faccessat",
            "unlink", "unlink$NOCANCEL", "unlinkat", "rmdir", "rmdir$NOCANCEL",
            "opendir", "opendir$INODE64", "readdir", "readdir$INODE64",
            "fopen", "statfs", "statfs$INODE64", "readlink", "readlinkat",
            "getattrlist", "getattrlistbulk", "openat$NOCANCEL", "realpath"
        };
        enum { NC = (int)(sizeof(cands) / sizeof(cands[0])) };
        void* addrs[NC] = {0};
        unsigned long long counts[NC] = {0};
        for (int i = 0; i < NC; i++) addrs[i] = dlsym(RTLD_DEFAULT, cands[i]);
        uint32_t nimg2 = _dyld_image_count();
        for (uint32_t i = 0; i < nimg2; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            if (!mh) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        const char* sn = sec->sectname;
                        if (strncmp(sn, "__got", 5) && strncmp(sn, "__auth_got", 10) &&
                            strncmp(sn, "__la_symbol_ptr", 15) && strncmp(sn, "__nl_symbol_ptr", 15)) continue;
                        unsigned long szs = 0;
                        uint8_t* data = getsectiondata(mh, sg->segname, sec->sectname, &szs);
                        if (!data) continue;
                        for (unsigned long k = 0; k + 8 <= szs; k += 8) {
                            void* v = *(void**)(data + k);
                            if (!v) continue;
                            for (int ci = 0; ci < NC; ci++) if (addrs[ci] && v == addrs[ci]) counts[ci]++;
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        for (int i = 0; i < NC; i++)
            CLOG("[fs] sym %-24s = %p got=%llu", cands[i], addrs[i], counts[i]);
    }
    {
        void* probes[2] = { (void*)o_open, (void*)o_stat };
        void* repls[2]  = { (void*)h_open, (void*)h_stat };
        const char* names[2] = { "open", "stat" };
        for (int pi = 0; pi < 2; pi++) {
            if (!probes[pi]) continue;
            int hit = 0;
            for (uint32_t i = 0; i < _dyld_image_count(); i++) {
                const struct mach_header* mh = _dyld_get_image_header(i);
                if (!mh) continue;
                litehook_rebind_stats_t before = {0}, after = {0};
                litehook_get_rebind_stats(&before);
                litehook_rebind_symbol((const mach_header_u*)mh, probes[pi], repls[pi], NULL);
                litehook_get_rebind_stats(&after);
                if (after.writes > before.writes) {
                    const char* nm = _dyld_get_image_name(i);
                    const char* base = nm ? strrchr(nm, '/') : NULL;
                    if (hit < 12) CLOG("[fs] probe %s MATCH %s (+%llu)", names[pi], base ? base + 1 : (nm ?: "?"), after.writes - before.writes);
                    hit++;
                }
            }
            CLOG("[fs] probe %s matched %d images", names[pi], hit);
        }
    }
}

// Re-runs the C-API rebinds AFTER the guest tool dylib (KGTools) has been
// dlopen'ed. litehook only patches the bindings of images that were loaded when
// the rebind ran: SJHTools lazy-binds stat/fopen/open/mkdir/... on first use and
// so would bypass this mapping for every guest that lives in that dylib (dpkg
// failed exactly like that: fopen("/var/jb/...") went to the real libc).
// Called with g_bindfs_prefixes already initialized by the startup rebind.
void KGBindfsRebindCGuests(void) {
    static int applied = 0;
    if (applied) return;
    applied = 1;
    if (!g_bindfs_n && (KGRGetenv("KAGURA_BINDFS") ?: KGRGetenv("KAGURA_FAKEFS")) && getenv("HOME"))
        sbh_bindfs_init();   // env was set but the constructor saw nothing
    else
        sbh_bindfs_rebind_c();
}

// Re-apply the registered global rebinds to every image currently loaded. The exec bridge
// calls this right after a late dlopen (libBusyBox.dylib) so the busybox GOT entries for
// open/stat/opendir/... are redirected too; relying on the dyld add-image callback alone
// missed that image on iOS 27.
void KGBindfsRebindCNow(void) {
    if (!g_bindfs_n) return;
    sbh_bindfs_rebind_c();
}

// litehook's GLOBAL pass does not reach every late dlopen'd tool image on this
// OS. Patch one image explicitly (used for the dpkg/apt guest copies). Without
// this, open/stat happened to work through the add-image callback while the
// less common entries (symlink, lutimes) stayed bound to libc and packages with
// symlinks failed to unpack.
static void* sbh_real_symbol(const char* lib, const char* sym);

void KGBindfsRebindImageNow(void *header) {
    if (!header || !g_bindfs_n) return;
    const mach_header_u *mh = (const mach_header_u *)header;
    struct { void *from, *to; } pairs[] = {
        { (void *)o_open, (void *)h_open }, { (void *)o_openat, (void *)h_openat },
        { (void *)o_stat, (void *)h_stat }, { (void *)o_lstat, (void *)h_lstat },
        { (void *)o_access, (void *)h_access }, { (void *)o_fopen, (void *)h_fopen },
        { (void *)o_mkdir, (void *)h_mkdir }, { (void *)o_mkdirat, (void *)h_mkdirat },
        { (void *)o_unlink, (void *)h_unlink }, { (void *)o_rename, (void *)h_rename },
        { (void *)o_chmod, (void *)h_chmod }, { (void *)o_readlink, (void *)h_readlink },
        { (void *)o_symlink, (void *)h_symlink }, { (void *)o_link, (void *)h_link },
        { (void *)o_lutimes, (void *)h_lutimes }, { (void *)o_utimes, (void *)h_utimes },
        { (void *)o_utimensat, (void *)h_utimensat },
    };
    // libSystem.B re-exports these from libsystem_kernel; the guest image may
    // bind the kernel implementation directly, which is a different address.
    // Patch that spelling too or the call never reaches the hook.
    struct { const char *name; void *to; } kernelPairs[] = {
        { "symlink", (void *)h_symlink }, { "link", (void *)h_link },
        { "lutimes", (void *)h_lutimes }, { "utimes", (void *)h_utimes },
        { "utimensat", (void *)h_utimensat },
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        if (!pairs[i].from || !pairs[i].to || pairs[i].from == pairs[i].to) continue;
        litehook_rebind_symbol(mh, pairs[i].from, pairs[i].to, NULL);
    }
    for (size_t i = 0; i < sizeof(kernelPairs) / sizeof(kernelPairs[0]); i++) {
        void *from = sbh_real_symbol("libsystem_kernel.dylib", kernelPairs[i].name);
        if (!from || from == kernelPairs[i].to) continue;
        litehook_rebind_symbol(mh, from, kernelPairs[i].to, NULL);
    }
    KGFSLog("image rebind applied to %p", header);
}

// ============ resolve the ORIGINAL address of a symbol (interpose gives no other way) =========
// Parses the dyld export trie of the image that defines the symbol. Works for shared-cache images.
static uint64_t sbh_rd_uleb(const uint8_t** pp) {
    uint64_t r = 0; int sh = 0; const uint8_t* p = *pp;
    while (1) { uint8_t b = *p++; r |= (uint64_t)(b & 0x7f) << sh; if (!(b & 0x80)) break; sh += 7; }
    *pp = p; return r;
}
static int sbh_trie_lookup(const uint8_t* start, const char* sym, uint64_t* out) {
    const uint8_t* p = start;
    const uint8_t* children = p + 1 + *p;      // terminal-size uleb (usually 1 byte) + terminal
    (void)children;
    const uint8_t* cur = start;
    const char* s = sym;
    while (1) {
        uint8_t term = *cur++;
        const uint8_t* ch = cur + term;
        if (!*s) {
            const uint8_t* t = cur;
            uint64_t flags = sbh_rd_uleb(&t);
            if (flags & 0x08) return 0;         // REEXPORT -> unsupported
            if (flags & 0x10) return 0;         // STUB_AND_RESOLVER
            *out = sbh_rd_uleb(&t);
            return 1;
        }
        int found = 0;
        while (*ch) {
            if (*ch == (uint8_t)*s) {
                ch++;                            // past the matching char
                while (*ch) ch++;                // rest of the edge label
                ch++;                            // NUL
                uint64_t off = sbh_rd_uleb(&ch);
                cur = start + off;
                found = 1;
                break;
            }
            while (*ch) ch++;                    // skip this edge label
            ch++;                                // NUL
            (void)sbh_rd_uleb(&ch);              // skip its child offset
        }
        if (!found) return 0;
        s++;
    }
}
static void* sbh_real_symbol(const char* lib, const char* sym) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char* nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, lib)) continue;
        const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!mh) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t textva = 0, textfoff = 0, trie_off = 0, trie_size = 0, info_off = 0, info_size = 0;
        const uint8_t* p = (const uint8_t*)(mh + 1);
        for (uint32_t k = 0; k < mh->ncmds; k++) {
            const struct load_command* lc = (const struct load_command*)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* sc = (const struct segment_command_64*)lc;
                if (!strcmp(sc->segname, "__TEXT")) { textva = sc->vmaddr; textfoff = sc->fileoff; }
            } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
                const struct linkedit_data_command* ld = (const struct linkedit_data_command*)lc;
                trie_off = ld->dataoff; trie_size = ld->datasize;
            } else if (lc->cmd == LC_DYLD_INFO_ONLY) {
                const struct dyld_info_command* di = (const struct dyld_info_command*)lc;
                info_off = di->export_off; info_size = di->export_size;
            }
            p += lc->cmdsize;
        }
        if (!trie_size) { trie_off = info_off; trie_size = info_size; }
        if (!textva || !trie_size) continue;
        // in the dyld shared cache, LC_* file offsets are relative to the CACHE file start, while mh
        // sits at __TEXT.fileoff inside it. Convert.
        const uint8_t* trie = (const uint8_t*)mh + (trie_off - textfoff);
        uint64_t unslid = 0;
        if (sbh_trie_lookup(trie, sym, &unslid)) {
            void* addr = (void*)(uintptr_t)(unslid + slide);
            CLOG("[res] %s!%s = %p (unslid %#llx slide %#llx)", lib, sym, addr,
                 (unsigned long long)unslid, (unsigned long long)slide);
            return addr;
        }
        CLOG("[res] %s is loaded but %s not in its export trie", lib, sym);
    }
    return NULL;
}

static void* sbh_sym(const char* n) {
    static void* hk = NULL, *hc = NULL;
    if (!hk) hk = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOW|RTLD_LOCAL);
    if (!hc) hc = dlopen("/usr/lib/system/libsystem_c.dylib", RTLD_NOW|RTLD_LOCAL);
    // NOTE: dlsym returns our own interposer here (that is what caused the recursion), so use the
    // export-trie resolver to get the real implementation.
    // dlsym (even with RTLD_FIRST) returns OUR interposer -- the only way to the original is to
    // parse the defining image's export trie ourselves.
    static struct { const char* path; void* h; } libs_unused[] = {
        {"/usr/lib/system/libsystem_kernel.dylib", NULL},
        {"/usr/lib/system/libsystem_c.dylib", NULL},
        {"/usr/lib/libSystem.B.dylib", NULL},
        {NULL, NULL},
    };
    (void)libs_unused;
    const char* libs[] = {"libsystem_kernel.dylib","libsystem_c.dylib","libsystem_platform.dylib",NULL};
    void* p = NULL;
    for (int i = 0; libs[i] && !p; i++) {
        p = sbh_real_symbol(libs[i], n);
        if (!p) { char b[128]; snprintf(b, sizeof(b), "%s$INODE64", n); p = sbh_real_symbol(libs[i], b); }
    }
    CLOG("[fs] real %s = %p", n, p);
    return p;
}

// Exposed to the guest side (LCGuestUI.m) so it can resolve real implementations too.
void *KGSym(const char *name) { return sbh_sym(name); }

static void sbh_bindfs_init(void) __attribute__((constructor));
static void sbh_bindfs_init(void) {
    const char* pre = KGRGetenv("KAGURA_BINDFS") ?: KGRGetenv("KAGURA_FAKEFS");
    const char* home = getenv("HOME");
    if (pre && *pre && home) {
        snprintf(g_bindfs_root, sizeof(g_bindfs_root), "%s/Documents/bindfs", home);
        g_bindfs_n = 0;
        char tmp[512]; snprintf(tmp, sizeof(tmp), "%s", pre);
        for (char* t = strtok(tmp, ","); t && g_bindfs_n < 16; t = strtok(NULL, ","))
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "%s", t);
        int hasApplicationsPrefix = 0, hasJB = 0;
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!strcmp(g_bindfs_prefixes[i], "/Applications")) hasApplicationsPrefix = 1;
            if (!strcmp(g_bindfs_prefixes[i], "/var/jb")) hasJB = 1;
        }
        if (!hasApplicationsPrefix && g_bindfs_n < 16)
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "/Applications");
        // The Procursus bootstrap always lives in the bindfs (deployed by hand); map it regardless of
        // how the host was launched so Sileo's rootless detection sees it.
        if (!hasJB && g_bindfs_n < 16)
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "/var/jb");
    }
    r_openat      = sbh_real_fn("openat");
    r_faccessat   = sbh_real_fn("faccessat");
    r_fstatat     = sbh_real_fn("fstatat");
    r_statfs      = sbh_real_fn("statfs");
    r_readlinkat  = sbh_real_fn("readlinkat");
    r_opendir     = sbh_real_fn("opendir");
    r_mkdir       = sbh_real_fn("mkdir");
    r_unlinkat    = sbh_real_fn("unlinkat");
    r_renameat    = sbh_real_fn("renameat");
    CLOG("[fs] bindfs root=%s prefixes=%d", g_bindfs_root, g_bindfs_n);
    for (int i = 0; i < g_bindfs_n; i++) CLOG("[fs]   prefix %s", g_bindfs_prefixes[i]);
    sbh_bindfs_rebind_c();
}


static void sbh_bindfs_selftest(void) {
    const char* p = "/var/mobile/Library/SpringBoard/IconState.plist";
    struct stat st;
    int r = sbh_fs_fstatat(AT_FDCWD, p, &st, 0);
    CLOG("[fs-test] fstatat(%s) = %d size=%lld", p, r, r==0 ? (long long)st.st_size : -1LL);
    NSError* e = nil; NSArray* ls = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var/mobile/Library/SpringBoard" error:&e];
    CLOG("[fs-test] NSFileManager contentsOfDirectory => %lu (err=%s)", (unsigned long)ls.count, e?e.localizedDescription.UTF8String:"-");
    BOOL ex = [[NSFileManager defaultManager] fileExistsAtPath:@"/var/mobile/Library/SpringBoard/IconState.plist"];
    CLOG("[fs-test] fileExistsAtPath => %d", (int)ex);
    DIR* d = sbh_fs_opendir("/var/mobile/Library/SpringBoard");
    CLOG("[fs-test] opendir => %p", d);
    if (d) { struct dirent* e; int n=0; while ((e = readdir(d)) && n < 8) { CLOG("[fs-test]   %s", e->d_name); n++; } closedir(d); }
}


// ==================== ObjC-level bindfs (no libc interpose -> no recursion) ==================
// Maps path prefixes into <HOME>/Documents/bindfs, then calls through. Uses only method swizzling,
// the mechanism we have proven to work on device.
static NSString* sbh_map_path(NSString* path) {
    if (!path || !g_bindfs_n) return path;
    const char* c = path.UTF8String;
    if (!c) return path;
    if (sbh_hidden(c)) return path;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(c, g_bindfs_prefixes[i])) continue;
        NSString* cand = [NSString stringWithFormat:@"%s%@", g_bindfs_root, path];
        if ([[NSFileManager defaultManager] fileExistsAtPath:cand]) {
            CLOG("[fx] map %s -> %s", c, cand.UTF8String);
            return cand;
        }
        CLOG("[fx] map(miss) %s", c);
        return path;
    }
    {   // rootful layout (Sileo runs with CommandPath.prefix == ""); read only when present
        char b[1024];
        const char* r = sbh_bind_rootful(c, b, sizeof(b), 0);
        if (r) { CLOG("[fx] rmap %s -> %s", c, r); return [NSString stringWithUTF8String:r]; }
    }
    return path;
}
// Write intent: always land inside the fake tree, even for paths that do not exist yet.
static NSString* sbh_map_path_w(NSString* path) {
    if (!path || !g_bindfs_n) return path;
    const char* c = path.UTF8String;
    if (!c) return path;
    if (sbh_hidden(c)) return path;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(c, g_bindfs_prefixes[i])) continue;
        return [NSString stringWithFormat:@"%s%@", g_bindfs_root, path];
    }
    char b[1024];
    const char* r = sbh_bind_rootful(c, b, sizeof(b), 1);
    if (r) return [NSString stringWithUTF8String:r];
    return path;
}
static IMP o_fm_contents, o_fm_exists, o_fm_existsDir, o_fm_attrs, o_fm_contentsAtPath;
static IMP o_fm_createDir, o_fm_remove, o_fm_move, o_fm_copy, o_fm_createFile;
static IMP o_fm_symlink, o_fm_destsym, o_fm_enumerator, o_fm_subpaths, o_fm_setattrs;
static NSArray*  h_fm_contents(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return @[];
    return ((NSArray*(*)(id,SEL,NSString*,NSError**))o_fm_contents)(s, c, sbh_map_path(path), e); }
static BOOL      h_fm_exists(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return NO;
    return ((BOOL(*)(id,SEL,NSString*))o_fm_exists)(s, c, sbh_map_path(path)); }
static BOOL      h_fm_existsDir(id s, SEL c, NSString* path, BOOL* isDir) {
    if (path && sbh_hidden(path.UTF8String)) { if (isDir) *isDir = NO; return NO; }
    return ((BOOL(*)(id,SEL,NSString*,BOOL*))o_fm_existsDir)(s, c, sbh_map_path(path), isDir); }
static NSDictionary* h_fm_attrs(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSDictionary*(*)(id,SEL,NSString*,NSError**))o_fm_attrs)(s, c, sbh_map_path(path), e); }
static NSData*   h_fm_contentsAtPath(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSData*(*)(id,SEL,NSString*))o_fm_contentsAtPath)(s, c, sbh_map_path(path)); }
// Mutating operations: map to the fake tree even when the target does not exist yet, so Sileo's
// lists/cache/deb writes never land on the (read-only, absent) rootful host paths.
static BOOL h_fm_createDir(id s, SEL c, NSString* path, BOOL inter, NSDictionary* attr, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL,NSDictionary*,NSError**))o_fm_createDir)
        (s, c, sbh_map_path_w(path), inter, attr, e); }
static BOOL h_fm_remove(id s, SEL c, NSString* path, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSError**))o_fm_remove)(s, c, sbh_map_path_w(path), e); }
static BOOL h_fm_move(id s, SEL c, NSString* a, NSString* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_move)
        (s, c, sbh_map_path_w(a), sbh_map_path_w(b2), e); }
static BOOL h_fm_copy(id s, SEL c, NSString* a, NSString* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_copy)
        (s, c, sbh_map_path(a), sbh_map_path_w(b2), e); }
static BOOL h_fm_createFile(id s, SEL c, NSString* path, NSData* data, NSDictionary* attr) {
    return ((BOOL(*)(id,SEL,NSString*,NSData*,NSDictionary*))o_fm_createFile)
        (s, c, sbh_map_path_w(path), data, attr); }
static BOOL h_fm_symlink(id s, SEL c, NSString* path, NSString* dest, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSString*,NSError**))o_fm_symlink)
        (s, c, sbh_map_path_w(path), dest, e); }
static NSString* h_fm_destsym(id s, SEL c, NSString* path, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((NSString*(*)(id,SEL,NSString*,NSError**))o_fm_destsym)(s, c, sbh_map_path(path), e); }
static id h_fm_enumerator(id s, SEL c, NSString* path) {
    return ((id(*)(id,SEL,NSString*))o_fm_enumerator)(s, c, sbh_map_path(path)); }
static NSArray* h_fm_subpaths(id s, SEL c, NSString* path) {
    return ((NSArray*(*)(id,SEL,NSString*))o_fm_subpaths)(s, c, sbh_map_path(path)); }
static BOOL h_fm_setattrs(id s, SEL c, NSDictionary* attr, NSString* path, NSError** e) {
    return ((BOOL(*)(id,SEL,NSDictionary*,NSString*,NSError**))o_fm_setattrs)
        (s, c, attr, sbh_map_path_w(path), e); }
static IMP o_data_file, o_data_file_opt, o_dict_file, o_arr_file;
static id sbh_call_orig4(IMP imp, id s, SEL c, NSString* p, NSInteger o, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSInteger,NSError**))imp)(s, c, sbh_map_path(p), o, e); }
static id h_data_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_data_file)(s, c, sbh_map_path(path)); }
static id h_data_file_opt(id s, SEL c, NSString* path, NSInteger opts, NSError** e) {
    if (path && sbh_hidden(path.UTF8String)) { if (e) *e = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil]; return nil; }
    return sbh_call_orig4(o_data_file_opt, s, c, path, opts, e); }
static id h_dict_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_dict_file)(s, c, sbh_map_path(path)); }
static id h_arr_file(id s, SEL c, NSString* path) {
    if (path && sbh_hidden(path.UTF8String)) return nil;
    return ((id(*)(id,SEL,NSString*))o_arr_file)(s, c, sbh_map_path(path)); }
// Writes. Rootless Sileo writes its sources/lists under /var/jb, and those writes go through
// Foundation, which opens the file itself — so the path has to be rewritten here (the write
// destination usually does not exist yet, hence the write-intent mapper).
static IMP o_data_w1, o_data_w2, o_data_w3, o_data_w4, o_str_w1, o_str_w2, o_dict_w, o_arr_w;
static BOOL h_data_w1(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_data_w1)(s, c, sbh_map_path_w(p), atom); }
static BOOL h_data_w2(id s, SEL c, NSString* p, NSInteger opts, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,NSInteger,NSError**))o_data_w2)(s, c, sbh_map_path_w(p), opts, e); }
static NSURL* sbh_map_url_w(NSURL* u) {
    if (!u || !u.isFileURL) return u;
    NSString* m = sbh_map_path_w(u.path);
    return m ? [NSURL fileURLWithPath:m] : u;
}
static BOOL h_data_w3(id s, SEL c, NSURL* u, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL))o_data_w3)(s, c, sbh_map_url_w(u), atom); }
static NSInteger h_data_w4(id s, SEL c, NSURL* u, NSInteger opts, NSError** e) {
    return ((NSInteger(*)(id,SEL,NSURL*,NSInteger,NSError**))o_data_w4)
        (s, c, sbh_map_url_w(u), opts, e); }
static BOOL h_str_w1(id s, SEL c, NSString* p, BOOL atom, NSUInteger enc, NSError** e) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL,NSUInteger,NSError**))o_str_w1)
        (s, c, sbh_map_path_w(p), atom, enc, e); }
static BOOL h_str_w2(id s, SEL c, NSURL* u, BOOL atom, NSUInteger enc, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL,NSUInteger,NSError**))o_str_w2)
        (s, c, sbh_map_url_w(u), atom, enc, e); }
static BOOL h_dict_w(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_dict_w)(s, c, sbh_map_path_w(p), atom); }
static BOOL h_arr_w(id s, SEL c, NSString* p, BOOL atom) {
    return ((BOOL(*)(id,SEL,NSString*,BOOL))o_arr_w)(s, c, sbh_map_path_w(p), atom); }

// URL-flavoured FileManager APIs. Foundation opens the file itself, so the path has to be
// rewritten before the call. Evander (Sileo's networking layer) enumerates the apt sources
// directory with `contentsOfDirectory(at:includingPropertiesForKeys:)` — the URL variant — which
// would otherwise silently return nothing for a rootless /var/jb path.
static NSURL* sbh_map_url_r(NSURL* u) {
    if (!u || !u.isFileURL) return u;
    NSString* m = sbh_map_path(u.path);
    return m ? [NSURL fileURLWithPath:m] : u;
}
static IMP o_fm_contents_url, o_fm_createDir_url, o_fm_remove_url, o_fm_move_url,
           o_fm_copy_url, o_fm_symlink_url, o_fm_enumerator_url;
static NSArray* h_fm_contents_url(id s, SEL c, NSURL* u, NSArray* keys, NSInteger opts, NSError** e) {
    if (u.isFileURL && u.path && sbh_hidden(u.path.UTF8String)) return @[];
    return ((NSArray*(*)(id,SEL,NSURL*,NSArray*,NSInteger,NSError**))o_fm_contents_url)
        (s, c, sbh_map_url_r(u), keys, opts, e); }
static id h_fm_enumerator_url(id s, SEL c, NSURL* u, NSArray* keys, NSInteger opts, void* handler) {
    return ((id(*)(id,SEL,NSURL*,NSArray*,NSInteger,void*))o_fm_enumerator_url)
        (s, c, sbh_map_url_r(u), keys, opts, handler); }
static BOOL h_fm_createDir_url(id s, SEL c, NSURL* u, BOOL inter, NSDictionary* attr, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,BOOL,NSDictionary*,NSError**))o_fm_createDir_url)
        (s, c, sbh_map_url_w(u), inter, attr, e); }
static BOOL h_fm_remove_url(id s, SEL c, NSURL* u, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSError**))o_fm_remove_url)(s, c, sbh_map_url_w(u), e); }
static BOOL h_fm_move_url(id s, SEL c, NSURL* a, NSURL* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_move_url)
        (s, c, sbh_map_url_r(a), sbh_map_url_w(b2), e); }
static BOOL h_fm_copy_url(id s, SEL c, NSURL* a, NSURL* b2, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_copy_url)
        (s, c, sbh_map_url_r(a), sbh_map_url_w(b2), e); }
static BOOL h_fm_symlink_url(id s, SEL c, NSURL* u, NSURL* dest, NSError** e) {
    return ((BOOL(*)(id,SEL,NSURL*,NSURL*,NSError**))o_fm_symlink_url)
        (s, c, sbh_map_url_w(u), dest, e); }

// Content reads. Swift's `String(contentsOf:)` / `Data(contentsOf:)` land on Foundation's
// NSString/NSData initialisers, which read the file themselves — again unhookable from our side,
// so the path has to be rewritten before the call. Sileo parses sources and apt Packages files
// this way.
static IMP o_data_url, o_data_url_opt, o_data_init_file, o_data_init_file_opt;
static IMP o_data_init_url, o_data_init_url_opt;
static IMP o_handle_read_path, o_handle_write_path, o_handle_update_path;
static IMP o_handle_read_url, o_handle_write_url, o_handle_update_url;
static IMP o_url_resolve_links;
typedef id KGDataURLInitializer(id __attribute__((ns_consumed)), SEL, NSURL *) __attribute__((ns_returns_retained));
typedef id KGDataURLInitializerOptions(id __attribute__((ns_consumed)), SEL, NSURL *, NSUInteger, NSError **) __attribute__((ns_returns_retained));
static id h_data_init_url(id __attribute__((ns_consumed)) s, SEL c, NSURL *u) __attribute__((ns_returns_retained));
static id h_data_init_url_opt(id __attribute__((ns_consumed)) s, SEL c, NSURL *u, NSUInteger options, NSError **error) __attribute__((ns_returns_retained));
static void KGTraceFoundationRead(NSString *api, NSString *path, NSData *data) {
    if (!KGRGetenv("KAGURA_FS_READ_DEBUG") || !path) return;
    NSString *root = g_bindfs_root[0] ? @(g_bindfs_root) : nil;
    if (![path hasPrefix:@"/var/jb/"] && !(root && [path hasPrefix:[root stringByAppendingString:@"/"]])) return;
    CLOG("[fsread] %s path=%s bytes=%lld", api.UTF8String, path.UTF8String, data ? (long long)data.length : -1LL);
}
void KGTraceSwiftFileRead(const char *path, size_t bytes) {
    if (KGRGetenv("KAGURA_FS_READ_DEBUG") && path && sbh_prefixof(path, "/var/jb"))
        CLOG("[fsread] Swift.Data path=%s bytes=%zu", path, bytes);
}
static IMP o_str_init_file_enc, o_str_init_file_used, o_str_init_url_enc, o_str_init_url_used;
static id h_data_url(id s, SEL c, NSURL* u) {
    NSData *result = ((id(*)(id,SEL,NSURL*))o_data_url)(s, c, sbh_map_url_r(u));
    KGTraceFoundationRead(@"dataWithContentsOfURL", u.path, result);
    return result; }
static id h_data_url_opt(id s, SEL c, NSURL* u, NSInteger o, NSError** e) {
    NSData *result = ((id(*)(id,SEL,NSURL*,NSInteger,NSError**))o_data_url_opt)(s, c, sbh_map_url_r(u), o, e);
    KGTraceFoundationRead(@"dataWithContentsOfURL:options", u.path, result);
    return result; }
static id h_data_init_file(id s, SEL c, NSString* p) {
    return ((id(*)(id,SEL,NSString*))o_data_init_file)(s, c, sbh_map_path(p)); }
static id h_data_init_file_opt(id s, SEL c, NSString* p, NSInteger o, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSInteger,NSError**))o_data_init_file_opt)(s, c, sbh_map_path(p), o, e); }
static id h_data_init_url(id __attribute__((ns_consumed)) s, SEL c, NSURL *u) {
    NSData *result = ((KGDataURLInitializer *)o_data_init_url)(s, c, sbh_map_url_r(u));
    KGTraceFoundationRead(@"initWithContentsOfURL", u.path, result);
    return result;
}
static id h_data_init_url_opt(id __attribute__((ns_consumed)) s, SEL c, NSURL *u, NSUInteger options, NSError **error) {
    NSData *result = ((KGDataURLInitializerOptions *)o_data_init_url_opt)(s, c, sbh_map_url_r(u), options, error);
    KGTraceFoundationRead(@"initWithContentsOfURL:options", u.path, result);
    return result;
}
static id h_handle_read_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_read_path)(s, c, sbh_map_path(path));
}
static id h_handle_write_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_write_path)(s, c, sbh_map_path_w(path));
}
static id h_handle_update_path(id s, SEL c, NSString *path) {
    return ((id(*)(id,SEL,NSString*))o_handle_update_path)(s, c, sbh_map_path_w(path));
}
static id h_handle_read_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_read_url)(s, c, sbh_map_url_r(url), error);
}
static id h_handle_write_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_write_url)(s, c, sbh_map_url_w(url), error);
}
static id h_handle_update_url(id s, SEL c, NSURL *url, NSError **error) {
    return ((id(*)(id,SEL,NSURL*,NSError**))o_handle_update_url)(s, c, sbh_map_url_w(url), error);
}
static NSURL *h_url_resolve_links(NSURL *self, SEL selector) {
    NSURL *mapped = sbh_map_url_r(self);
    NSURL *result = ((id(*)(id,SEL))o_url_resolve_links)(mapped, selector);
    // Only virtual inputs get virtual outputs. Host physical paths must remain
    // physical, including setup/staging paths used by Foundation itself.
    if (self.isFileURL && ![mapped.path isEqual:self.path] && g_bindfs_root[0]) {
        NSString *root = @(g_bindfs_root);
        NSArray *aliases = [root hasPrefix:@"/private/var/"] ? @[root, [root substringFromIndex:8]] :
            ([root hasPrefix:@"/var/"] ? @[root, [@"/private" stringByAppendingString:root]] : @[root]);
        for (NSString *prefix in aliases) if ([result.path hasPrefix:[prefix stringByAppendingString:@"/"]])
            return [NSURL fileURLWithPath:[result.path substringFromIndex:prefix.length]];
    }
    return result;
}
// Swift Foundation can bypass all Objective-C NSData/NSString entry points.
// Rebind matching *Swift ABI* entry points in non-system images only. Never
// touch the host's own slots: its Swift shim calls the originals via those slots.
typedef struct { const char *symbol; const char *replacementName; void *original; void *replacement; } KGSwiftIOEntry;
static KGSwiftIOEntry g_swiftIO[] = {
    {"$s10Foundation4DataV10contentsOf7optionsAcA3URLVh_So20NSDataReadingOptionsVtKcfC", "KGSwiftMappedDataRead", NULL, NULL},
    {"$s10Foundation4DataV5write2to7optionsyAA3URLV_So20NSDataWritingOptionsVtKF", "KGSwiftMappedDataWrite", NULL, NULL},
    {"$sSS10FoundationE10contentsOf8encodingSSAA3URLVh_SSAAE8EncodingVtKcfC", "KGSwiftMappedStringRead", NULL, NULL},
    {"$sSS10FoundationE10contentsOfSSAA3URLVh_tKcfC", "KGSwiftMappedStringAutoRead", NULL, NULL},
    {"$s10Foundation3URLV23resolvingSymlinksInPathACyF", "KGSwiftMappedResolveLinks", NULL, NULL},
};
static void KGSwiftIOAddedImage(const struct mach_header *header, intptr_t slide) {
    if (header == _dyld_get_image_header(0) || (header->flags & MH_DYLIB_IN_CACHE)) return;
    for (NSUInteger i = 0; i < sizeof(g_swiftIO) / sizeof(g_swiftIO[0]); i++) {
        KGSwiftIOEntry *entry = &g_swiftIO[i];
        if (entry->original && entry->replacement)
            litehook_rebind_symbol((const mach_header_u *)header, entry->original, entry->replacement, NULL);
    }
}
static void KGInstallSwiftIOHooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSUInteger i = 0; i < sizeof(g_swiftIO) / sizeof(g_swiftIO[0]); i++) {
            KGSwiftIOEntry *entry = &g_swiftIO[i];
            entry->original = dlsym(RTLD_DEFAULT, entry->symbol);
            entry->replacement = dlsym(RTLD_DEFAULT, entry->replacementName);
            CLOG("[swift-fs] %s available=%d", entry->replacementName, entry->original && entry->replacement);
        }
        _dyld_register_func_for_add_image(KGSwiftIOAddedImage);
    });
}
static id h_str_init_file_enc(id s, SEL c, NSString* p, NSUInteger enc, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSUInteger,NSError**))o_str_init_file_enc)(s, c, sbh_map_path(p), enc, e); }
static id h_str_init_file_used(id s, SEL c, NSString* p, NSUInteger* enc, NSError** e) {
    return ((id(*)(id,SEL,NSString*,NSUInteger*,NSError**))o_str_init_file_used)(s, c, sbh_map_path(p), enc, e); }
static id h_str_init_url_enc(id s, SEL c, NSURL* u, NSUInteger enc, NSError** e) {
    return ((id(*)(id,SEL,NSURL*,NSUInteger,NSError**))o_str_init_url_enc)(s, c, sbh_map_url_r(u), enc, e); }
static id h_str_init_url_used(id s, SEL c, NSURL* u, NSUInteger* enc, NSError** e) {
    return ((id(*)(id,SEL,NSURL*,NSUInteger*,NSError**))o_str_init_url_used)(s, c, sbh_map_url_r(u), enc, e); }

static BOOL h_url_reachable(NSURL* self, SEL _cmd, NSError** err) {
    const char* p = self.fileSystemRepresentation;
    if (!p) return NO;
    char b[1024];
    const char* q = sbh_bind(p, b, sizeof(b));
    struct stat st;
    if (stat(q, &st) == 0) return YES;
    if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
    return NO;
}

static void sbh_bindfs_objc_init(void) {
    if (!g_bindfs_n) return;
    Class fm = [NSFileManager class];
    Class fmReal = object_getClass([NSFileManager defaultManager]);
    CLOG("[fx] NSFileManager=%s defaultManager class=%s", class_getName(fm), class_getName(fmReal));
    swizzleAny(fm, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, &o_fm_contents);
    if (fmReal != fm) swizzleAny(fmReal, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, NULL);
    swizzleAny(fm, "fileExistsAtPath:",            (IMP)h_fm_exists,   &o_fm_exists);
    swizzleAny(fm, "fileExistsAtPath:isDirectory:",(IMP)h_fm_existsDir,&o_fm_existsDir);
    swizzleAny(fm, "attributesOfItemAtPath:error:",(IMP)h_fm_attrs,    &o_fm_attrs);
    swizzleAny(fm, "contentsAtPath:",              (IMP)h_fm_contentsAtPath, &o_fm_contentsAtPath);
    swizzleCls([NSData class],        "dataWithContentsOfFile:",                 (IMP)h_data_file,     &o_data_file);
    swizzleCls([NSData class],        "dataWithContentsOfFile:options:error:",   (IMP)h_data_file_opt, &o_data_file_opt);
    swizzleCls([NSDictionary class],  "dictionaryWithContentsOfFile:",           (IMP)h_dict_file,     &o_dict_file);
    swizzleCls([NSArray class],       "arrayWithContentsOfFile:",                (IMP)h_arr_file,      &o_arr_file);
    swizzle(fm, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir, &o_fm_createDir);
    if (fmReal != fm) swizzle(fmReal, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir, NULL);
    swizzle(fm, "removeItemAtPath:error:",        (IMP)h_fm_remove,      &o_fm_remove);
    if (fmReal != fm) swizzle(fmReal, "removeItemAtPath:error:", (IMP)h_fm_remove, NULL);
    swizzle(fm, "moveItemAtPath:toPath:error:",   (IMP)h_fm_move,        &o_fm_move);
    swizzle(fm, "copyItemAtPath:toPath:error:",   (IMP)h_fm_copy,        &o_fm_copy);
    swizzle(fm, "createFileAtPath:contents:attributes:", (IMP)h_fm_createFile, &o_fm_createFile);
    if (fmReal != fm) swizzle(fmReal, "createFileAtPath:contents:attributes:", (IMP)h_fm_createFile, NULL);
    swizzle(fm, "createSymbolicLinkAtPath:withDestinationPath:error:", (IMP)h_fm_symlink, &o_fm_symlink);
    swizzle(fm, "destinationOfSymbolicLinkAtPath:error:", (IMP)h_fm_destsym, &o_fm_destsym);
    swizzle(fm, "enumeratorAtPath:",              (IMP)h_fm_enumerator,  &o_fm_enumerator);
    swizzle(fm, "subpathsAtPath:",                (IMP)h_fm_subpaths,    &o_fm_subpaths);
    swizzle(fm, "setAttributes:ofItemAtPath:error:", (IMP)h_fm_setattrs, &o_fm_setattrs);
    swizzle([NSURL class], "checkResourceIsReachableAndReturnError:", (IMP)h_url_reachable, NULL);
    swizzle(fm, "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)h_fm_contents_url, &o_fm_contents_url);
    if (fmReal != fm) swizzle(fmReal, "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)h_fm_contents_url, NULL);
    swizzle(fm, "enumeratorAtURL:includingPropertiesForKeys:options:errorHandler:", (IMP)h_fm_enumerator_url, &o_fm_enumerator_url);
    swizzle(fm, "createDirectoryAtURL:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir_url, &o_fm_createDir_url);
    if (fmReal != fm) swizzle(fmReal, "createDirectoryAtURL:withIntermediateDirectories:attributes:error:", (IMP)h_fm_createDir_url, NULL);
    swizzle(fm, "removeItemAtURL:error:", (IMP)h_fm_remove_url, &o_fm_remove_url);
    if (fmReal != fm) swizzle(fmReal, "removeItemAtURL:error:", (IMP)h_fm_remove_url, NULL);
    swizzle(fm, "moveItemAtURL:toURL:error:", (IMP)h_fm_move_url, &o_fm_move_url);
    swizzle(fm, "copyItemAtURL:toURL:error:", (IMP)h_fm_copy_url, &o_fm_copy_url);
    swizzle(fm, "createSymbolicLinkAtURL:withDestinationURL:error:", (IMP)h_fm_symlink_url, &o_fm_symlink_url);
    swizzle([NSData class],      "writeToFile:atomically:",                    (IMP)h_data_w1, &o_data_w1);
    swizzle([NSData class],      "writeToFile:options:error:",                 (IMP)h_data_w2, &o_data_w2);
    swizzle([NSData class],      "writeToURL:atomically:",                     (IMP)h_data_w3, &o_data_w3);
    swizzle([NSData class],      "writeToURL:options:error:",                  (IMP)h_data_w4, &o_data_w4);
    swizzle([NSString class],    "writeToFile:atomically:encoding:error:",     (IMP)h_str_w1,  &o_str_w1);
    swizzle([NSString class],    "writeToURL:atomically:encoding:error:",      (IMP)h_str_w2,  &o_str_w2);
    swizzle([NSDictionary class], "writeToFile:atomically:",                   (IMP)h_dict_w,  &o_dict_w);
    swizzle([NSArray class],     "writeToFile:atomically:",                    (IMP)h_arr_w,   &o_arr_w);
    swizzleCls([NSData class],   "dataWithContentsOfURL:",                     (IMP)h_data_url, &o_data_url);
    swizzleCls([NSData class],   "dataWithContentsOfURL:options:error:",       (IMP)h_data_url_opt, &o_data_url_opt);
    swizzle([NSData class],      "initWithContentsOfFile:",                    (IMP)h_data_init_file, &o_data_init_file);
    swizzle([NSData class],      "initWithContentsOfFile:options:error:",      (IMP)h_data_init_file_opt, &o_data_init_file_opt);
    swizzle([NSData class],      "initWithContentsOfURL:",                    (IMP)h_data_init_url, &o_data_init_url);
    swizzle([NSData class],      "initWithContentsOfURL:options:error:",      (IMP)h_data_init_url_opt, &o_data_init_url_opt);
    swizzleCls([NSFileHandle class], "fileHandleForReadingAtPath:", (IMP)h_handle_read_path, &o_handle_read_path);
    swizzleCls([NSFileHandle class], "fileHandleForWritingAtPath:", (IMP)h_handle_write_path, &o_handle_write_path);
    swizzleCls([NSFileHandle class], "fileHandleForUpdatingAtPath:", (IMP)h_handle_update_path, &o_handle_update_path);
    swizzleCls([NSFileHandle class], "fileHandleForReadingFromURL:error:", (IMP)h_handle_read_url, &o_handle_read_url);
    swizzleCls([NSFileHandle class], "fileHandleForWritingToURL:error:", (IMP)h_handle_write_url, &o_handle_write_url);
    swizzleCls([NSFileHandle class], "fileHandleForUpdatingURL:error:", (IMP)h_handle_update_url, &o_handle_update_url);
    swizzle([NSURL class], "URLByResolvingSymlinksInPath", (IMP)h_url_resolve_links, &o_url_resolve_links);
    KGInstallSwiftIOHooks();
    swizzle([NSString class],    "initWithContentsOfFile:encoding:error:",     (IMP)h_str_init_file_enc,  &o_str_init_file_enc);
    swizzle([NSString class],    "initWithContentsOfFile:usedEncoding:error:", (IMP)h_str_init_file_used, &o_str_init_file_used);
    swizzle([NSString class],    "initWithContentsOfURL:encoding:error:",      (IMP)h_str_init_url_enc,   &o_str_init_url_enc);
    swizzle([NSString class],    "initWithContentsOfURL:usedEncoding:error:",  (IMP)h_str_init_url_used,  &o_str_init_url_used);
    CLOG("[fx] objc bindfs installed");

    // End-to-end probe for the Foundation file APIs Sileo uses against /var/jb. Enable with
    // KAGURA_SELFTEST_WRITE=1; it writes, reads back, enumerates and removes one source file.
    const char* selftest = KGRGetenv("KAGURA_SELFTEST_WRITE");
    if (selftest && selftest[0] == '1') {
        NSString* dir = @"/var/jb/etc/apt/sources.list.d";
        NSString* probe = [dir stringByAppendingPathComponent:@"_sbhost_probe.sources"];
        NSString* body = @"Types: deb\nURIs: https://example.invalid/\nSuites: x\nComponents: main\n";
        NSError* ew = nil, *er = nil, *el = nil, *ed = nil;
        BOOL wrote = [body writeToFile:probe atomically:YES encoding:NSUTF8StringEncoding error:&ew];
        NSString* back = [NSString stringWithContentsOfFile:probe encoding:NSUTF8StringEncoding error:&er];
        NSArray* items = [[NSFileManager defaultManager]
            contentsOfDirectoryAtURL:[NSURL fileURLWithPath:dir]
            includingPropertiesForKeys:nil options:0 error:&el];
        BOOL listed = NO;
        for (NSURL* u in items) if ([u.lastPathComponent isEqualToString:@"_sbhost_probe.sources"]) listed = YES;
        BOOL removed = [[NSFileManager defaultManager]
            removeItemAtURL:[NSURL fileURLWithPath:probe] error:&ed];
        CLOG("[selftest] write=%d(%s) readback=%lu items=%lu listed=%d removed=%d",
             (int)wrote, wrote ? "ok" : (ew.localizedDescription.UTF8String ?: "?"),
             (unsigned long)back.length, (unsigned long)items.count, (int)listed, (int)removed);
    }
}


static void sbh_a3b_run(void) {
    WW("[a3b] start\n");
    UIWindow* w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[UIViewController alloc] init];
    root.view.backgroundColor = [UIColor colorWithRed:0.08 green:0.10 blue:0.18 alpha:1.0];
    w.rootViewController = root;
    [w makeKeyAndVisible];
    Class store = NSClassFromString(@"SBIconModelPropertyListFileStore");
    CLOG("[a3b] store class=%p", store);
    id st = nil;
    const char* home = getenv("HOME");
    char iconpath[700]; snprintf(iconpath, sizeof(iconpath),
        "%s/Documents/bindfs/var/mobile/Library/SpringBoard/IconState.plist", home ? home : "/tmp");
    NSURL* u = [NSURL fileURLWithPath:[NSString stringWithUTF8String:iconpath]];
    CLOG("[a3b] iconStateURL=%s", iconpath);
    if (store) {
        SEL isel2 = sel_registerName("initWithIconStateURL:desiredIconStateURL:");
        if ([store instancesRespondToSelector:isel2]) {
            @try { st = ((id(*)(id,SEL,id,id))objc_msgSend)([store alloc], isel2, u, nil); CLOG("[a3b] store initWithIconStateURL ok"); } @catch (NSException* e) { CLOG("[a3b] store init2 threw %@", e.reason); }
        }
        if (!st) { @try { st = ((id(*)(id,SEL))objc_msgSend)([store alloc], sel_registerName("init")); } @catch (NSException* e) {} }
    }
    CLOG("[a3b] store=%p (%s)", st, st?class_getName([st class]):"-");
    if (st) {
        SEL lc = sel_registerName("loadCurrentIconState:");
        if ([st respondsToSelector:lc]) {
            id stt = nil; NSError* e3 = nil;
            NSMethodSignature* sig = [st methodSignatureForSelector:lc];
            CLOG("[a3b] loadCurrentIconState: nargs=%lu ret=%s", (unsigned long)sig.numberOfArguments, sig.methodReturnType);
            @try {
                if (sig.numberOfArguments == 3) { stt = ((id(*)(id,SEL,NSError**))objc_msgSend)(st, lc, &e3); }
                else { stt = ((id(*)(id,SEL))objc_msgSend)(st, lc); }
            } @catch (NSException* ex) { CLOG("[a3b] loadCurrentIconState threw %@", ex.reason); }
            CLOG("[a3b] state=%p (%s) err=%s", stt, stt?class_getName([stt class]):"-", e3?e3.localizedDescription.UTF8String:"-");
            if (stt) CLOG("[a3b] state=%s", [[stt description] UTF8String]);
        }
    }
    Class im = NSClassFromString(@"SBHIconModel");
    id mdl = nil;
    CLOG("[a3b] using SBHIconModel=%p", im);
    if (im) { SEL isel = sel_registerName("initWithStore:iconRepository:");
        @try { mdl = ((id(*)(id,SEL,id,id))objc_msgSend)([im alloc], isel, st, nil); } @catch (NSException* e) { CLOG("[a3b] model init threw"); } }
    CLOG("[a3b] model=%p", mdl);
    if (mdl) {
        @try { ((void(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("loadAllIcons")); } @catch (NSException* e) {}
        id rf = nil; @try { rf = ((id(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("rootFolder")); } @catch (NSException* e) {}
        CLOG("[a3b] rootFolder=%p (%s)", rf, rf?class_getName([rf class]):"-");
        if (rf) {
            id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("icons")); } @catch (NSException* e) {}
            CLOG("[a3b] rootFolder.icons=%lu", (unsigned long)[icons count]);
            id dk = nil; @try { dk = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("dock")); } @catch (NSException* e) {}
            CLOG("[a3b] dock=%p", dk);
        }
        Class rfc = NSClassFromString(@"SBRootFolderController");
        id r = nil;
        if (rfc && rf) { SEL is1 = sel_registerName("initWithFolder:");
            if ([rfc instancesRespondToSelector:is1]) { @try { r = ((id(*)(id,SEL,id))objc_msgSend)([rfc alloc], is1, rf); CLOG("[a3b] rfc initWithFolder ok"); } @catch (NSException* e) { CLOG("[a3b] rfc initWithFolder threw"); } } }
        if (!r && rfc) { @try { ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("setModel:"), mdl); } @catch (NSException* e) {} }
        id rv = nil;
        if (r) { @try { rv = ((id(*)(id,SEL))objc_msgSend)(r, sel_registerName("view")); } @catch (NSException* e) {} }
        CLOG("[a3b] hostView=%p (%s)", rv, rv?class_getName([rv class]):"-");
        if (rv) { ((UIView*)rv).frame = root.view.bounds; [root.view addSubview:(UIView*)rv]; [(UIView*)rv setNeedsLayout]; [(UIView*)rv layoutIfNeeded]; }
    }
    [root.view setNeedsLayout]; [root.view layoutIfNeeded];
    for (UIView* sv in root.view.subviews) {
        CLOG("[a3b] sub %s wh=%.0f,%.0f subviews=%lu", class_getName([sv class]), sv.frame.size.width, sv.frame.size.height, (unsigned long)sv.subviews.count);
        if (sv.layer) { NSString* f=[NSString stringWithFormat:@"a3b-%s.png",class_getName([sv class])]; capture_layer_to(sv.layer, f); CLOG("[a3b] captured %s",(const char*)[f UTF8String]); }
    }
    CLOG("[a3b] done");
}


static void sbh_make_fake_tree(void) {
    NSString* base = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString* directory = [base stringByAppendingPathComponent:@"var/mobile/Library/SpringBoard"];
    NSFileManager* fm = [NSFileManager defaultManager];
    NSError* error = nil;
    if (![fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error]) {
        CLOG("[fx] create fake SpringBoard directory failed: %s", error.localizedDescription.UTF8String);
        return;
    }
    NSString* file = [directory stringByAppendingPathComponent:@"IconState.plist"];
    NSArray* dock = @[ @{@"iconType": @"app", @"displayIdentifier": @"org.coolstar.SileoStore"},
                       @{@"iconType": @"app", @"displayIdentifier": @"com.creaturecoding.tweaksettings"} ];
    NSArray* pageApps = @[ @{@"iconType": @"app", @"displayIdentifier": @"com.apple.Preferences"},
                           @{@"iconType": @"app", @"displayIdentifier": @"com.apple.mobilesafari"},
                           @{@"iconType": @"app", @"displayIdentifier": @"com.apple.clock"},
                           @{@"iconType": @"app", @"displayIdentifier": @"com.apple.calculator"} ];
    NSDictionary* state = @{ @"buttonBar": dock, @"iconState": @[ pageApps ] };
    if ([state writeToFile:file atomically:YES])
        CLOG("[fx] wrote Sileo Dock entry to IconState.plist at %s", file.UTF8String);
    else
        CLOG("[fx] failed writing IconState.plist at %s", file.UTF8String);
}

// App-local LaunchServices/BindFS bridge. This deliberately does not install or launch Sileo.
static NSArray* sbh_empty_supported_types(id self, SEL _cmd) { return @[]; }
static BOOL sbh_yes_compat(id self, SEL _cmd) { return YES; }
static BOOL sbh_no_compat(id self, SEL _cmd) { return NO; }
static id sbh_nil_compat(id self, SEL _cmd) { return nil; }
static IMP g_sbh_ls_displayname_orig = NULL;
static NSString* sbh_sileo_display_name(id self, SEL _cmd) {
    NSString* bid = nil;
    @try { bid = ((NSString*(*)(id,SEL))objc_msgSend)(self, sel_registerName("bundleIdentifier")); } @catch (NSException* e) {}
    if ([bid isEqualToString:@"org.coolstar.SileoStore"]) return @"Sileo";
    if (g_sbh_ls_displayname_orig) { @try { NSString* n = ((NSString*(*)(id,SEL))g_sbh_ls_displayname_orig)(self, _cmd); if (n.length) return n; } @catch (NSException* e) {} }
    @try { if ([self respondsToSelector:sel_registerName("localizedName")]) { NSString* n = ((NSString*(*)(id,SEL))objc_msgSend)(self, sel_registerName("localizedName")); if (n.length) return n; } } @catch (NSException* e) {}
    @try {
        id burl = ((id(*)(id,SEL))objc_msgSend)(self, sel_registerName("bundleURL"));
        if (burl) {
            NSDictionary* info = [NSDictionary dictionaryWithContentsOfURL:[(NSURL*)burl URLByAppendingPathComponent:@"Info.plist"]];
            NSString* n = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
            if (n.length) return n;
        }
    } @catch (NSException* e) {}
    return bid;
}
// Tolerant forwarding for LSApplicationRecord/LSApplicationProxy. SpringBoard's icon-tag and
// icon-visibility code probes many LS accessors (tags, hasHiddenTag, ...) that our partial
// record shim does not implement; answer unknown selectors with a zeroed value of the correct
// type instead of aborting with NSInvalidArgumentException during Dock layout.
static NSMethodSignature* sbh_ls_tolerant_sig(id self, SEL aSelector) {
    Class cls = object_getClass(self);
    Method m = class_getInstanceMethod(cls, aSelector);
    if (m) return [NSMethodSignature signatureWithObjCTypes:method_getTypeEncoding(m)];
    static const char* src[] = {"LSApplicationRecord", "LSApplicationProxy", NULL};
    for (int i = 0; src[i]; i++) {
        Class c = NSClassFromString([NSString stringWithUTF8String:src[i]]);
        if (!c) continue;
        NSMethodSignature* s = [c instanceMethodSignatureForSelector:aSelector];
        if (s) return s;
    }
    return [NSMethodSignature signatureWithObjCTypes:"@@:"];
}
static void sbh_ls_tolerant_fwd(id self, SEL _cmd, NSInvocation* inv) {
    NSUInteger len = inv.methodSignature.methodReturnLength;
    if (len > 0) { void* b = calloc(1, len); [inv setReturnValue:b]; free(b); }
}
static void sbh_install_tolerant_forwarding(Class c) {
    if (!c) return;
    class_replaceMethod(c, sel_registerName("methodSignatureForSelector:"), (IMP)sbh_ls_tolerant_sig, "@@::");
    class_replaceMethod(c, sel_registerName("forwardInvocation:"), (IMP)sbh_ls_tolerant_fwd, "v@:@");
}
static NSString* const g_sbh_sileo_bundle_id = @"org.coolstar.SileoStore";
static NSURL* g_sbh_sileo_physical_url = nil;
static NSURL* g_sbh_sileo_virtual_url = nil;
static id g_sbh_sileo_application = nil;
static id g_sbh_icon_image_cache = nil;
static id g_sbh_rfc = nil;
static UIView* g_sbh_homeView = nil;   // the SpringBoard home view (SBRootFolderView) we gesture on
static id g_sbh_model = nil;
static id g_sbh_icon_controller = nil;
static id g_sbh_icon_manager = nil;
static NSString *g_sbh_icon_state_path = nil;
static id sbh_home_object(id object, const char *name) {
    SEL selector = sel_registerName(name);
    Method method = object ? class_getInstanceMethod(object_getClass(object), selector) : NULL;
    if (!method || method_getNumberOfArguments(method) != 2) return nil;
    char result[32]; method_getReturnType(method, result, sizeof(result));
    if (result[0] != '@') return nil;
    return ((id(*)(id,SEL))objc_msgSend)(object, selector);
}

static id sbh_root_folder_for_home(void);

// exportState: is nil on the hosted model, so keep a small chain of native
// exporters. Only a dictionary that actually describes a layout is accepted.
static NSDictionary *sbh_home_state_from(id target, const char *name) {
    SEL selector = sel_registerName(name);
    if (!target || ![target respondsToSelector:selector]) return nil;
    NSMethodSignature *signature = [target methodSignatureForSelector:selector];
    if (!signature || signature.numberOfArguments != 2 || signature.methodReturnType[0] != '@') return nil;
    id value = nil;
    @try { value = ((id(*)(id,SEL))objc_msgSend)(target, selector); }
    @catch (NSException *e) {
        CLOG("[home-state] %s threw %s", name, e.reason.UTF8String);
        return nil;
    }
    if (![value isKindOfClass:NSDictionary.class] || ![value count]) {
        CLOG("[home-state] %s -> %s count=%lu", name, value ? class_getName([value class]) : "nil",
             (unsigned long)[value count]);
        return nil;
    }
    BOOL layout = [value objectForKey:@"iconLists"] != nil || [value objectForKey:@"iconState"] != nil;
    CLOG("[home-state] %s -> %lu keys layout=%d", name, (unsigned long)[value count], (int)layout);
    return layout ? value : nil;
}

static BOOL sbh_home_state_is_layout(id value) {
    if (![value isKindOfClass:NSDictionary.class] || ![value count]) return NO;
    return [value objectForKey:@"iconLists"] != nil || [value objectForKey:@"iconState"] != nil;
}

static BOOL sbh_save_home_state(void) {
    if (!g_sbh_model || !g_sbh_icon_state_path) return NO;
    SEL selector = sel_registerName("exportState:");
    Method method = class_getInstanceMethod(object_getClass(g_sbh_model), selector);
    NSMethodSignature *signature = method ? [g_sbh_model methodSignatureForSelector:selector] : nil;
    if (signature && signature.numberOfArguments == 3) {
        const char *argumentType = [signature getArgumentTypeAtIndex:2];
        id state = nil;
        @try {
            if (signature.methodReturnType[0] == '@' && strchr("BcCsSiIlLqQ^", argumentType[0])) {
                NSInvocation *call = [NSInvocation invocationWithMethodSignature:signature];
                uint64_t includeMissing = 1;
                call.target = g_sbh_model; call.selector = selector;
                [call setArgument:&includeMissing atIndex:2];
                [call invoke];
                __unsafe_unretained id value = nil;
                [call getReturnValue:&value];
                state = value;
            } else if (signature.methodReturnType[0] == 'v' && argumentType[0] == '@') {
                NSMutableDictionary *value = [NSMutableDictionary dictionary];
                ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, selector, value);
                state = value;
            }
        } @catch (NSException *e) { CLOG("[home-state] exportState threw %s", e.reason.UTF8String); }
        if (sbh_home_state_is_layout(state)) {
            BOOL saved = [state writeToFile:g_sbh_icon_state_path atomically:YES];
            CLOG("[home-state] exportState saved=%d keys=%lu", saved, (unsigned long)[state count]);
            if (saved) return YES;
        } else {
            CLOG("[home-state] exportState produced %s", state ? class_getName([state class]) : "nil");
        }
    }
    // exportState: is nil on the hosted model, so try the native archivists.
    NSArray *sources = @[g_sbh_model ?: NSNull.null, sbh_root_folder_for_home() ?: NSNull.null];
    NSArray *names = @[@"archivableIconState", @"iconState"];
    for (id source in sources) {
        if (source == NSNull.null) continue;
        for (NSString *name in names) {
            NSDictionary *layout = sbh_home_state_from(source, name.UTF8String);
            if (!layout) continue;
            BOOL saved = [layout writeToFile:g_sbh_icon_state_path atomically:YES];
            CLOG("[home-state] %s saved=%d path=%s", name.UTF8String, saved, g_sbh_icon_state_path.UTF8String);
            if (saved) return YES;
        }
    }
    CLOG("[home-state] no exporter produced a layout");
    return NO;
}
static NSArray *g_sbh_local_apps;
static NSDictionary<NSString *, NSDictionary *> *g_sbh_guest_catalog;
static UIView *g_sbh_catalog_buttons = nil;
static id g_sbh_native_library = nil;
static id g_sbh_native_library_provider = nil;
static id g_sbh_native_library_source = nil;
static id g_sbh_native_library_delegate = nil;
static id g_sbh_native_library_presenter = nil;
static id g_sbh_icon_repository = nil;
static NSArray<NSString*> *g_sbh_state_ignored_ids = nil;
static NSMutableArray *g_sbh_dragged_icons = nil;
static UIView *g_sbh_root_folder_view = nil;
static id g_sbh_page_lists_source = nil; // root folder providing `lists` (live page count)
static BOOL g_sbh_library_page_presented = NO;
static NSTimeInterval g_sbh_long_press_end_uptime = 0;
static id g_sbh_floating_dock = nil;
static NSString* sbh_icon_bundle_id(id icon);
static void sbh_build_local_apps(void);
void KGSBHSetCatalogVisible(int visible);
static Class g_sbh_sileo_proxy_class = Nil;
static Class g_sbh_sileo_bound_icon_info_class = Nil;
static IMP g_sbh_ls_bundle_url_original = NULL;
static IMP g_sbh_ls_bundle_id_original = NULL;
static IMP g_sbh_ls_icon_data_original[3] = {NULL, NULL, NULL};
static IMP g_sbh_ls_icon_asset_catalog_original = NULL;

static NSData* sbh_sileo_icon_data(void) {
    if (!g_sbh_sileo_physical_url) return nil;
    NSString* path = [g_sbh_sileo_physical_url.path stringByAppendingPathComponent:@"AppIcon60x60@2x.png"];
    NSData* data = [NSData dataWithContentsOfFile:path];
    CLOG("[sileo-icon] loaded source bytes=%lu path=%s", (unsigned long)data.length, path.UTF8String);
    return data;
}

// Catalog-aware icon data: match any local container app (bindfs Applications), not just Sileo.
static NSDictionary* sbh_catalog_entry_for_record(id record) {
    NSString* identifier = nil;
    for (const char** key = (const char*[]){"applicationIdentifier", "bundleIdentifier", NULL}; *key; key++) {
        SEL selector = sel_registerName(*key);
        if (![record respondsToSelector:selector]) continue;
        @try { identifier = ((NSString*(*)(id,SEL))objc_msgSend)(record, selector); } @catch (NSException* e) {}
        if (identifier.length) break;
    }
    if (identifier.length && g_sbh_guest_catalog[identifier]) return g_sbh_guest_catalog[identifier];
    SEL urlSelector = sel_registerName("bundleURL");
    if ([record respondsToSelector:urlSelector]) {
        @try {
            NSURL* url = ((NSURL*(*)(id,SEL))objc_msgSend)(record, urlSelector);
            for (NSDictionary* entry in g_sbh_guest_catalog.allValues)
                if ([url.path isEqualToString:entry[@"path"]]) return entry;
        } @catch (NSException* e) {}
    }
    return nil;
}
static NSData* sbh_catalog_icon_data(NSDictionary* entry) {
    static NSMutableDictionary<NSString*, NSData*>* cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [NSMutableDictionary dictionary]; });
    NSString* identifier = entry[@"id"];
    NSData* cached = cache[identifier];
    if (cached) return cached;
    NSString* dir = entry[@"path"];
    NSDictionary* info = entry[@"info"];
    NSArray* iconFiles = info[@"CFBundleIcons"][@"CFBundlePrimaryIcon"][@"CFBundleIconFiles"];
    NSMutableArray<NSString*>* candidates = [NSMutableArray array];
    for (NSString* base in [iconFiles reverseObjectEnumerator]) {
        if (![base isKindOfClass:NSString.class]) continue;
        [candidates addObject:[base stringByAppendingString:@"@3x.png"]];
        [candidates addObject:[base stringByAppendingString:@"@2x.png"]];
        [candidates addObject:[base stringByAppendingString:@".png"]];
    }
    NSData* data = nil;
    for (NSString* name in candidates) {
        data = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:name]];
        if (data.length) break;
    }
    if (!data.length) {
        // Fallback: largest AppIcon*.png in the bundle (covers names like AppIcon-Beta60x60@2x.png).
        NSFileManager* fm = NSFileManager.defaultManager;
        unsigned long long best = 0;
        for (NSString* name in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            if (![name hasPrefix:@"AppIcon"] || ![name.pathExtension.lowercaseString isEqualToString:@"png"]) continue;
            NSNumber* size = [fm attributesOfItemAtPath:[dir stringByAppendingPathComponent:name] error:nil][NSFileSize];
            if (size.unsignedLongLongValue > best) {
                best = size.unsignedLongLongValue;
                data = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:name]];
            }
        }
    }
    if (data.length) cache[identifier] = data;
    CLOG("[catalog-icon] %s bytes=%lu", identifier.UTF8String, (unsigned long)data.length);
    return data;
}
static BOOL sbh_sileo_record_is_target(id record) {
    NSDictionary* entry = sbh_catalog_entry_for_record(record);
    return entry != nil;
}
static NSData* sbh_ls_icon_variant(id self, SEL cmd, NSUInteger variant) {
    NSDictionary* entry = sbh_catalog_entry_for_record(self);
    if (entry) return sbh_catalog_icon_data(entry);
    return g_sbh_ls_icon_data_original[0] ? ((id(*)(id,SEL,NSUInteger))g_sbh_ls_icon_data_original[0])(self,cmd,variant) : nil;
}
static NSData* sbh_ls_icon_variant_options(id self, SEL cmd, NSUInteger variant, id options) {
    NSDictionary* entry = sbh_catalog_entry_for_record(self);
    if (entry) return sbh_catalog_icon_data(entry);
    return g_sbh_ls_icon_data_original[1] ? ((id(*)(id,SEL,NSUInteger,id))g_sbh_ls_icon_data_original[1])(self,cmd,variant,options) : nil;
}
static NSData* sbh_ls_icon_variant_name_options(id self, SEL cmd, NSUInteger variant, NSString* iconName, id options) {
    NSDictionary* entry = sbh_catalog_entry_for_record(self);
    if (entry) return sbh_catalog_icon_data(entry);
    return g_sbh_ls_icon_data_original[2] ? ((id(*)(id,SEL,NSUInteger,id,id))g_sbh_ls_icon_data_original[2])(self,cmd,variant,iconName,options) : nil;
}
static BOOL sbh_ls_uses_asset_catalog(id self, SEL cmd) {
    if (sbh_sileo_record_is_target(self)) return YES;
    return g_sbh_ls_icon_asset_catalog_original ? ((BOOL(*)(id,SEL))g_sbh_ls_icon_asset_catalog_original)(self,cmd) : NO;
}
static void sbh_install_sileo_icon_data_hooks(void) {
    Class recordClass = NSClassFromString(@"LSApplicationRecord");
    const char* selectors[] = {"iconDataForVariant:", "iconDataForVariant:withOptions:", "iconDataForVariant:preferredIconName:withOptions:"};
    IMP hooks[] = {(IMP)sbh_ls_icon_variant, (IMP)sbh_ls_icon_variant_options, (IMP)sbh_ls_icon_variant_name_options};
    for (int i = 0; recordClass && i < 3; i++) {
        Method method = class_getInstanceMethod(recordClass, sel_registerName(selectors[i]));
        if (method) { g_sbh_ls_icon_data_original[i] = method_getImplementation(method); method_setImplementation(method,hooks[i]); }
        else class_addMethod(recordClass,sel_registerName(selectors[i]),hooks[i],i==0?"@@:Q":(i==1?"@@:Q@":"@@:Q@@"));
    }
    SEL assetSelector = sel_registerName("iconUsesAssetCatalog");
    Method assetMethod = recordClass ? class_getInstanceMethod(recordClass,assetSelector) : NULL;
    if (assetMethod) { g_sbh_ls_icon_asset_catalog_original=method_getImplementation(assetMethod); method_setImplementation(assetMethod,(IMP)sbh_ls_uses_asset_catalog); }
    else if (recordClass) class_addMethod(recordClass,assetSelector,(IMP)sbh_ls_uses_asset_catalog,"c@:");
    CLOG("[sileo-icon] installed LSApplicationRecord data hooks class=%p",recordClass);
}

// SBIconController's initialiser messages its injected collaborators with selectors that our
// minimal shims do not implement (it threw on -restrictionController). Rather than enumerate
// SpringBoard's whole SBApplicationController / placeholder-controller surface, these stand-ins
// answer unknown selectors with a zeroed value of the *correct* type (signature borrowed from the
// real class when available) so the initialiser can proceed.
@interface KGTolerantInfoStub : NSObject @end
@implementation KGTolerantInfoStub
- (NSMethodSignature *)methodSignatureForSelector:(SEL)aSelector {
    NSMethodSignature *s = [super methodSignatureForSelector:aSelector];
    if (s) return s;
    // Borrow the real signature (correct argument/return ABI) from whichever SpringBoard class
    // actually declares this selector, so forwarding is safe for arbitrary messages.
    static const char *cands[] = {
        "SBApplicationController", "SBApplicationPlaceholderController",
        "SBFAnalyticsClient", "SBAnalyticsEventsController", "SBAnalyticsEventsControllerForIconController",
        "SBLockScreenCoordinator", "SBIconController", NULL };
    for (int i = 0; cands[i]; i++) {
        Class c = NSClassFromString([NSString stringWithUTF8String:cands[i]]);
        if (!c) continue;
        s = [c instanceMethodSignatureForSelector:aSelector];
        if (s) return s;
    }
    return [NSMethodSignature signatureWithObjCTypes:"@@:"];
}
- (void)forwardInvocation:(NSInvocation *)anInvocation {
    NSUInteger len = anInvocation.methodSignature.methodReturnLength;
    if (len > 0) { void *buf = calloc(1, len); [anInvocation setReturnValue:buf]; free(buf); }
}
- (BOOL)respondsToSelector:(SEL)aSelector {
    if ([super respondsToSelector:aSelector]) return YES;
    return YES;
}
@end

@interface KGLocalApplicationInfoController : KGTolerantInfoStub @end
@implementation KGLocalApplicationInfoController
- (NSArray*)applications {
    return g_sbh_local_apps ?: @[];
}
- (NSArray*)allApplications { return self.applications; }
- (NSArray*)allInstalledApplications { return self.applications; }
- (id)applicationWithBundleIdentifier:(NSString*)bundleID {
    for (id app in g_sbh_local_apps) {
        @try { NSString* b = ((NSString*(*)(id,SEL))objc_msgSend)(app, sel_registerName("bundleIdentifier")); if ([b isEqualToString:bundleID]) return app; } @catch (NSException* e) {}
    }
    return nil;
}
- (id)applicationWithDisplayIdentifier:(NSString*)displayID { return [self applicationWithBundleIdentifier:displayID]; }
- (BOOL)isApplicationAlwaysAvailableForInfo:(id)info { return YES; }
- (id)restrictionController { return nil; }
- (id)applicationRestrictionController { return nil; }
@end
@interface KGLocalPlaceholderInfoController : KGTolerantInfoStub @end
@implementation KGLocalPlaceholderInfoController
// SBIconRepositoryInfoProvider / SBHIconRepository call -allValues / keyed lookups on these,
// so they must be dictionaries (returning @[] made SBHIconRepository -icons throw
// "-[__NSArray0 allValues]"). Empty dictionary is the correct "no placeholders" answer.
- (NSDictionary*)applicationPlaceholders { return @{}; }
- (NSDictionary*)placeholdersByDisplayID { return @{}; }
- (NSDictionary*)placeholders { return @{}; }
- (id)placeholderForDisplayID:(NSString*)displayID { return nil; }
- (id)placeholderWithBundleIdentifier:(NSString*)bundleID { return nil; }
@end

static NSURL* sbh_local_sileo_bundle_url(id self, SEL cmd) {
    NSString* identifier = nil;
    @try { identifier=((NSString*(*)(id,SEL))objc_msgSend)(self,sel_registerName("applicationIdentifier")); } @catch(NSException* e){}
    // Keep the BindFS-visible /Applications alias, but give Apple image/bundle loaders the real
    // sandbox URL: several CoreUI and LS image paths bypass our NSFileManager swizzles.
    if ([identifier isEqualToString:g_sbh_sileo_bundle_id]) return g_sbh_sileo_physical_url;
    return g_sbh_ls_bundle_url_original ? ((id(*)(id,SEL))g_sbh_ls_bundle_url_original)(self,cmd) : nil;
}
static NSString* sbh_local_sileo_bundle_id(id self, SEL cmd) {
    NSString* identifier=g_sbh_ls_bundle_id_original?((id(*)(id,SEL))g_sbh_ls_bundle_id_original)(self,cmd):nil;
    return identifier.length?identifier:g_sbh_sileo_bundle_id;
}
static NSDictionary* sbh_local_sileo_bound_icons(id self, SEL cmd) {
    NSDictionary* info=g_sbh_sileo_physical_url?[NSDictionary dictionaryWithContentsOfURL:[g_sbh_sileo_physical_url URLByAppendingPathComponent:@"Info.plist"]]:nil;
    return info[@"CFBundleIcons"];
}
static void sbh_prepare_local_sileo_proxy(id proxy) {
    if (!proxy) return;
    Class proxyClass=object_getClass(proxy);
    Method urlMethod=class_getInstanceMethod(proxyClass,sel_registerName("bundleURL"));
    Method idMethod=class_getInstanceMethod(proxyClass,sel_registerName("bundleIdentifier"));
    if (!g_sbh_sileo_proxy_class && urlMethod && idMethod) {
        g_sbh_ls_bundle_url_original=method_getImplementation(urlMethod);
        g_sbh_ls_bundle_id_original=method_getImplementation(idMethod);
        g_sbh_sileo_proxy_class=objc_allocateClassPair(proxyClass,"KGLocalSileoApplicationProxy",0);
        if (g_sbh_sileo_proxy_class) {
            class_addMethod(g_sbh_sileo_proxy_class,sel_registerName("bundleURL"),(IMP)sbh_local_sileo_bundle_url,method_getTypeEncoding(urlMethod));
            class_addMethod(g_sbh_sileo_proxy_class,sel_registerName("bundleIdentifier"),(IMP)sbh_local_sileo_bundle_id,method_getTypeEncoding(idMethod));
            objc_registerClassPair(g_sbh_sileo_proxy_class);
        }
    }
    if (g_sbh_sileo_proxy_class) object_setClass(proxy,g_sbh_sileo_proxy_class);
    SEL boundSel=sel_registerName("bundleIconsDictionary");
    for (Class cls=object_getClass(proxy);cls && cls!=[NSObject class];cls=class_getSuperclass(cls)) {
        unsigned n=0; Ivar* ivars=class_copyIvarList(cls,&n);
        for (unsigned i=0;i<n;i++) {
            const char* name=ivar_getName(ivars[i]); const char* type=ivar_getTypeEncoding(ivars[i]);
            if (!name || strcmp(name,"__boundIconInfo") || !type || type[0]!='@') continue;
            id info=object_getIvar(proxy,ivars[i]); if (!info) continue;
            SEL resSel=sel_registerName("setResourcesDirectoryURL:");
            if ([info respondsToSelector:resSel]) @try { ((void(*)(id,SEL,id))objc_msgSend)(info,resSel,g_sbh_sileo_physical_url); } @catch(NSException* e){}
            if (!g_sbh_sileo_bound_icon_info_class) {
                Class base=object_getClass(info);
                g_sbh_sileo_bound_icon_info_class=objc_allocateClassPair(base,"KGLocalSileoBoundIconInfo",0);
                if (g_sbh_sileo_bound_icon_info_class) {
                    Method m=class_getInstanceMethod(base,boundSel);
                    class_addMethod(g_sbh_sileo_bound_icon_info_class,boundSel,(IMP)sbh_local_sileo_bound_icons,m?method_getTypeEncoding(m):"@@:");
                    objc_registerClassPair(g_sbh_sileo_bound_icon_info_class);
                }
            }
            if (g_sbh_sileo_bound_icon_info_class) object_setClass(info,g_sbh_sileo_bound_icon_info_class);
        }
        if(ivars)free(ivars);
    }
    CLOG("[sileo-bindfs] local proxy prepared URL=%s",g_sbh_sileo_virtual_url.path.UTF8String);
}
// Metadata belongs to each local bundle/proxy, never to a device-installed app.
static char g_sbh_catalog_record_key;
static NSDictionary *sbh_catalog_record(id object) {
    return objc_getAssociatedObject(object, &g_sbh_catalog_record_key);
}
static id sbh_catalog_url(id self, SEL cmd) { return [NSURL fileURLWithPath:sbh_catalog_record(self)[@"path"]]; }
static id sbh_catalog_id(id self, SEL cmd) { return sbh_catalog_record(self)[@"id"]; }
static id sbh_catalog_name(id self, SEL cmd) { return sbh_catalog_record(self)[@"name"]; }
static id sbh_catalog_icons(id self, SEL cmd) { return sbh_catalog_record(self)[@"info"][@"CFBundleIcons"] ?: @{}; }
static BOOL sbh_catalog_yes(id self, SEL cmd) { return YES; }
static BOOL sbh_catalog_no(id self, SEL cmd) { return NO; }
static id sbh_catalog_type(id self, SEL cmd) { return @"User"; }

static void sbh_prepare_catalog_proxy(id proxy, NSDictionary *record) {
    Class base = object_getClass(proxy);
    NSString *className = [@"KGLocalGuest_" stringByAppendingString:NSStringFromClass(base)];
    Class local = NSClassFromString(className);
    if (!local) {
        local = objc_allocateClassPair(base, className.UTF8String, 0);
        if (local) {
            const char *names[] = {"bundleURL", "bundleIdentifier", "applicationIdentifier", "localizedName", "displayName",
                                   "isInstalled", "isPlaceholder", "applicationType", NULL};
            IMP implementations[] = {(IMP)sbh_catalog_url, (IMP)sbh_catalog_id, (IMP)sbh_catalog_id,
                                      (IMP)sbh_catalog_name, (IMP)sbh_catalog_name, (IMP)sbh_catalog_yes,
                                      (IMP)sbh_catalog_no, (IMP)sbh_catalog_type};
            for (int i = 0; names[i]; i++) {
                SEL selector = sel_registerName(names[i]);
                Method method = class_getInstanceMethod(base, selector);
                class_addMethod(local, selector, implementations[i], method ? method_getTypeEncoding(method)
                                : (i == 5 || i == 6 ? "B@:" : "@@:"));
            }
            objc_registerClassPair(local);
        }
    }
    objc_setAssociatedObject(proxy, &g_sbh_catalog_record_key, record, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (local) object_setClass(proxy, local);
    for (Class cls = base; cls && cls != NSObject.class; cls = class_getSuperclass(cls)) {
        unsigned count = 0;
        Ivar *ivars = class_copyIvarList(cls, &count);
        for (unsigned i = 0; i < count; i++) {
            if (strcmp(ivar_getName(ivars[i]), "__boundIconInfo") || ivar_getTypeEncoding(ivars[i])[0] != '@') continue;
            id info = object_getIvar(proxy, ivars[i]);
            if (!info) continue;
            SEL resources = sel_registerName("setResourcesDirectoryURL:");
            if ([info respondsToSelector:resources])
                ((void (*)(id, SEL, id))objc_msgSend)(info, resources, sbh_catalog_url(proxy, NULL));
            Class infoBase = object_getClass(info);
            NSString *infoName = [@"KGLocalGuestIcons_" stringByAppendingString:NSStringFromClass(infoBase)];
            Class infoLocal = NSClassFromString(infoName);
            if (!infoLocal) {
                infoLocal = objc_allocateClassPair(infoBase, infoName.UTF8String, 0);
                if (infoLocal) {
                    Method m = class_getInstanceMethod(infoBase, sel_registerName("bundleIconsDictionary"));
                    class_addMethod(infoLocal, sel_registerName("bundleIconsDictionary"), (IMP)sbh_catalog_icons,
                                    m ? method_getTypeEncoding(m) : "@@:");
                    objc_registerClassPair(infoLocal);
                }
            }
            objc_setAssociatedObject(info, &g_sbh_catalog_record_key, record, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            if (infoLocal) object_setClass(info, infoLocal);
        }
        free(ivars);
    }
}

static BOOL sbh_bundle_is_uninstalled(NSString *identifier);
static void sbh_unmark_bundle_uninstalled(NSString *identifier);
static void sbh_refresh_native_library(id model);
static void sbh_log_icon_state(const char *reason);
static void sbh_add_icon_to_ignored_list(id icon);
static id sbh_root_folder_for_home(void);
static BOOL sbh_list_is_hidden(id folder, id list);

static void sbh_build_local_apps(void) {
    extern char g_sbhHostHome[1024];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *home = g_sbhHostHome[0] ? @(g_sbhHostHome) : NSHomeDirectory();
    NSString *documents = [home stringByAppendingPathComponent:@"Documents"];
    NSMutableDictionary *catalog = [NSMutableDictionary dictionary];
    // Canonical install locations precede staging; duplicate bundle IDs yield one icon.
    for (NSString *relative in @[@"bindfs/var/jb/Applications", @"bindfs/Applications", @"Applications"]) {
        NSString *directory = [documents stringByAppendingPathComponent:relative];
        NSArray *entries = [[fm contentsOfDirectoryAtPath:directory error:nil] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *entry in entries) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"app"]) continue;
            NSString *path = [directory stringByAppendingPathComponent:entry];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
            NSString *identifier = info[@"CFBundleIdentifier"];
            NSString *executable = info[@"CFBundleExecutable"];
            if (![identifier isKindOfClass:NSString.class] || !identifier.length ||
                ![executable isKindOfClass:NSString.class] || !executable.length ||
                ![fm fileExistsAtPath:[path stringByAppendingPathComponent:executable]]) continue;
            if (sbh_bundle_is_uninstalled(identifier)) {
                // Recover an IPA that was successfully reinstalled by an older
                // version but remained hidden by its old uninstall marker.
                NSDictionary *receipt = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"LCAppInfo.plist"]];
                if ([relative isEqualToString:@"Applications"] &&
                    [receipt[@"LCOrignalBundleIdentifier"] isEqual:identifier] &&
                    [receipt[@"LCDataUUID"] isKindOfClass:NSString.class] && [receipt[@"LCDataUUID"] length])
                    sbh_unmark_bundle_uninstalled(identifier);
                else continue;
            }
            if ([entry isEqualToString:@"TweakSettingsGuest.app"]) continue;
            if (catalog[identifier]) continue;
            NSBundle *bundle = [NSBundle bundleWithPath:path];
            NSString *name = bundle.localizedInfoDictionary[@"CFBundleDisplayName"];
            if (![name isKindOfClass:NSString.class] || !name.length) name = info[@"CFBundleDisplayName"];
            if (![name isKindOfClass:NSString.class] || !name.length) name = info[@"CFBundleName"];
            if (![name isKindOfClass:NSString.class] || !name.length) name = entry.stringByDeletingPathExtension;
            if (![name isKindOfClass:NSString.class] || !name.length) name = [identifier isEqualToString:g_sbh_sileo_bundle_id] ? @"Sileo" : identifier;
            NSString *container = [identifier isEqualToString:g_sbh_sileo_bundle_id] ? @"SileoData"
                                  : ([entry isEqualToString:@"NewTerm.app"] ? @"NewTermData" : identifier);
            catalog[identifier] = @{@"id": identifier, @"name": name, @"path": path,
                                     @"app": entry, @"container": container, @"info": info};
            CLOG("[catalog] found %s name=%s path=%s", identifier.UTF8String, name.UTF8String, path.UTF8String);
        }
    }
    // The SpringBoardHome milestone intentionally exposes only Sileo. Keep the
    // discovery catalog for diagnostics but never feed Apple/system apps into
    // the icon model. The legacy multi-app home remains available for debugging.
    if (KGRGetenv("KAGURA_SILEO_ONLY")) {
        NSDictionary *sileoRecord = catalog[g_sbh_sileo_bundle_id];
        [catalog removeAllObjects];
        if (sileoRecord) catalog[g_sbh_sileo_bundle_id] = sileoRecord;
        CLOG("[catalog] SBH home mode: keeping only %s", g_sbh_sileo_bundle_id.UTF8String);
    }
    g_sbh_guest_catalog = [catalog copy];
    NSMutableArray *apps = [NSMutableArray array];
    Class proxyClass = NSClassFromString(@"LSApplicationProxy");
    Class applicationClass = NSClassFromString(@"SBApplication");
    SEL proxySelector = sel_registerName("applicationProxyForBundleURL:");
    SEL initSelector = sel_registerName("initWithApplicationInfo:");
    NSArray *records = [catalog.allValues sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSComparisonResult result = [a[@"name"] localizedStandardCompare:b[@"name"]];
        return result == NSOrderedSame ? [a[@"id"] compare:b[@"id"]] : result;
    }];
    for (NSDictionary *record in records) {
        @try {
            if ([record[@"id"] isEqualToString:g_sbh_sileo_bundle_id] && g_sbh_sileo_application) {
                [apps addObject:g_sbh_sileo_application];
                continue;
            }
            if (!class_getClassMethod(proxyClass, proxySelector) || ![applicationClass instancesRespondToSelector:initSelector]) continue;
            id proxy = ((id (*)(id, SEL, id))objc_msgSend)(proxyClass, proxySelector,
                         [NSURL fileURLWithPath:record[@"path"] isDirectory:YES]);
            if (!proxy) { CLOG("[catalog] no local proxy for %s", [record[@"id"] UTF8String]); continue; }
            sbh_prepare_catalog_proxy(proxy, record);
            id application = ((id (*)(id, SEL, id))objc_msgSend)([applicationClass alloc], initSelector, proxy);
            if (application) [apps addObject:application];
        } @catch (NSException *exception) {
            CLOG("[catalog] skipped %s: %s", [record[@"id"] UTF8String], exception.reason.UTF8String);
        }
    }
    g_sbh_local_apps = [apps copy];
    CLOG("[catalog] discovered=%lu visible=%lu (container apps only)", (unsigned long)catalog.count, (unsigned long)apps.count);
}

static IMP g_sbh_iic_orig[12];
static SEL g_sbh_iic_sels[12];
static int g_sbh_iic_n = 0;
static UIImage* sbh_sileo_icon_image(void) {
    if (!g_sbh_sileo_physical_url) return nil;
    UIImage* img = nil;
    NSString* dir = g_sbh_sileo_physical_url.path;
    // Prefer the full-size PNGs: -imageNamed:@"AppIcon" resolves to a 20x20 notification variant
    // through Assets.car, which is far too small for a Dock icon.
    for (NSString* n in @[@"AppIcon60x60@3x.png", @"AppIcon76x76@2x~ipad.png", @"AppIcon60x60@2x.png"]) {
        img = [UIImage imageWithContentsOfFile:[dir stringByAppendingPathComponent:n]];
        if (img) break;
    }
    if (!img) {
        NSBundle* bundle = [NSBundle bundleWithURL:g_sbh_sileo_physical_url];
        if (bundle) @try { img = [UIImage imageNamed:@"AppIcon" inBundle:bundle compatibleWithTraitCollection:nil]; } @catch (NSException* e) {}
    }
    if (img) CLOG("[icon-image] built Sileo image %s", NSStringFromCGSize(img.size).UTF8String);
    return img;
}
static BOOL sbh_icon_is_sileo(id icon) {
    if (!icon) return NO;
    NSString* bid = nil;
    @try {
        if ([icon respondsToSelector:sel_registerName("application")]) {
            id app = ((id(*)(id,SEL))objc_msgSend)(icon, sel_registerName("application"));
            if (app) bid = ((NSString*(*)(id,SEL))objc_msgSend)(app, sel_registerName("bundleIdentifier"));
        }
    } @catch (NSException* e) {}
    if (!bid) @try { bid = ((NSString*(*)(id,SEL))objc_msgSend)(icon, sel_registerName("iconImageCacheIdentifier")); } @catch (NSException* e) {}
    return [bid isEqualToString:g_sbh_sileo_bundle_id];
}

// Catalog icon artwork for any local container app (not just Sileo).
static NSDictionary* sbh_catalog_entry_for_icon(id icon) {
    if (!icon) return nil;
    NSString* bid = nil;
    @try {
        if ([icon respondsToSelector:sel_registerName("application")]) {
            id app = ((id(*)(id,SEL))objc_msgSend)(icon, sel_registerName("application"));
            if (app) bid = ((NSString*(*)(id,SEL))objc_msgSend)(app, sel_registerName("bundleIdentifier"));
        }
    } @catch (NSException* e) {}
    if (!bid) @try { bid = ((NSString*(*)(id,SEL))objc_msgSend)(icon, sel_registerName("iconImageCacheIdentifier")); } @catch (NSException* e) {}
    return bid.length ? g_sbh_guest_catalog[bid] : nil;
}
static NSMutableDictionary<NSString*, UIImage*>* g_sbh_catalog_icon_cache;
// KGTweakSettingsStage rewrites the stub app (and its artwork) during home
// setup; the per-process image cache must not outlive a restage.
void sbh_catalog_icon_cache_reset(void) {
    if (!g_sbh_catalog_icon_cache) g_sbh_catalog_icon_cache = [NSMutableDictionary dictionary];
    [g_sbh_catalog_icon_cache removeAllObjects];
}
static UIImage* sbh_catalog_icon_image(NSDictionary* entry) {
    if (!g_sbh_catalog_icon_cache) g_sbh_catalog_icon_cache = [NSMutableDictionary dictionary];
    NSString* identifier = entry[@"id"];
    UIImage* cached = g_sbh_catalog_icon_cache[identifier];
    if (cached) return cached;
    NSString* dir = entry[@"path"];
    UIImage* img = nil;
    for (NSString* n in @[@"AppIcon60x60@2x.png", @"AppIcon76x76@2x~ipad.png", @"AppIcon60x60@3x.png"]) {
        img = [UIImage imageWithContentsOfFile:[dir stringByAppendingPathComponent:n]];
        if (img) break;
    }
    if (!img) {
        NSData* data = sbh_catalog_icon_data(entry);
        if (data.length) img = [UIImage imageWithData:data];
    }
    if (img) { g_sbh_catalog_icon_cache[identifier] = img; CLOG("[catalog-icon] built %s image %s", identifier.UTF8String, NSStringFromCGSize(img.size).UTF8String); }
    return img;
}
static IMP g_sbh_avoid_first_page_original;
static IMP g_sbh_original_model_grid;
static KGGridSize sbh_local_model_grid(id self, SEL command, Class folderClass) {
    KGGridSize native = ((KGGridSize(*)(id,SEL,Class))g_sbh_original_model_grid)(self, command, folderClass);
    id delegate = sbh_home_object(self, "delegate");
    BOOL hasDelegate = [delegate respondsToSelector:sel_registerName("iconModel:listGridSizeForFolderClass:")];
    BOOL root = folderClass == NSClassFromString(@"SBRootFolder");
    KGGridSize grid = KGHomeRootGridFallback(native, root, hasDelegate);
    if (root) CLOG("[home-grid] native=%ux%u root=%ux%u delegate=%d", native.columns, native.rows,
        grid.columns, grid.rows, hasDelegate);
    return grid;
}
static BOOL sbh_local_icon_avoid_first_page(id self, SEL cmd, id icon) {
    // SpringBoard's system-app placement policy is not applicable to app-local
    // bundles. Keep their native model but permit local guests on page zero.
    if (sbh_catalog_entry_for_icon(icon)) return NO;
    return g_sbh_avoid_first_page_original
        ? ((BOOL(*)(id,SEL,id))g_sbh_avoid_first_page_original)(self, cmd, icon) : NO;
}
static Class sbh_home_model_class(Class base) {
    SEL selector = sel_registerName("shouldAvoidPlacingIconOnFirstPage:");
    Method method = class_getInstanceMethod(base, selector);
    if (!method || method_getNumberOfArguments(method) != 3) return base;
    Class local = NSClassFromString(@"KGHomeIconModel");
    if (!local) {
        local = objc_allocateClassPair(base, "KGHomeIconModel", 0);
        if (!local) return base;
        g_sbh_avoid_first_page_original = method_getImplementation(method);
        class_addMethod(local, selector, (IMP)sbh_local_icon_avoid_first_page, method_getTypeEncoding(method));
        SEL gridSelector = sel_registerName("listGridSizeForFolderClass:");
        Method gridMethod = class_getInstanceMethod(base, gridSelector);
        NSMethodSignature *gridSignature = gridMethod ? [NSMethodSignature signatureWithObjCTypes:method_getTypeEncoding(gridMethod)] : nil;
        if (gridSignature.numberOfArguments == 3 && gridSignature.methodReturnLength == sizeof(KGGridSize) &&
            gridSignature.methodReturnType[0] == '{' && strstr(gridSignature.methodReturnType, "=SS}") &&
            (strcmp([gridSignature getArgumentTypeAtIndex:2], "#") == 0 || strcmp([gridSignature getArgumentTypeAtIndex:2], "@") == 0)) {
            g_sbh_original_model_grid = method_getImplementation(gridMethod);
            class_addMethod(local, gridSelector, (IMP)sbh_local_model_grid, method_getTypeEncoding(gridMethod));
        }
        objc_registerClassPair(local);
    }
    return local;
}
static void sbh_seed_dock_if_empty(id rootFolder) {
    if (!rootFolder || !KGRGetenv("KAGURA_SBHOME")) return;
    id dock = nil; @try { dock = ((id(*)(id,SEL))objc_msgSend)(rootFolder, sel_registerName("dock")); } @catch (NSException *e) {}
    id dockIcons = nil; @try { dockIcons = ((id(*)(id,SEL))objc_msgSend)(dock, sel_registerName("icons")); } @catch (NSException *e) {}
    if (!dock || [dockIcons count]) return;
    NSArray *lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rootFolder, sel_registerName("lists")); } @catch (NSException *e) {}
    NSMutableArray *chosen = [NSMutableArray array];
    for (id list in lists) {
        NSArray *icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
        for (id icon in icons) {
            if (chosen.count >= 4) break;
            NSString *bundleID = sbh_icon_bundle_id(icon);
            if (!bundleID.length) continue;
            // A folder icon has no bundle id; only real app icons are docked.
            [chosen addObject:icon];
        }
        if (chosen.count >= 4) break;
    }
    if (!chosen.count && g_sbh_icon_repository) {
        NSArray *repoIcons = nil;
        @try { repoIcons = ((id(*)(id,SEL))objc_msgSend)(g_sbh_icon_repository, sel_registerName("icons")); } @catch (NSException *e) {}
        for (id icon in repoIcons) {
            if (chosen.count >= 4) break;
            if (!sbh_icon_bundle_id(icon).length) continue;
            [chosen addObject:icon];
        }
    }
    if (!chosen.count) return;
    for (id list in lists) {
        NSArray *icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
        for (id icon in icons) {
            if (![chosen containsObject:icon]) continue;
            @try { ((void(*)(id,SEL,id))objc_msgSend)(list, sel_registerName("removeIcon:"), icon); } @catch (NSException *e) {}
        }
    }
    @try { ((void(*)(id,SEL,id,NSUInteger,NSUInteger))objc_msgSend)(dock, sel_registerName("insertIcons:atIndex:options:"), chosen, (NSUInteger)0, (NSUInteger)0); } @catch (NSException *e) {}
    CLOG("[home] seeded dock with %lu app icons", (unsigned long)chosen.count);
}

static IMP sbh_iic_orig_for(SEL c) {
    for (int i = 0; i < g_sbh_iic_n; i++) if (g_sbh_iic_sels[i] == c) return g_sbh_iic_orig[i];
    return NULL;
}
static UIImage *(*g_sbh_icon_image_provider)(id icon) = NULL;
static UIImage *sbh_legacy_icon_api_image(id cache, id icon) {
    if (!g_legacy_icon_image_target || g_legacy_icon_image_request ||
        ![icon isKindOfClass:g_legacy_icon_image_target]) return nil;
    g_legacy_icon_image_request = YES;
    @try {
        id image = KGInvokeObjectMethodWithStructGetter(icon, sel_registerName("iconImageWithInfo:"),
                                                        cache, sel_registerName("iconImageInfo"));
        static int logged;
        if (logged++ < 12) CLOG("[icon-api] model=%s image=%s size=%s", class_getName(object_getClass(icon)),
            image ? class_getName(object_getClass(image)) : "nil",
            [image isKindOfClass:UIImage.class] ? NSStringFromCGSize([(UIImage *)image size]).UTF8String : "-");
        if (KGRGetenv("KAGURA_SB_STATE") && logged <= 6) {
            NSString *identifier = sbh_icon_bundle_id(icon);
            SEL bundleSelector = sel_registerName("applicationBundleID");
            id apiID = [icon respondsToSelector:bundleSelector]
                ? ((id(*)(id,SEL))objc_msgSend)(icon, bundleSelector) : nil;
            CLOG("[icon-api] catalogID=%s applicationBundleID=%s", identifier.UTF8String ?: "-",
                [apiID description].UTF8String ?: "-");
            Class loader = NSClassFromString(@"SnowBoardThemeLoader");
            if (loader && identifier.length) {
                id shared = ((id(*)(id,SEL))objc_msgSend)(loader, sel_registerName("sharedInstance"));
                SEL pathSelector = sel_registerName("imagePathForBundleIdentifier:withScale:");
                if ([shared respondsToSelector:pathSelector]) {
                    id path = ((id(*)(id,SEL,id,int))objc_msgSend)(shared, pathSelector, identifier, (int)UIScreen.mainScreen.scale);
                    CLOG("[icon-api] theme lookup %s -> %s", identifier.UTF8String, [path description].UTF8String ?: "-");
                    if ([path isKindOfClass:NSString.class]) {
                        char mappedBuffer[PATH_MAX];
                        const char *mappedName = KGBindfsMapPath([path fileSystemRepresentation], mappedBuffer, sizeof(mappedBuffer), 0);
                        NSString *mappedPath = mappedName ? @(mappedName) : path;
                        NSError *readError = nil;
                        NSData *fileData = [NSData dataWithContentsOfFile:mappedPath options:0 error:&readError];
                        CLOG("[icon-api] file=%s bytes=%lu error=%s", mappedPath.UTF8String,
                            (unsigned long)fileData.length, readError.localizedDescription.UTF8String ?: "-");
                        UIImage *fromData = fileData ? [UIImage imageWithData:fileData] : nil;
                        CLOG("[icon-api] dataDecode=%s", fromData ? NSStringFromCGSize(fromData.size).UTF8String : "nil");
                        UIImage *decoded = [UIImage imageWithContentsOfFile:path];
                        id themed = nil;
                        SEL imageSelector = sel_registerName("imageForBundleIdentifier:withScale:");
                        if ([shared respondsToSelector:imageSelector])
                            themed = ((id(*)(id,SEL,id,int))objc_msgSend)(shared, imageSelector, identifier, (int)UIScreen.mainScreen.scale);
                        CLOG("[icon-api] decoded=%s themeImage=%s",
                            decoded ? NSStringFromCGSize(decoded.size).UTF8String : "nil",
                            [themed isKindOfClass:UIImage.class] ? NSStringFromCGSize([(UIImage *)themed size]).UTF8String : "nil");
                        if (KGRGetenv("KAGURA_ICON_CAPTURE")) {
                            NSString *suffix = [identifier stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
                            if (decoded) [UIImagePNGRepresentation(decoded) writeToFile:
                                [NSTemporaryDirectory() stringByAppendingPathComponent:
                                    [NSString stringWithFormat:@"icon-decoded-%@.png", suffix]] atomically:YES];
                            if ([themed isKindOfClass:UIImage.class]) [UIImagePNGRepresentation(themed) writeToFile:
                                [NSTemporaryDirectory() stringByAppendingPathComponent:
                                    [NSString stringWithFormat:@"icon-theme-%@.png", suffix]] atomically:YES];
                        }
                    }
                }
            }
        }
        if (KGRGetenv("KAGURA_ICON_CAPTURE") && [image isKindOfClass:UIImage.class] && logged <= 16) {
            NSString *identifier = sbh_icon_bundle_id(icon);
            NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
                @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"];
            if (identifier.length && [identifier rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound) {
                NSData *rendered = UIImagePNGRepresentation(image);
                NSDictionary *entry = sbh_catalog_entry_for_icon(icon);
                UIImage *stock = entry ? sbh_catalog_icon_image(entry) : nil;
                NSData *original = stock ? UIImagePNGRepresentation(stock) : nil;
                NSString *directory = NSTemporaryDirectory();
                [rendered writeToFile:[directory stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"icon-render-%@.png", identifier]] atomically:YES];
                if (original) [original writeToFile:[directory stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"icon-stock-%@.png", identifier]] atomically:YES];
                CLOG("[icon-api] captured %s identicalToStock=%d", identifier.UTF8String,
                    original && [rendered isEqualToData:original]);
            }
        }
        return [image isKindOfClass:UIImage.class] ? image : nil;
    } @catch (NSException *exception) {
        CLOG("[icon-api] image accessor failed: %s", exception.reason.UTF8String);
        return nil;
    } @finally { g_legacy_icon_image_request = NO; }
}
void sbh_register_icon_image_provider(UIImage *(*provider)(id icon)) {
    g_sbh_icon_image_provider = provider;
}
static UIImage* sbh_iic_a(id self, SEL c, id icon) {
    UIImage* img = sbh_legacy_icon_api_image(self, icon);
    if (g_sbh_icon_image_provider) img = g_sbh_icon_image_provider(icon);
    if (!img) {
        IMP o = sbh_iic_orig_for(c);
        img = o ? ((UIImage*(*)(id,SEL,id))o)(self,c,icon) : nil;
    }
    if (!img) {
        NSDictionary* entry = sbh_catalog_entry_for_icon(icon);
        if (entry) { img = sbh_catalog_icon_image(entry); if (img) CLOG("[icon-image] served %s via %s", [entry[@"id"] UTF8String], sel_getName(c)); }
    }
    return img;
}
static UIImage* sbh_iic_b(id self, SEL c, id icon, NSUInteger options) {
    UIImage* img = sbh_legacy_icon_api_image(self, icon);
    if (g_sbh_icon_image_provider) img = g_sbh_icon_image_provider(icon);
    if (!img) {
        IMP o = sbh_iic_orig_for(c);
        img = o ? ((UIImage*(*)(id,SEL,id,NSUInteger))o)(self,c,icon,options) : nil;
    }
    if (!img) {
        NSDictionary* entry = sbh_catalog_entry_for_icon(icon);
        if (entry) { img = sbh_catalog_icon_image(entry); if (img) CLOG("[icon-image] served %s via %s", [entry[@"id"] UTF8String], sel_getName(c)); }
    }
    return img;
}
static UIImage* sbh_iic_c(id self, SEL c, id icon, id a, NSUInteger options) {
    UIImage* img = sbh_legacy_icon_api_image(self, icon);
    if (g_sbh_icon_image_provider) img = g_sbh_icon_image_provider(icon);
    if (!img) {
        IMP o = sbh_iic_orig_for(c);
        img = o ? ((UIImage*(*)(id,SEL,id,id,NSUInteger))o)(self,c,icon,a,options) : nil;
    }
    if (!img) {
        NSDictionary* entry = sbh_catalog_entry_for_icon(icon);
        if (entry) { img = sbh_catalog_icon_image(entry); if (img) CLOG("[icon-image] served %s via %s", [entry[@"id"] UTF8String], sel_getName(c)); }
    }
    return img;
}
static void sbh_iic_install(Class c, const char* name, IMP imp) {
    SEL s = sel_registerName(name);
    if (g_sbh_iic_n >= 12) return;
    const char *types = imp == (IMP)sbh_iic_a ? "@@:@" : imp == (IMP)sbh_iic_b ? "@@:@Q" : "@@:@@Q";
    IMP original = NULL;
    if (!KGReplaceInstanceMethod(c, s, imp, &original, types)) {
        CLOG("[icon-image] skipped missing/incompatible cache accessor %s", name);
        return;
    }
    g_sbh_iic_sels[g_sbh_iic_n] = s;
    g_sbh_iic_orig[g_sbh_iic_n++] = original;
}
static void sbh_install_icon_image_seam(void) {
    static int done = 0; if (done) return; done = 1;
    Class c = NSClassFromString(@"SBHIconImageCache");
    if (!c) { CLOG("[icon-image] SBHIconImageCache missing"); return; }
    // Seam every image accessor so whichever path the native SBIconImageView takes, it gets the
    // Sileo image for the Sileo icon (the unregistered sandbox bundle cannot be rendered by
    // IconServices, so the stock cache would otherwise return nil).
    sbh_iic_install(c, "imageForIcon:", (IMP)sbh_iic_a);
    sbh_iic_install(c, "cachedImageForIcon:", (IMP)sbh_iic_a);
    sbh_iic_install(c, "imageForIcon:options:", (IMP)sbh_iic_b);
    sbh_iic_install(c, "imageForIcon:compatibleWithTraitCollection:options:", (IMP)sbh_iic_c);
    sbh_iic_install(c, "imageForIcon:imageAppearance:options:", (IMP)sbh_iic_c);
    sbh_iic_install(c, "realImageForIcon:compatibleWithTraitCollection:options:", (IMP)sbh_iic_c);
    sbh_iic_install(c, "realImageForIcon:imageAppearance:options:", (IMP)sbh_iic_c);
    sbh_iic_install(c, "cachedImageForIcon:imageAppearance:options:", (IMP)sbh_iic_c);
    CLOG("[icon-image] cache seam installed (%d selectors)", g_sbh_iic_n);
}
static IMP g_sbh_iciv_seticon_orig = NULL;
static IMP g_sbh_iciv_update_orig = NULL;
static int g_sbh_icon_treat_logged = 0;
// Applied at SBIconImageView configuration time (not a tick later) so the icon never flashes as an
// un-masked square on launch. The view is SpringBoard's own; we only supply the icon image cache
// that the hosted graph never hands it, so SpringBoard's normal image pipeline can render Sileo's
// artwork through it.
static void sbh_apply_icon_treatment(id iv) {
    if (!iv || !g_sbh_icon_image_cache) return;
    SEL sic = sel_registerName("setIconImageCache:");
    if ([iv respondsToSelector:sic]) @try { ((void(*)(id,SEL,id))objc_msgSend)(iv, sic, g_sbh_icon_image_cache); } @catch (NSException* e) {}
    id owner = [iv respondsToSelector:sel_registerName("iconView")] ? ((id(*)(id,SEL))objc_msgSend)(iv, sel_registerName("iconView")) : nil;
    if (owner && [owner respondsToSelector:sic]) @try { ((void(*)(id,SEL,id))objc_msgSend)(owner, sic, g_sbh_icon_image_cache); } @catch (NSException* e) {}
    if (!g_sbh_icon_treat_logged) { g_sbh_icon_treat_logged = 1; CLOG("[icon-image] applied icon image cache at view configuration time"); }
}
// Read-only bridge to SnowBoard's icon corner-radius preference. SnowBoard sets
// the icon shape on the icon image view, but this host re-applies its own
// squircle right after every image update, which used to erase that shape for
// every icon a theme does not provide artwork for. Mirroring the preference here
// keeps the user's chosen shape on all icons; nothing is ever written back.
static CGFloat sbh_snowboard_custom_corner_radius(void) {
    Class prefsClass = NSClassFromString(@"SnowBoardPreferencesManager");
    if (prefsClass && [prefsClass respondsToSelector:sel_registerName("getPrefs")]) {
        id prefs = ((id(*)(id,SEL))objc_msgSend)(prefsClass, sel_registerName("getPrefs"));
        if ([prefs isKindOfClass:NSDictionary.class]) {
            if (![prefs[@"CustomCornerRadiusEnabled"] boolValue]) return 0;
            return (CGFloat)[prefs[@"CustomCornerRadius"] doubleValue];
        }
    }
    NSDictionary *file = gSnowBoardHostPrefsPath.length
        ? [NSDictionary dictionaryWithContentsOfFile:gSnowBoardHostPrefsPath] : nil;
    if ([file isKindOfClass:NSDictionary.class]) {
        if (![file[@"CustomCornerRadiusEnabled"] boolValue]) return 0;
        return (CGFloat)[file[@"CustomCornerRadius"] doubleValue];
    }
    return 0;
}

static void sbh_iciv_apply_squircle(id self) {
    if (KGRGetenv("KAGURA_NOMASK")) return;
    @try {
        typedef struct { CGSize size; double scale; double cr; } III2;
        III2 ii2; memset(&ii2, 0, sizeof(ii2));
        if ([self respondsToSelector:sel_registerName("iconImageInfo")]) ii2 = ((III2(*)(id,SEL))objc_msgSend)(self, sel_registerName("iconImageInfo"));
        UIView* v = (UIView*)self;
        CGFloat radius = sbh_snowboard_custom_corner_radius();
        static int shapeLogged = 0;
        if (radius > 0.5) {
            v.layer.cornerRadius = radius;
            v.layer.cornerCurve = kCACornerCurveContinuous;
            v.layer.masksToBounds = YES;
            if (!shapeLogged) { shapeLogged = 1; CLOG("[icon-image] snowboard corner radius %.1f applied (stock cr=%.1f)", radius, ii2.cr); }
        } else if (ii2.cr > 0.5) {
            v.layer.cornerRadius = (CGFloat)ii2.cr;
            v.layer.cornerCurve = kCACornerCurveContinuous;
            v.layer.masksToBounds = YES;
        }
    } @catch (NSException* e) {}
}
static void sbh_iciv_seticon(id self, SEL c, id icon, id loc, BOOL animated) {
    sbh_apply_icon_treatment(self);
    if (g_sbh_iciv_seticon_orig) ((void(*)(id,SEL,id,id,BOOL))g_sbh_iciv_seticon_orig)(self, c, icon, loc, animated);
    sbh_iciv_apply_squircle(self);
}
static void sbh_iciv_update(id self, SEL c, BOOL animated) {
    // Set the cache + Clear style BEFORE the stock update so the very first image pull is treated.
    sbh_apply_icon_treatment(self);
    if (g_sbh_iciv_update_orig) ((void(*)(id,SEL,BOOL))g_sbh_iciv_update_orig)(self, c, animated);
    sbh_iciv_apply_squircle(self);
}
static void sbh_hook_icon_image_view(void) {
    static int done = 0; if (done) return; done = 1;
    Class c = NSClassFromString(@"SBIconImageView");
    if (!c) { CLOG("[icon-image] SBIconImageView missing"); return; }
    swizzleAny(c, "setIcon:location:animated:", (IMP)sbh_iciv_seticon, &g_sbh_iciv_seticon_orig);
    swizzleAny(c, "updateImageAnimated:", (IMP)sbh_iciv_update, &g_sbh_iciv_update_orig);
    CLOG("[icon-image] hooked SBIconImageView setIcon/updateImageAnimated orig=%p/%p", g_sbh_iciv_seticon_orig, g_sbh_iciv_update_orig);
}
static id sbh_icv_icon(UIView* icv);
static IMP g_sbh_orig_canAccept = NULL;
static BOOL sbh_canAccept(id self, SEL c, id mgr, id session, id listView) {
    BOOL r = g_sbh_orig_canAccept ? ((BOOL(*)(id,SEL,id,id,id))g_sbh_orig_canAccept)(self,c,mgr,session,listView) : NO;
    CLOG("[drag] canAcceptDrop=%d session=%p list=%s", (int)r, session, listView?class_getName([listView class]):"-");
    return r;
}
static IMP g_sbh_orig_startTrack = NULL;
static void sbh_startTrack(id self, SEL c, id ident, id session) {
    [g_sbh_dragged_icons removeAllObjects];
    // The identifier is an NSUUID (not NSString) on iOS 27. Calling UTF8String:
    // here threw NSInvalidArgumentException and terminated the host the moment a
    // native drag lift began. Keep the hook type-agnostic.
    NSString *identDescription = ident ? [ident description] : @"-";
    CLOG("[drag] startTracking ident=%s session=%p", identDescription.UTF8String, session);
    if (g_sbh_orig_startTrack) {
        @try { ((void(*)(id,SEL,id,id))g_sbh_orig_startTrack)(self,c,ident,session); }
        @catch (NSException *e) { CLOG("[drag] startTracking threw %s", e.reason.UTF8String); }
    }
}
static IMP g_sbh_orig_droppedGrid = NULL;
static id sbh_droppedGrid(id self, SEL c, id session, id listView, id ident) {
    id r = g_sbh_orig_droppedGrid ? ((id(*)(id,SEL,id,id,id))g_sbh_orig_droppedGrid)(self,c,session,listView,ident) : nil;
    CLOG("[drag] droppedGridPath=%p list=%s", r, listView?class_getName([listView class]):"-");
    sbh_save_home_state();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sbh_log_icon_state("drop");
    });
    return r;
}
static IMP g_sbh_orig_canHandle = NULL;
static BOOL sbh_canHandle(id self, SEL c, id listView, id session) {
    BOOL r = g_sbh_orig_canHandle ? ((BOOL(*)(id,SEL,id,id))g_sbh_orig_canHandle)(self,c,listView,session) : NO;
    CLOG("[drag] folderView canHandleDrop=%d list=%s", (int)r, listView?class_getName([listView class]):"-");
    return r;
}
static void sbh_schedule_page_control_refresh(void);
static IMP g_sbh_orig_performDrop = NULL;
static void sbh_performDrop(id self, SEL c, id listView, id session) {
    CLOG("[drag] folderView performIconDrop list=%s session=%p", listView ? class_getName([listView class]) : "-", session);
    NSString *listClass = listView ? NSStringFromClass([listView class]) : @"";
    if ([listClass containsString:@"Library"]) {
        NSArray *icons = [g_sbh_dragged_icons copy];
        CLOG("[drag] intercepted App Library drop icons=%lu", (unsigned long)icons.count);
        for (id icon in icons) {
            sbh_add_icon_to_ignored_list(icon);
        }
        [g_sbh_dragged_icons removeAllObjects];
        sbh_log_icon_state("library-drop");
        return;
    }
    if (g_sbh_orig_performDrop) {
        @try {
            ((void(*)(id,SEL,id,id))g_sbh_orig_performDrop)(self,c,listView,session);
            CLOG("[drag] performIconDrop returned");
            sbh_save_home_state();
            // A drop can create or empty a page; the dots must follow.
            sbh_schedule_page_control_refresh();
            [g_sbh_dragged_icons removeAllObjects];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                sbh_log_icon_state("perform-drop");
            });
        } @catch (NSException *e) { CLOG("[drag] performIconDrop threw %s", e.reason.UTF8String); }
    }
}
static IMP g_sbh_orig_iconForDragItem = NULL;
static id sbh_iconForDragItem(id self, SEL c, id item) {
    id r = g_sbh_orig_iconForDragItem ? ((id(*)(id,SEL,id))g_sbh_orig_iconForDragItem)(self,c,item) : nil;
    CLOG("[drag] list _iconForDragItem -> %p", r);
    if (r) {
        if (!g_sbh_dragged_icons) g_sbh_dragged_icons = [NSMutableArray array];
        if (![g_sbh_dragged_icons containsObject:r]) [g_sbh_dragged_icons addObject:r];
    }
    return r;
}
static BOOL sbh_bundle_is_uninstalled(NSString *identifier) {
    if (!identifier.length) return NO;
    NSArray *ids = [NSUserDefaults.standardUserDefaults arrayForKey:@"KAGURAUninstalledBundleIDs"];
    return [ids containsObject:identifier];
}
static void sbh_mark_bundle_uninstalled(NSString *identifier) {
    if (!identifier.length) return;
    NSMutableArray *ids = [[NSUserDefaults.standardUserDefaults arrayForKey:@"KAGURAUninstalledBundleIDs"] mutableCopy] ?: [NSMutableArray array];
    if (![ids containsObject:identifier]) [ids addObject:identifier];
    [NSUserDefaults.standardUserDefaults setObject:ids forKey:@"KAGURAUninstalledBundleIDs"];
}
static void sbh_unmark_bundle_uninstalled(NSString *identifier) {
    if (!identifier.length) return;
    NSMutableArray *ids = [[NSUserDefaults.standardUserDefaults arrayForKey:@"KAGURAUninstalledBundleIDs"] mutableCopy];
    if (![ids containsObject:identifier]) return;
    [ids removeObject:identifier];
    [NSUserDefaults.standardUserDefaults setObject:ids forKey:@"KAGURAUninstalledBundleIDs"];
    CLOG("[ipa] cleared uninstall marker for %s", identifier.UTF8String);
}
static void sbh_add_icon_to_ignored_list(id icon) {
    if (!icon || !g_sbh_icon_manager) { CLOG("[home-remove] ignored skipped icon=%p manager=%p", icon, g_sbh_icon_manager); return; }
    SEL add = sel_registerName("addIconToIgnoredList:options:completion:");
    CLOG("[home-remove] ignored add responds=%d can=%d", (int)[g_sbh_icon_manager respondsToSelector:add],
         (int)([g_sbh_icon_manager respondsToSelector:sel_registerName("canAddIconToIgnoredList:")] && ((BOOL(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, sel_registerName("canAddIconToIgnoredList:"), icon)));
    if (![g_sbh_icon_manager respondsToSelector:add]) return;
    @try {
        ((void(*)(id,SEL,id,NSUInteger,id))objc_msgSend)(g_sbh_icon_manager, add, icon, (NSUInteger)0, nil);
        CLOG("[home-remove] moved %s to ignored list", sbh_icon_bundle_id(icon).UTF8String ?: "-");
    } @catch (NSException *e) { CLOG("[home-remove] ignored list threw %s", e.reason.UTF8String); }
}
static void sbh_restore_ignored_icons(id iconRepository) {
    if (!g_sbh_state_ignored_ids.count || !iconRepository) return;
    SEL lookup = sel_registerName("applicationIconForBundleIdentifier:");
    for (NSString *identifier in g_sbh_state_ignored_ids) {
        id icon = nil;
        @try {
            if ([iconRepository respondsToSelector:lookup])
                icon = ((id(*)(id,SEL,id))objc_msgSend)(iconRepository, lookup, identifier);
        } @catch (NSException *e) {}
        CLOG("[home-hidden] restore ignored %s icon=%p manager=%p", identifier.UTF8String, icon, g_sbh_icon_manager);
        if (icon) sbh_add_icon_to_ignored_list(icon);
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sbh_save_home_state();
        sbh_log_icon_state("ignored-restore");
    });
}
static id sbh_root_folder_for_home(void) {
    id root = nil;
    @try {
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("rootFolder")])
            root = ((id(*)(id,SEL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("rootFolder"));
        if (!root && g_sbh_model && [g_sbh_model respondsToSelector:sel_registerName("rootFolder")])
            root = ((id(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("rootFolder"));
    } @catch (NSException *e) {}
    return root;
}
static BOOL sbh_list_is_hidden(id folder, id list) {
    SEL sel = sel_registerName("hiddenIndexOfList:");
    if (!folder || !list || ![folder respondsToSelector:sel]) return NO;
    @try {
        NSUInteger index = ((NSUInteger(*)(id,SEL,id))objc_msgSend)(folder, sel, list);
        return index != NSNotFound;
    } @catch (NSException *e) { return NO; }
}
static UIView *g_sbh_launch_wait_view = nil;
static NSUInteger g_sbh_launch_wait_generation = 0;
static void sbh_hide_launch_wait(void) {
    g_sbh_launch_wait_generation++;
    UIView *overlay = g_sbh_launch_wait_view;
    g_sbh_launch_wait_view = nil;
    if (overlay) [overlay removeFromSuperview];
}
static void sbh_poll_launch_wait(NSUInteger generation, NSTimeInterval deadline, NSTimeInterval startedAt) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (generation != g_sbh_launch_wait_generation) return;
        KGGuestHost *host = [KGGuestHost shared];
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        BOOL processNeverStarted = !host.guestRunning && now - startedAt > 2.0;
        if (host.guestVisible || processNeverStarted || now >= deadline) {
            sbh_hide_launch_wait();
            return;
        }
        sbh_poll_launch_wait(generation, deadline, startedAt);
    });
}
static void sbh_show_launch_wait(NSString *appName) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ sbh_show_launch_wait(appName); });
        return;
    }
    UIView *host = g_sbh_homeView.window.rootViewController.view ?: g_sbh_homeView.window;
    if (!host) return;
    sbh_hide_launch_wait();
    UIView *overlay = [[UIView alloc] initWithFrame:host.bounds];
    overlay.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.32];
    overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    overlay.userInteractionEnabled = YES;
    overlay.accessibilityViewIsModal = YES;

    UIVisualEffectView *card = [[UIVisualEffectView alloc] initWithEffect:
        [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemMaterialDark]];
    card.frame = CGRectMake((host.bounds.size.width - 228.0) / 2.0,
                            (host.bounds.size.height - 142.0) / 2.0, 228.0, 142.0);
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                            UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;
    card.layer.cornerRadius = 20.0;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    card.clipsToBounds = YES;

    UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:
        UIActivityIndicatorViewStyleLarge];
    spinner.color = UIColor.whiteColor;
    spinner.frame = CGRectMake((card.bounds.size.width - 37.0) / 2.0, 28.0, 37.0, 37.0);
    [spinner startAnimating];
    [card.contentView addSubview:spinner];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(12.0, 78.0, card.bounds.size.width - 24.0, 24.0)];
    title.text = @"Please wait...";
    title.textColor = UIColor.whiteColor;
    title.font = [UIFont systemFontOfSize:17.0 weight:UIFontWeightSemibold];
    title.textAlignment = NSTextAlignmentCenter;
    [card.contentView addSubview:title];

    UILabel *subtitle = [[UILabel alloc] initWithFrame:CGRectMake(12.0, 103.0, card.bounds.size.width - 24.0, 18.0)];
    subtitle.text = appName;
    subtitle.textColor = [UIColor colorWithWhite:1.0 alpha:0.7];
    subtitle.font = [UIFont systemFontOfSize:12.0];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [card.contentView addSubview:subtitle];

    [overlay addSubview:card];
    [host addSubview:overlay];
    [host bringSubviewToFront:overlay];
    g_sbh_launch_wait_view = overlay;
    NSUInteger generation = ++g_sbh_launch_wait_generation;
    NSTimeInterval startedAt = NSProcessInfo.processInfo.systemUptime;
    sbh_poll_launch_wait(generation, startedAt + 15.0, startedAt);
}

static NSString *sbh_icon_state_signature(void) {
    id root = sbh_root_folder_for_home();
    NSMutableString *signature = [NSMutableString string];
    id lists = nil;
    @try { lists = ((id(*)(id,SEL))objc_msgSend)(root, sel_registerName("lists")); } @catch (NSException *e) {}
    [signature appendFormat:@"lists=%lu;", (unsigned long)[lists count]];
    for (id list in lists) {
        [signature appendFormat:@"h%d:", (int)sbh_list_is_hidden(root, list)];
        id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
        for (id icon in icons) [signature appendFormat:@"%@,", sbh_icon_bundle_id(icon) ?: @"?"];
        [signature appendString:@"|"];
    }
    id dock = nil; @try { dock = ((id(*)(id,SEL))objc_msgSend)(root, sel_registerName("dock")); } @catch (NSException *e) {}
    id dockIcons = nil; @try { dockIcons = ((id(*)(id,SEL))objc_msgSend)(dock, sel_registerName("icons")); } @catch (NSException *e) {}
    [signature appendString:@"dock:"];
    for (id icon in dockIcons) [signature appendFormat:@"%@,", sbh_icon_bundle_id(icon) ?: @"?"];
    return signature;
}
static void sbh_start_icon_state_monitor(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        __block NSString *lastSignature = nil;
        __block void (^tick)(void);
        tick = ^{
            NSString *signature = sbh_icon_state_signature();
            if (!lastSignature || ![signature isEqualToString:lastSignature]) {
                lastSignature = signature;
                sbh_log_icon_state("changed");
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), tick);
        };
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), tick);
    });
}
static void sbh_log_icon_state(const char *reason) {
    if (!g_sbh_icon_state_path) return;
    // Polling/startup diagnostics must not persist a transient layout. Keep
    // existing explicit mutation paths (drop/remove/restore) saving as before.
    if (reason && strcmp(reason, "changed") && strcmp(reason, "startup"))
        sbh_save_home_state();
    NSDictionary *persisted = [NSDictionary dictionaryWithContentsOfFile:g_sbh_icon_state_path];
    CLOG("[icon-state] reason=%s path=%s", reason ?: "-", g_sbh_icon_state_path.UTF8String);
    CLOG("[icon-state] persisted=%s", persisted.description.UTF8String ?: "-");
    id root = sbh_root_folder_for_home();
    id lists = nil;
    @try { lists = ((id(*)(id,SEL))objc_msgSend)(root, sel_registerName("lists")); } @catch (NSException *e) {}
    CLOG("[icon-state] root=%p lists=%lu", root, (unsigned long)[lists count]);
    NSUInteger index = 0;
    for (id list in lists) {
        BOOL hidden = sbh_list_is_hidden(root, list);
        id uid = nil; @try { uid = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("uniqueIdentifier")); } @catch (NSException *e) {}
        id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
        CLOG("[icon-state] list[%lu] hidden=%d count=%lu uid=%s", (unsigned long)index++, hidden,
             (unsigned long)[icons count], [[uid description] UTF8String] ?: "-");
        for (id icon in icons) {
            NSString *bundleID = sbh_icon_bundle_id(icon);
            CLOG("[icon-state]   icon=%s class=%s", bundleID.UTF8String ?: "-", class_getName([icon class]));
        }
    }
    id dock = nil; @try { dock = ((id(*)(id,SEL))objc_msgSend)(root, sel_registerName("dock")); } @catch (NSException *e) {}
    id dockIcons = nil; @try { dockIcons = ((id(*)(id,SEL))objc_msgSend)(dock, sel_registerName("icons")); } @catch (NSException *e) {}
    CLOG("[icon-state] dock count=%lu", (unsigned long)[dockIcons count]);
    for (id icon in dockIcons) CLOG("[icon-state]   dock icon=%s", sbh_icon_bundle_id(icon).UTF8String ?: "-");
}
static UIView *sbh_close_box_icon_view(UIView *hit) {
    BOOL inCloseBox = NO;
    for (UIView *view = hit; view; view = view.superview) {
        NSString *name = NSStringFromClass(view.class) ?: @"";
        if ([name containsString:@"CloseBox"]) inCloseBox = YES;
        if (inCloseBox && ([name isEqualToString:@"SBIconView"] || [name hasSuffix:@"IconView"]))
            return view;
    }
    return nil;
}

static IMP g_sbh_orig_displays_close_box;
static IMP g_sbh_orig_close_box_tapped;
static BOOL sbh_icon_view_displays_close_box(id self, SEL c, id iconView) {
    id icon = sbh_icv_icon((UIView *)iconView);
    NSString *className = icon ? NSStringFromClass([icon class]) : @"";
    if ([className containsString:@"Folder"]) return NO;
    return g_sbh_orig_displays_close_box ? ((BOOL(*)(id,SEL,id))g_sbh_orig_displays_close_box)(self,c,iconView) : YES;
}
static void sbh_remove_icon_from_home_screen(id iconView, id icon) {
    id listView = nil;
    for (UIView *view = (UIView *)iconView; view; view = view.superview) {
        NSString *cn = NSStringFromClass(view.class) ?: @"";
        if ([cn containsString:@"IconListView"]) { listView = view; break; }
    }
    id listModel = nil;
    if (listView) @try { listModel = ((id(*)(id,SEL))objc_msgSend)(listView, sel_registerName("model")); } @catch (NSException *e) {}
    @try {
        NSArray *icons = listModel ? ((id(*)(id,SEL))objc_msgSend)(listModel, sel_registerName("icons")) : nil;
        CLOG("[home-remove] list=%s model=%s icons=%lu",
             listView ? class_getName([listView class]) : "-", listModel ? class_getName([listModel class]) : "-",
             (unsigned long)icons.count);
        if (listModel && [listModel respondsToSelector:sel_registerName("removeIcon:")])
            ((void(*)(id,SEL,id))objc_msgSend)(listModel, sel_registerName("removeIcon:"), icon);
        icons = listModel ? ((id(*)(id,SEL))objc_msgSend)(listModel, sel_registerName("icons")) : nil;
        CLOG("[home-remove] icons after=%lu", (unsigned long)icons.count);
        if (listView && [listView respondsToSelector:sel_registerName("reloadData")])
            ((void(*)(id,SEL))objc_msgSend)(listView, sel_registerName("reloadData"));
    } @catch (NSException *e) { CLOG("[home-remove] remove icon threw %s", e.reason.UTF8String); }
}

static void sbh_icon_close_box_tapped(id self, SEL c, id iconView) {
    id icon = sbh_icv_icon((UIView *)iconView);
    NSString *className = icon ? NSStringFromClass([icon class]) : @"";
    if ([className containsString:@"Folder"]) return;
    NSString *bundleID = sbh_icon_bundle_id(icon);
    NSDictionary *record = bundleID.length ? g_sbh_guest_catalog[bundleID] : nil;
    if (!record) return;
    NSString *name = record[@"name"] ?: bundleID;
    UIViewController *rootPresenter = g_sbh_homeView.window.rootViewController;
    if (rootPresenter.presentedViewController) return;
    UIViewController *presenter = rootPresenter;
    while (presenter.presentedViewController) presenter = presenter.presentedViewController;
    if (!presenter) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:
        [NSString stringWithFormat:@"「%@」", name]
        message:@"ホーム画面から削除するか、アプリを削除できます。"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"ホーム画面から削除" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        sbh_add_icon_to_ignored_list(icon);
        sbh_save_home_state();
        sbh_log_icon_state("home-remove");
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"削除" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        sbh_remove_icon_from_home_screen(iconView, icon);
        sbh_mark_bundle_uninstalled(bundleID);
        NSString *path = record[@"path"];
        if (path.length) @try { [NSFileManager.defaultManager removeItemAtPath:path error:nil]; } @catch (NSException *e) {}
        sbh_save_home_state();
        CLOG("[uninstall] removed %s", bundleID.UTF8String);
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"キャンセル" style:UIAlertActionStyleCancel handler:nil]];
    [presenter presentViewController:alert animated:YES completion:nil];
}
static void sbh_install_close_box_hooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class manager = NSClassFromString(@"SBHIconManager");
        if (!manager) return;
        SEL displays = sel_registerName("iconViewDisplaysCloseBox:");
        Method m1 = class_getInstanceMethod(manager, displays);
        if (m1) { g_sbh_orig_displays_close_box = method_getImplementation(m1); method_setImplementation(m1, (IMP)sbh_icon_view_displays_close_box); }
        SEL tapped = sel_registerName("iconCloseBoxTapped:");
        Method m2 = class_getInstanceMethod(manager, tapped);
        if (m2) { g_sbh_orig_close_box_tapped = method_getImplementation(m2); method_setImplementation(m2, (IMP)sbh_icon_close_box_tapped); }
        CLOG("[uninstall] close-box hooks installed displays=%d tapped=%d", m1 != NULL, m2 != NULL);
    });
}

static void sbh_hook_drag(void) {
    static int done = 0; if (done) return; done = 1;
    Class im = NSClassFromString(@"SBHIconManager");
    if (im) swizzleAny(im, "iconDragManager:canAcceptDropInSession:inIconListView:", (IMP)sbh_canAccept, &g_sbh_orig_canAccept);
    Class dm = NSClassFromString(@"SBIconDragManager");
    if (dm) {
        swizzleAny(dm, "_startTrackingDragWithIdentifier:session:", (IMP)sbh_startTrack, &g_sbh_orig_startTrack);
        swizzleAny(dm, "droppedGridPathForDropSession:inIconListView:dragIdentifier:", (IMP)sbh_droppedGrid, &g_sbh_orig_droppedGrid);
    }
    Class fv = NSClassFromString(@"SBFolderView");
    if (fv) {
        swizzleAny(fv, "iconListView:canHandleIconDropSession:", (IMP)sbh_canHandle, &g_sbh_orig_canHandle);
        swizzleAny(fv, "iconListView:performIconDrop:", (IMP)sbh_performDrop, &g_sbh_orig_performDrop);
    }
    Class ilv = NSClassFromString(@"SBIconListView");
    if (ilv) swizzleAny(ilv, "_iconForDragItem:", (IMP)sbh_iconForDragItem, &g_sbh_orig_iconForDragItem);
    CLOG("[drag] hooks installed");
    sbh_install_close_box_hooks();
}
static IMP g_sbh_ls_ws_installed_orig = NULL;
static IMP g_sbh_ls_ws_install_orig = NULL;
static IMP g_sbh_ls_proxy_isinstalled_orig = NULL;
static IMP g_sbh_ls_proxy_isplaceholder_orig = NULL;
static IMP g_sbh_ls_proxy_apptype_orig = NULL;

static BOOL sbh_ls_ws_installed(id self, SEL _cmd, id bundleID) {
    if ([bundleID isKindOfClass:[NSString class]] && [(NSString*)bundleID isEqualToString:g_sbh_sileo_bundle_id]) {
        CLOG("[ls-shim] applicationIsInstalled(Sileo)=YES"); return YES;
    }
    return g_sbh_ls_ws_installed_orig ? ((BOOL(*)(id,SEL,id))g_sbh_ls_ws_installed_orig)(self,_cmd,bundleID) : NO;
}
static BOOL sbh_ls_ws_install(id self, SEL _cmd, id url, id options) {
    NSString* path = [url isKindOfClass:[NSURL class]] ? [(NSURL*)url path] : ([url isKindOfClass:[NSString class]] ? (NSString*)url : nil);
    if (path && [path rangeOfString:@"Sileo.app"].location != NSNotFound) {
        CLOG("[ls-shim] installApplication accepted Sileo"); return YES;
    }
    return g_sbh_ls_ws_install_orig ? ((BOOL(*)(id,SEL,id,id))g_sbh_ls_ws_install_orig)(self,_cmd,url,options) : NO;
}
static NSString* sbh_proxy_sileo_bundle_id(id self) {
    NSString* bid = nil;
    @try { bid = ((NSString*(*)(id,SEL))objc_msgSend)(self, sel_registerName("bundleIdentifier")); } @catch (NSException* e) {}
    return bid;
}
static BOOL sbh_ls_proxy_isinstalled(id self, SEL _cmd) {
    if ([sbh_proxy_sileo_bundle_id(self) isEqualToString:g_sbh_sileo_bundle_id]) return YES;
    return g_sbh_ls_proxy_isinstalled_orig ? ((BOOL(*)(id,SEL))g_sbh_ls_proxy_isinstalled_orig)(self,_cmd) : NO;
}
static BOOL sbh_ls_proxy_isplaceholder(id self, SEL _cmd) {
    if ([sbh_proxy_sileo_bundle_id(self) isEqualToString:g_sbh_sileo_bundle_id]) return NO;
    return g_sbh_ls_proxy_isplaceholder_orig ? ((BOOL(*)(id,SEL))g_sbh_ls_proxy_isplaceholder_orig)(self,_cmd) : NO;
}
static NSString* sbh_ls_proxy_apptype(id self, SEL _cmd) {
    if ([sbh_proxy_sileo_bundle_id(self) isEqualToString:g_sbh_sileo_bundle_id]) return @"User";
    return g_sbh_ls_proxy_apptype_orig ? ((NSString*(*)(id,SEL))g_sbh_ls_proxy_apptype_orig)(self,_cmd) : nil;
}
static void sbh_install_ls_workspace_shim(void) {
    static int done = 0; if (done) return; done = 1;
    Class ws = NSClassFromString(@"LSApplicationWorkspace");
    Class px = NSClassFromString(@"LSApplicationProxy");
    Method m = NULL;
    if (ws) {
        m = class_getInstanceMethod(ws, sel_registerName("applicationIsInstalled:"));
        if (m) { g_sbh_ls_ws_installed_orig = method_getImplementation(m); method_setImplementation(m, (IMP)sbh_ls_ws_installed); }
        m = class_getInstanceMethod(ws, sel_registerName("installApplication:withOptions:"));
        if (m) { g_sbh_ls_ws_install_orig = method_getImplementation(m); method_setImplementation(m, (IMP)sbh_ls_ws_install); }
    }
    if (px) {
        m = class_getInstanceMethod(px, sel_registerName("isInstalled"));
        if (m) { g_sbh_ls_proxy_isinstalled_orig = method_getImplementation(m); method_setImplementation(m, (IMP)sbh_ls_proxy_isinstalled); }
        m = class_getInstanceMethod(px, sel_registerName("isPlaceholder"));
        if (m) { g_sbh_ls_proxy_isplaceholder_orig = method_getImplementation(m); method_setImplementation(m, (IMP)sbh_ls_proxy_isplaceholder); }
        m = class_getInstanceMethod(px, sel_registerName("applicationType"));
        if (m) { g_sbh_ls_proxy_apptype_orig = method_getImplementation(m); method_setImplementation(m, (IMP)sbh_ls_proxy_apptype); }
    }
    CLOG("[ls-shim] workspace/proxy installed-state shim installed");
}
static void sbh_stage_embedded_settings(void) {
    if (sbh_bundle_is_uninstalled(@"jp.amania.kagura.settings")) return;
    NSString *hostBundle = g_sbhHostAppBundle[0] ? @(g_sbhHostAppBundle) : NSBundle.mainBundle.bundlePath;
    NSString *source = [hostBundle stringByAppendingPathComponent:@"KAGURASettings.app"];
    NSString *destination = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Applications"]
                             stringByAppendingPathComponent:@"KAGURASettings.app"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *srcAttrs = [fm attributesOfItemAtPath:[source stringByAppendingPathComponent:@"KAGURASettings"] error:nil];
    NSDictionary *dstAttrs = [fm attributesOfItemAtPath:[destination stringByAppendingPathComponent:@"KAGURASettings"] error:nil];
    if (!srcAttrs) { CLOG("[settings] embedded app missing at %s", source.UTF8String); return; }
    NSDate *srcDate = srcAttrs[NSFileModificationDate];
    NSDate *dstDate = dstAttrs[NSFileModificationDate];
    if (dstAttrs && dstDate && [dstDate compare:srcDate] != NSOrderedAscending) return;
    [fm createDirectoryAtPath:destination.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [fm removeItemAtPath:destination error:nil];
    NSError *error = nil;
    if (![fm copyItemAtPath:source toPath:destination error:&error])
        CLOG("[settings] stage failed: %s", error.localizedDescription.UTF8String);
    else CLOG("[settings] staged %s", destination.UTF8String);
}

static NSURL* sbh_install_sileo_bindfs_bundle(void) {
    if (sbh_bundle_is_uninstalled(@"org.coolstar.SileoStore")) {
        // Keep the icon/drag/runtime seams alive after Sileo itself is uninstalled.
        sbh_install_sileo_icon_data_hooks();
        sbh_install_icon_image_seam();
        sbh_hook_icon_image_view();
        sbh_hook_drag();
        sbh_install_ls_workspace_shim();
        CLOG("[sileo-bindfs] staging skipped (uninstalled)");
        return nil;
    }
    NSString* home=NSHomeDirectory();
    NSURL* source=[NSURL fileURLWithPath:[KGEnvironmentStore componentPath:@"SileoPayload"] isDirectory:YES];
    NSString* fakeRoot=[home stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString* targetPath=[fakeRoot stringByAppendingPathComponent:@"Applications/Sileo.app"];
    NSString* iconState=[fakeRoot stringByAppendingPathComponent:@"var/mobile/Library/SpringBoard"];
    NSFileManager* fm=[NSFileManager defaultManager]; NSError* error=nil;
    [fm createDirectoryAtPath:targetPath withIntermediateDirectories:YES attributes:nil error:&error];
    [fm createDirectoryAtPath:iconState withIntermediateDirectories:YES attributes:nil error:nil];
    NSURL* physical=[NSURL fileURLWithPath:targetPath isDirectory:YES];
    // A staged copy survives reinstalls, and Documents persists, so an old Sileo.app would keep
    // being launched after the payload changes. Stamp the staged copy with the payload binary's
    // size+mtime (a rebuilt payload can keep its byte count) and re-copy when it differs.
    // Fold every file into the signature: a payload change may only touch the codec dylibs.
    unsigned long long total=0, files=0, newest=0;
    {
        NSDirectoryEnumerator* en=[fm enumeratorAtPath:source.path];
        for (NSString* rel in en) {
            NSDictionary* a=[fm attributesOfItemAtPath:[source.path stringByAppendingPathComponent:rel] error:nil];
            if (!a) continue;
            files++;
            total+=[a[NSFileSize] unsignedLongLongValue];
            unsigned long long mt=(unsigned long long)[a[NSFileModificationDate] timeIntervalSince1970];
            if (mt>newest) newest=mt;
        }
    }
    NSString* want=[NSString stringWithFormat:@"%@-%llu-%llu-%llu", source.path, total, files, newest];
    NSString* stampPath=[targetPath stringByAppendingPathComponent:@".Sileo.app.payload-stamp"];
    NSString* have=[NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    bool staged=[fm fileExistsAtPath:[targetPath stringByAppendingPathComponent:@"Info.plist"]];
    if (staged && want && ![want isEqualToString:have]) {
        CLOG("[sileo-bindfs] payload changed (%s != %s), re-staging", want.UTF8String, have.UTF8String ?: "-");
        [fm removeItemAtPath:targetPath error:nil];
        staged = false;
    }
    if (!staged) {
        [fm removeItemAtPath:targetPath error:nil];
        if (![fm copyItemAtURL:source toURL:physical error:&error]) { CLOG("[sileo-bindfs] copy failed %s",error.localizedDescription.UTF8String); return nil; }
        [want writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    g_sbh_sileo_physical_url=physical;
    g_sbh_sileo_virtual_url=[NSURL fileURLWithPath:@"/Applications/Sileo.app" isDirectory:YES];
    CLOG("[sileo-bindfs] fake path=/Applications/Sileo.app storage=%s",physical.path.UTF8String);
    sbh_install_sileo_icon_data_hooks();
    sbh_install_icon_image_seam();
    sbh_hook_icon_image_view();
    sbh_hook_drag();
    sbh_install_ls_workspace_shim();
    return physical;
}


static UIViewController *KGPresentingController(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows)
            if (window.rootViewController && !window.hidden) return window.rootViewController;
    }
    for (UIWindow *window in UIApplication.sharedApplication.windows)
        if (window.rootViewController && !window.hidden) return window.rootViewController;
    return UIApplication.sharedApplication.keyWindow.rootViewController;
}

static void KGIPAAlert(NSString *title, NSString *message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        __block void (^attempt)(int);
        attempt = ^(int remaining) {
            UIViewController *presenter = KGPresentingController();
            if (presenter && presenter.view.window) {
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                                         preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [presenter presentViewController:alert animated:YES completion:nil];
            } else if (remaining > 0) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ attempt(remaining - 1); });
            }
        };
        attempt(6);
    });
}

static CALayer *g_sbh_poster_layer = nil;

void KGPosterApplyState(NSString *stateName) {
    if (!g_sbh_poster_layer || !stateName.length) return;
    NSArray<CALayer *> *parts = [g_sbh_poster_layer.sublayers copy];
    BOOL locked = [stateName isEqualToString:@"Locked"];
    for (NSUInteger index = 0; index < parts.count; index++) {
        CALayer *part = parts[index];
        [KGPosterRenderer applyState:stateName toLayer:part];
        // The authored Unlock transition moves the character layers off-screen;
        // when that does not fully clear them, fade the foreground/floating parts
        // so the unlocked home really shows the background only.
        if (index > 0) {
            [CATransaction begin];
            [CATransaction setAnimationDuration:0.4];
            [CATransaction setAnimationTimingFunction:
                [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut]];
            part.opacity = locked ? 1.0f : 0.0f;
            [CATransaction commit];
        }
    }
    CLOG("[poster] state %s requested for %lu parts", stateName.UTF8String,
         (unsigned long)parts.count);
}

// A composite that renders essentially black would leave the home unreadable;
// sample a small render of the layer stack before trusting it.
static BOOL sbh_poster_looks_rendered(CALayer *poster) {
    if (!poster || poster.bounds.size.width < 4 || poster.bounds.size.height < 4) return NO;
    CGSize size = CGSizeMake(96, 96);
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size];
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        CGContextRef cg = context.CGContext;
        CGContextScaleCTM(cg, size.width / poster.bounds.size.width,
                          size.height / poster.bounds.size.height);
        [poster renderInContext:cg];
    }];
    CGImageRef cgImage = image.CGImage;
    if (!cgImage) return NO;
    CFDataRef data = CGDataProviderCopyData(CGImageGetDataProvider(cgImage));
    if (!data) return NO;
    const UInt8 *bytes = CFDataGetBytePtr(data);
    size_t length = CFDataGetLength(data);
    long sum = 0;
    size_t pixels = length / 4;
    for (size_t i = 0; i + 3 < length; i += 4)
        sum += bytes[i] + bytes[i + 1] + bytes[i + 2];
    CFRelease(data);
    CGFloat average = pixels ? (CGFloat)sum / (CGFloat)pixels / 3.0 : 0;
    CLOG("[poster] guard average=%.1f", average);
    return average > 8.0;   // anything near black falls back to the still wallpaper
}

static void sbh_poster_dump_animations(CALayer *layer, int depth, NSMutableString *out) {
    if (!layer || depth > 8) return;
    NSArray<NSString *> *keys = layer.animationKeys;
    if (keys.count) {
        for (int i = 0; i < depth; i++) [out appendString:@"  "];
        [out appendFormat:@"%@ name=%@ keys=%@\n", NSStringFromClass(layer.class),
            layer.name ?: @"-", keys];
    }
    for (CALayer *child in layer.sublayers) sbh_poster_dump_animations(child, depth + 1, out);
}

static CALayer *KGTendiesPosterScreenLayer(CALayer *root) {
    // LayeredAnimation documents place a screen-sized frame (usually named
    // "Overall Scale") inside the artboard; aligning that frame to the display is
    // what puts the composition where the author intended.
    NSMutableArray<CALayer *> *stack = [NSMutableArray arrayWithObject:root];
    CALayer *fallback = nil;
    while (stack.count) {
        CALayer *layer = stack.lastObject;
        [stack removeLastObject];
        if ([layer.name isEqualToString:@"Overall Scale"]) return layer;
        CGSize size = layer.bounds.size;
        if (!fallback && fabs(size.width - 390) < 2 && fabs(size.height - 844) < 2) fallback = layer;
        [stack addObjectsFromArray:layer.sublayers];
    }
    return fallback;
}

static CALayer *KGTendiesPosterCompositeLayer(NSURL *descriptorURL, CGSize canvas);

static void sbh_poster_dump_layer(CALayer *layer, int depth, NSMutableString *out) {
    if (!layer || depth > 6) return;
    for (int i = 0; i < depth; i++) [out appendString:@"  "];
    [out appendFormat:@"%@ frame=%@ hidden=%d contents=%d anims=%@\n",
        NSStringFromClass(layer.class), NSStringFromCGRect(layer.frame),
        (int)layer.hidden, layer.contents != nil,
        layer.animationKeys ?: @[]];
    for (CALayer *child in layer.sublayers) sbh_poster_dump_layer(child, depth + 1, out);
}static void sbh_apply_wallpaper_to_view(UIView *host) {
    if (!host) return;
    [[host viewWithTag:0x57414C4C] removeFromSuperview];
    for (CALayer *layer in [host.layer.sublayers copy]) {
        if ([layer.name isEqualToString:@"KAGURAWallpaper"] ||
            [layer.name isEqualToString:@"KAGURAPoster"]) [layer removeFromSuperlayer];
    }
    g_sbh_poster_layer = nil;
    // Layered poster composite takes precedence: it is built from the imported
    // .tendies and falls back to the still image only when it cannot be built.
    NSURL *storeURL = [KGTendiesImporter posterStoreDirectory];
    NSArray *descriptors = KGTendiesValidDescriptorNames(storeURL);
    CALayer *poster = nil;
    // Native poster hosting is experimental. Never replace the working home
    // background automatically merely because an archive was imported.
    // PosterBoard hosting is sealed by default: the code path stays in the tree
    // for future work, but the home screen keeps the still wallpaper/gradient
    // unless KAGURA_ENABLE_EXPERIMENTAL_POSTER is set explicitly.
    if (descriptors.count && KGRGetenv("KAGURA_ENABLE_EXPERIMENTAL_POSTER")) {
        for (NSString *name in [descriptors sortedArrayUsingSelector:@selector(compare:)]) {
            NSString *path = [storeURL.path stringByAppendingPathComponent:name];
            poster = KGTendiesPosterCompositeLayer([NSURL fileURLWithPath:path], host.bounds.size);
            if (poster && sbh_poster_looks_rendered(poster)) break;
            poster = nil;
        }
        if (poster) {
            // Align the document's screen frame to the display centre, keep the
            // authored point size (the composition supplies its own over-scale)
            // and never clip: the layers bleed past the artboard on purpose.
            CALayer *screenLayer = KGTendiesPosterScreenLayer(poster);
            if (screenLayer) {
                CGPoint screenCenter = [screenLayer convertPoint:
                    CGPointMake(CGRectGetMidX(screenLayer.bounds), CGRectGetMidY(screenLayer.bounds))
                    toLayer:poster];
                poster.position = CGPointMake(
                    CGRectGetMidX(host.bounds) + CGRectGetMidX(poster.bounds) - screenCenter.x,
                    CGRectGetMidY(host.bounds) + CGRectGetMidY(poster.bounds) - screenCenter.y);
            } else {
                poster.position = CGPointMake(CGRectGetMidX(host.bounds), CGRectGetMidY(poster.bounds));
            }
            poster.masksToBounds = NO;
            [host.layer insertSublayer:poster atIndex:0];
            g_sbh_poster_layer = poster;
            for (CALayer *part in poster.sublayers) [KGPosterRenderer activatePosterLayer:part];
            CLOG("[wallpaper] applied poster composite (%lu descriptors)",
                 (unsigned long)descriptors.count);
            // Small on-device report so the layer stack can be verified without
            // pulling the multi-megabyte host log.
            {
                NSMutableString *report = [NSMutableString string];
                [report appendFormat:@"canvas=%@\nposter=%@ transform=%@ sublayers=%lu\n",
                    NSStringFromCGSize(host.bounds.size), NSStringFromCGRect(poster.bounds),
                    [NSValue valueWithCATransform3D:poster.transform],
                    (unsigned long)poster.sublayers.count];
                for (CALayer *child in poster.sublayers) sbh_poster_dump_layer(child, 0, report);
                [report appendFormat:@"CAStateController=%@\n",
                    NSClassFromString(@"CAStateController") ? @"yes" : @"no"];
                Class stateControllerClass = NSClassFromString(@"CAStateController");
                if (stateControllerClass) {
                    unsigned int methodCount = 0;
                    Method *methods = class_copyMethodList(stateControllerClass, &methodCount);
                    for (unsigned int i = 0; i < methodCount && i < 40; i++) {
                        [report appendFormat:@"  CAStateController -%s %s\n",
                            sel_getName(method_getName(methods[i])),
                            method_getTypeEncoding(methods[i])];
                    }
                    free(methods);
                }
                for (NSString *className in @[@"CAStateControllerTransition", @"CAStateSetValue",
                                              @"CAStateTransition", @"CAStateTransitionElement",
                                              @"CAState"]) {
                    Class cls = NSClassFromString(className);
                    if (!cls) { [report appendFormat:@"%@ = nil\n", className]; continue; }
                    [report appendFormat:@"%@ methods:\n", className];
                    unsigned int count = 0;
                    Method *methods = class_copyMethodList(cls, &count);
                    for (unsigned int i = 0; i < count && i < 30; i++) {
                        [report appendFormat:@"  -%s %s\n",
                            sel_getName(method_getName(methods[i])),
                            method_getTypeEncoding(methods[i])];
                    }
                    free(methods);
                }
                for (CALayer *part in poster.sublayers) {
                    SEL statesSel = NSSelectorFromString(@"states");
                    id states = [part respondsToSelector:statesSel]
                        ? ((id(*)(id, SEL))objc_msgSend)(part, statesSel) : nil;
                    NSMutableArray *names = [NSMutableArray array];
                    for (id state in states) {
                        SEL nameSel = NSSelectorFromString(@"name");
                        if ([state respondsToSelector:nameSel])
                            [names addObject:((id(*)(id, SEL))objc_msgSend)(state, nameSel) ?: @"?"];
                    }
                    [report appendFormat:@"part=%@ states=%lu %@\n", part.name,
                        (unsigned long)[states count], [names componentsJoinedByString:@","]];
                    SEL transitionsSel = NSSelectorFromString(@"stateTransitions");
                    id transitions = [part respondsToSelector:transitionsSel]
                        ? ((id(*)(id, SEL))objc_msgSend)(part, transitionsSel) : nil;
                    [report appendFormat:@"part=%@ stateTransitions=%@ (%lu)\n", part.name,
                        transitions ? NSStringFromClass([transitions class]) : @"nil",
                        (unsigned long)[transitions count]];
                    SEL elementsSel = NSSelectorFromString(@"elements");
                    id firstState = [states firstObject];
                    id firstTransition = [transitions firstObject];
                    NSUInteger stateElements = (firstState && [firstState respondsToSelector:elementsSel])
                        ? [((id(*)(id, SEL))objc_msgSend)(firstState, elementsSel) count] : 0;
                    NSUInteger transitionElements = (firstTransition && [firstTransition respondsToSelector:elementsSel])
                        ? [((id(*)(id, SEL))objc_msgSend)(firstTransition, elementsSel) count] : 0;
                    [report appendFormat:@"  stateElements=%lu transitionElements=%lu\n",
                        (unsigned long)stateElements, (unsigned long)transitionElements];
                }                [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-poster.txt"]
                         atomically:YES encoding:NSUTF8StringEncoding error:nil];

                // Capture the transition actually running (the poster only animates
                // on state changes, so sample shortly after the startup Unlock).
                CALayer *posterRef = poster;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.6 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    NSMutableString *anim = [NSMutableString string];
                    sbh_poster_dump_animations(posterRef, 0, anim);
                    if (!anim.length) [anim appendString:@"(no active animations)\n"];
                    [anim writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:
                        @"kagura-poster-anim.txt"]
                           atomically:YES encoding:NSUTF8StringEncoding error:nil];
                });

                // Verify the committed state sticks on the layers that are on screen.
                UIView *hostRef = host;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    NSMutableString *out = [NSMutableString string];
                    CALayer *live = g_sbh_poster_layer;
                    [out appendFormat:@"poster=%@ attached=%d hostSublayers=%lu\n",
                        live, live.superlayer != nil,
                        (unsigned long)hostRef.layer.sublayers.count];
                    [out appendFormat:@"hidden=%d position=%@ transform m11=%.2f m22=%.2f m41=%.2f m42=%.2f\n",
                        live.hidden, NSStringFromCGPoint(live.position),
                        live.transform.m11, live.transform.m22,
                        live.transform.m41, live.transform.m42];
                    void (^dump)(CALayer *, int) = NULL;
                    __block void (^dumpRef)(CALayer *, int) = nil;
                    dumpRef = ^(CALayer *layer, int depth) {
                        if (!layer || depth > 5) return;
                        [out appendFormat:@"%@ %@ pos=%@ m11=%.2f m22=%.2f m41=%.2f m42=%.2f hidden=%d\n",
                            [@"" stringByPaddingToLength:(NSUInteger)(depth * 2) withString:@" " startingAtIndex:0],
                            layer.name ?: @"-", NSStringFromCGPoint(layer.position),
                            layer.transform.m11, layer.transform.m22,
                            layer.transform.m41, layer.transform.m42, layer.hidden];
                        for (CALayer *child in layer.sublayers) dumpRef(child, depth + 1);
                    };
                    dumpRef(live, 0);
                    (void)dump;
                    // Render the current state so the visual result can be checked
                    // without a device screenshot service.
                    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
                        initWithSize:hostRef.bounds.size];
                    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                        CGContextRef cg = context.CGContext;
                        CGContextSetFillColorWithColor(cg, UIColor.blackColor.CGColor);
                        CGContextFillRect(cg, CGRectMake(0, 0, hostRef.bounds.size.width, hostRef.bounds.size.height));
                        [live renderInContext:cg];
                    }];
                    [[UIImagePNGRepresentation(image) copy] writeToFile:
                        [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-poster-live.png"]
                        atomically:YES];
                    // Render each part on its own to see which layer holds what.
                    for (NSUInteger index = 0; index < live.sublayers.count; index++) {
                        CALayer *part = live.sublayers[index];
                        BOOL hidden = part.hidden;
                        CGFloat opacity = part.opacity;
                        part.hidden = NO;
                        part.opacity = 1.0f;
                        UIImage *partImage = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                            CGContextRef cg = context.CGContext;
                            CGContextSetFillColorWithColor(cg, UIColor.blackColor.CGColor);
                            CGContextFillRect(cg, CGRectMake(0, 0, hostRef.bounds.size.width, hostRef.bounds.size.height));
                            [part renderInContext:cg];
                        }];
                        part.hidden = hidden;
                        part.opacity = opacity;
                        [[UIImagePNGRepresentation(partImage) copy] writeToFile:
                            [NSTemporaryDirectory() stringByAppendingPathComponent:
                                [NSString stringWithFormat:@"kagura-poster-part%lu.png", (unsigned long)index]]
                            atomically:YES];
                    }
                    [out writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:
                        @"kagura-poster-final.txt"]
                         atomically:YES encoding:NSUTF8StringEncoding error:nil];
                });
            }
            // The home is unlocked: drive the same Unlock state the CoverSheet
            // dismissal uses so the character layers fade out at launch too.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                KGPosterApplyState(@"Unlock");
            });
        } else if (descriptors.count && KGRGetenv("KAGURA_ENABLE_EXPERIMENTAL_POSTER")) {
            NSString *note = [NSString stringWithFormat:
                @"canvas=%@ descriptors=%lu applied=0 (composite missing or guard rejected)\n",
                NSStringFromCGSize(host.bounds.size), (unsigned long)descriptors.count];
            [note writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-poster.txt"]
                   atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:
        @"Documents/Library/KAGURA/Settings/wallpaper.jpg"];
    UIImage *image = [UIImage imageWithContentsOfFile:path];
    if (!image) {
        path = [path stringByDeletingPathExtension];
        path = [path stringByAppendingPathExtension:@"png"];
        image = [UIImage imageWithContentsOfFile:path];
    }
    CALayer *gradient = nil;
    for (CALayer *layer in host.layer.sublayers) {
        if ([layer.name isEqualToString:@"KAGURAGradient"]) { gradient = layer; break; }
    }
    gradient.hidden = image != nil || poster != nil;
    if (!image || poster) return;
    CALayer *wallpaper = [CALayer layer];
    wallpaper.name = @"KAGURAWallpaper";
    wallpaper.contents = (__bridge id)image.CGImage;
    wallpaper.contentsGravity = kCAGravityResizeAspectFill;
    wallpaper.frame = host.bounds;
    wallpaper.masksToBounds = YES;
    [host.layer insertSublayer:wallpaper atIndex:0];
    CLOG("[wallpaper] applied image layer %s", path.UTF8String);
}
// Layered poster (`.tendies`) wallpapers: composite the descriptor's background
// and foreground .ca bundles into one live layer tree. State transitions and the
// floating layer are handled by the caller; this only builds the stack.
static CALayer *KGTendiesPosterCompositeLayer(NSURL *descriptorURL, CGSize canvas) {
    NSDictionary *wallpaper = nil;
    NSURL *wallpaperURL = nil;
    NSString *versionsPath = [descriptorURL.path stringByAppendingPathComponent:@"versions"];
    NSString *version = nil;
    for (NSString *candidate in [NSFileManager.defaultManager contentsOfDirectoryAtPath:versionsPath error:nil]) {
        if (![candidate hasPrefix:@"."]) { version = candidate; break; }
    }
    if (!version.length) return nil;
    NSURL *contentsURL = [[[NSURL fileURLWithPath:versionsPath]
        URLByAppendingPathComponent:version]
        URLByAppendingPathComponent:@"contents"];
    for (NSURL *entry in [NSFileManager.defaultManager contentsOfDirectoryAtURL:contentsURL
          includingPropertiesForKeys:@[NSURLIsDirectoryKey] options:0 error:nil]) {
        if ([entry.pathExtension.lowercaseString isEqualToString:@"wallpaper"]) {
            wallpaperURL = entry;
            break;
        }
    }
    if (!wallpaperURL) return nil;
    wallpaper = [[NSDictionary alloc] initWithContentsOfURL:
        [wallpaperURL URLByAppendingPathComponent:@"Wallpaper.plist"]];
    NSDictionary *variants = wallpaper[@"assets"];
    if (![variants isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *variant = variants[@"lockAndHome"] ?: variants.allValues.firstObject ?: @{};
    NSDictionary *layout = variant[@"default"] ?: variant.allValues.firstObject ?: @{};
    NSString *backgroundName = layout[@"backgroundAnimationFileName"];
    NSString *foregroundName = layout[@"foregroundAnimationFileName"];
    if (![backgroundName length]) return nil;
    CALayer *background = [KGPosterRenderer loadAnimationBundleNamed:backgroundName inContentsURL:wallpaperURL];
    if (!background) return nil;
    CALayer *composite = [CALayer layer];
    composite.name = @"KAGURAPoster";
    composite.bounds = background.bounds;
    composite.backgroundColor = UIColor.blackColor.CGColor;
    [composite addSublayer:background];
    if (foregroundName.length) {
        CALayer *foreground = [KGPosterRenderer loadAnimationBundleNamed:foregroundName inContentsURL:wallpaperURL];
        if (foreground) [composite addSublayer:foreground];
    }
    NSString *floatingName = layout[@"floatingAnimationFileNameKey"];
    if ([floatingName isKindOfClass:NSString.class] && floatingName.length) {
        CALayer *floating = [KGPosterRenderer loadAnimationBundleNamed:floatingName inContentsURL:wallpaperURL];
        if (floating) [composite addSublayer:floating];
    }
    // The authored document (e.g. 414x736 for 414w-736h@3x) already bleeds past
    // its canvas on every side, so it is mapped at 1:1 points, centred
    // horizontally and anchored to the top — not aspect-filled, which used to
    // magnify both the composition and the animation offsets.
    composite.bounds = background.bounds;
    composite.transform = CATransform3DIdentity;
    return composite;
}
static void sbh_reload_wallpaper(void) {
    [[KGGuestHost shared] returnHome];
    UIView *host = g_sbh_homeView.window.rootViewController.view ?: g_sbh_homeView;
    sbh_apply_wallpaper_to_view(host);
    CLOG("[wallpaper] reload requested");
}
static void sbh_reset_wallpaper(void) {
    NSString *directory = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Settings"];
    [[NSFileManager defaultManager] removeItemAtPath:[directory stringByAppendingPathComponent:@"wallpaper.jpg"] error:nil];
    [[NSFileManager defaultManager] removeItemAtPath:[directory stringByAppendingPathComponent:@"wallpaper.png"] error:nil];
    sbh_reload_wallpaper();
    CLOG("[wallpaper] reset to gradient");
}
// Diagnostic only: exercise the native SpringBoardHome placeholder path so we can
// confirm whether an install-progress ring renders on a real icon view. Gated
// behind KAGURA_PLACEHOLDER_PROBE; the normal install flow never uses this.
static id g_sbh_probe_placeholder;
static id g_sbh_probe_icon;
static id g_sbh_probe_icon_view;
static NSTimer *g_sbh_probe_timer;
static NSString *g_sbh_probe_state_path;

static CGFloat sbh_probe_progress(id placeholder) {
    SEL selector = sel_registerName("progress");
    Method method = placeholder ? class_getInstanceMethod(object_getClass(placeholder), selector) : NULL;
    if (!method) return -1;
    const char *types = method_getTypeEncoding(method);
    if (types && types[0] == 'f') return ((float(*)(id,SEL))objc_msgSend)(placeholder, selector);
    if (types && types[0] == 'd') return ((double(*)(id,SEL))objc_msgSend)(placeholder, selector);
    return -1;
}

static void sbh_probe_set_progress(id placeholder, double value) {
    SEL selector = sel_registerName("setProgress:");
    Method method = placeholder ? class_getInstanceMethod(object_getClass(placeholder), selector) : NULL;
    if (!method) return;
    const char *types = method_getTypeEncoding(method);
    // arm64 passes float in s0 and double in d0, so the encoding decides the call.
    if (types && strchr(types, 'f')) ((void(*)(id,SEL,float))objc_msgSend)(placeholder, selector, (float)value);
    else ((void(*)(id,SEL,double))objc_msgSend)(placeholder, selector, value);
}

static id sbh_probe_icon_view_for(id icon) {
    if (!icon) return nil;
    SEL selector = sel_registerName("firstIconViewForIcon:");
    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:selector]) {
        @try { return ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, selector, icon); }
        @catch (NSException *e) { CLOG("[ph-probe] icon view lookup threw %s", e.reason.UTF8String); }
    }
    return nil;
}

static void sbh_probe_dump_view(const char *phase) {
    id view = g_sbh_probe_icon_view;
    NSInteger state = -1;
    if (view && [view respondsToSelector:sel_registerName("progressState")])
        state = ((NSInteger(*)(id,SEL))objc_msgSend)(view, sel_registerName("progressState"));
    BOOL ring = NO;
    CGFloat fraction = -1, displayed = -1;
    NSInteger displayedState = -1;
    Class ringClass = NSClassFromString(@"SBIconProgressView");
    NSMutableArray *stack = [NSMutableArray array];
    if (view) [stack addObject:view];
    while (stack.count) {
        UIView *candidate = stack.lastObject; [stack removeLastObject];
        if (ringClass && [candidate isKindOfClass:ringClass]) {
            ring = YES;
            Method fractionMethod = class_getInstanceMethod(object_getClass(candidate), sel_registerName("displayedFraction"));
            Method stateMethod = class_getInstanceMethod(object_getClass(candidate), sel_registerName("displayedState"));
            if (fractionMethod) fraction = ((CGFloat(*)(id,SEL))objc_msgSend)(candidate, sel_registerName("displayedFraction"));
            if (stateMethod) displayedState = ((NSInteger(*)(id,SEL))objc_msgSend)(candidate, sel_registerName("displayedState"));
            if (fractionMethod) displayed = fraction;
            break;
        }
        [stack addObjectsFromArray:candidate.subviews];
    }
    CLOG("[ph-probe] %s view=%p state=%ld ring=%d progress=%.2f displayed=%.2f displayedState=%ld", phase, view,
         (long)state, (int)ring, sbh_probe_progress(g_sbh_probe_placeholder), displayed, (long)displayedState);
}

static void sbh_home_place_icon_on_first_page(id icon) {
    if (!icon || !g_sbh_rfc) return;
    id folder = sbh_home_object(g_sbh_rfc, "folder") ?: sbh_home_object(g_sbh_model, "rootFolder");
    id lists = nil;
    @try { lists = folder ? ((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("lists")) : nil; }
    @catch (NSException *e) { CLOG("[ph-probe] lists threw %s", e.reason.UTF8String); }
    if (![lists count]) { CLOG("[ph-probe] no root lists"); return; }
    id target = lists[0], source = nil;
    for (id list in lists) {
        id icons = nil;
        @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
        if ([icons containsObject:icon]) { source = list; break; }
    }
    if (source == target) { CLOG("[ph-probe] already on first list"); return; }
    @try {
        if (!source) {
            if ([target respondsToSelector:sel_registerName("addIcon:")])
                ((void(*)(id,SEL,id))objc_msgSend)(target, sel_registerName("addIcon:"), icon);
            CLOG("[ph-probe] added icon to first list (no source)");
        } else {
            if ([target respondsToSelector:sel_registerName("addIcon:")])
                ((void(*)(id,SEL,id))objc_msgSend)(target, sel_registerName("addIcon:"), icon);
            if ([source respondsToSelector:sel_registerName("removeIcon:")])
                ((void(*)(id,SEL,id))objc_msgSend)(source, sel_registerName("removeIcon:"), icon);
            CLOG("[ph-probe] moved icon to first list");
        }
    } @catch (NSException *e) { CLOG("[ph-probe] move threw %s", e.reason.UTF8String); }
    @try {
        if ([g_sbh_rfc respondsToSelector:sel_registerName("setCurrentPageIndex:")])
            ((void(*)(id,SEL,NSUInteger))objc_msgSend)(g_sbh_rfc, sel_registerName("setCurrentPageIndex:"), (NSUInteger)0);
        if ([g_sbh_rfc respondsToSelector:sel_registerName("reloadData")])
            ((void(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("reloadData"));
    } @catch (NSException *e) { CLOG("[ph-probe] reload threw %s", e.reason.UTF8String); }
}

static void sbh_probe_finish(void) {
    [g_sbh_probe_timer invalidate];
    g_sbh_probe_timer = nil;
    id icon = g_sbh_probe_icon;
    if (icon && [g_sbh_model respondsToSelector:sel_registerName("removeApplicationPlaceholder:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("removeApplicationPlaceholder:"), g_sbh_probe_placeholder); }
        @catch (NSException *e) { CLOG("[ph-probe] model removal threw %s", e.reason.UTF8String); }
    if (g_sbh_icon_repository && [g_sbh_icon_repository respondsToSelector:sel_registerName("removeApplicationIconForApplicationPlaceholder:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, sel_registerName("removeApplicationIconForApplicationPlaceholder:"), g_sbh_probe_placeholder); }
        @catch (NSException *e) { CLOG("[ph-probe] repo removal threw %s", e.reason.UTF8String); }
    sbh_probe_dump_view("before-cleanup");
    g_sbh_probe_placeholder = nil;
    g_sbh_probe_icon = nil;
    g_sbh_probe_icon_view = nil;
    if (g_sbh_probe_state_path) {
        // The probe never saved while this was nil, so the user layout is untouched.
        g_sbh_icon_state_path = g_sbh_probe_state_path;
        g_sbh_probe_state_path = nil;
    }
    CLOG("[ph-probe] cleanup done (layout was not saved)");
}

static void sbh_run_placeholder_probe(void) {
    Class fake = NSClassFromString(@"SBHFakeApplicationPlaceholder");
    CLOG("[ph-probe] class=%p repo=%p model=%p manager=%p rfc=%p", fake,
         g_sbh_icon_repository, g_sbh_model, g_sbh_icon_manager, g_sbh_rfc);
    if (!fake || !g_sbh_icon_repository || !g_sbh_model) return;
    id placeholder = [[fake alloc] init];
    SEL setIdentifier = sel_registerName("setApplicationBundleIdentifier:");
    SEL setDisplayName = sel_registerName("setApplicationDisplayName:");
    SEL setProgress = sel_registerName("setProgress:");
    CLOG("[ph-probe] responds identifier=%d name=%d progress=%d",
         [placeholder respondsToSelector:setIdentifier], [placeholder respondsToSelector:setDisplayName],
         [placeholder respondsToSelector:setProgress]);
    Method progressMethod = class_getInstanceMethod(object_getClass(placeholder), sel_registerName("progress"));
    Method setProgressMethod = class_getInstanceMethod(object_getClass(placeholder), sel_registerName("setProgress:"));
    CLOG("[ph-probe] progress types=%s set=%s",
         progressMethod ? method_getTypeEncoding(progressMethod) : "-",
         setProgressMethod ? method_getTypeEncoding(setProgressMethod) : "-");
    if (![placeholder respondsToSelector:setIdentifier] || ![placeholder respondsToSelector:setProgress]) return;
    ((void(*)(id,SEL,id))objc_msgSend)(placeholder, setIdentifier, @"jp.amania.kagura.installprobe");
    if ([placeholder respondsToSelector:setDisplayName])
        ((void(*)(id,SEL,id))objc_msgSend)(placeholder, setDisplayName, @"Installing");
    sbh_probe_set_progress(placeholder, 0.05);
    g_sbh_probe_placeholder = placeholder;

    // A diagnostic icon must never reach the saved home layout.
    g_sbh_probe_state_path = g_sbh_icon_state_path;
    g_sbh_icon_state_path = nil;
    SEL disable = sel_registerName("disableIconStateAutosaveForReason:");
    if ([g_sbh_model respondsToSelector:disable])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, disable, @"placeholder-probe"); }
        @catch (NSException *e) { CLOG("[ph-probe] autosave disable threw %s", e.reason.UTF8String); }

    id icon = nil;
    SEL repoAdd = sel_registerName("addApplicationIconForApplicationPlaceholder:");
    if ([g_sbh_icon_repository respondsToSelector:repoAdd]) {
        @try { icon = ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, repoAdd, placeholder); }
        @catch (NSException *e) { CLOG("[ph-probe] repo add threw %s", e.reason.UTF8String); }
    }
    CLOG("[ph-probe] repository icon=%p (%s)", icon, icon ? class_getName([icon class]) : "-");
    if (!icon) {
        SEL modelAdd = sel_registerName("addApplicationPlaceholder:");
        if ([g_sbh_model respondsToSelector:modelAdd])
            @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, modelAdd, placeholder); }
            @catch (NSException *e) { CLOG("[ph-probe] model placeholder threw %s", e.reason.UTF8String); }
        SEL iconFor = sel_registerName("applicationIconForBundleIdentifier:");
        if ([g_sbh_icon_repository respondsToSelector:iconFor])
            @try { icon = ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, iconFor, @"jp.amania.kagura.installprobe"); }
            @catch (NSException *e) { CLOG("[ph-probe] icon lookup threw %s", e.reason.UTF8String); }
        CLOG("[ph-probe] model icon=%p", icon);
    }
    if (!icon) { CLOG("[ph-probe] no icon; abort"); sbh_probe_finish(); return; }
    g_sbh_probe_icon = icon;
    if ([g_sbh_model respondsToSelector:sel_registerName("addIcon:")]) {
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("addIcon:"), icon); }
        @catch (NSException *e) { CLOG("[ph-probe] model addIcon threw %s", e.reason.UTF8String); }
    }
    sbh_home_place_icon_on_first_page(icon);

    __block double fraction = 0.05;
    __block unsigned tick = 0;
    g_sbh_probe_timer = [NSTimer timerWithTimeInterval:0.4 repeats:YES block:^(NSTimer *timer) {
        fraction += 0.05;
        if (fraction > 0.98) fraction = 0.05;   // loop so the ring stays visible
        sbh_probe_set_progress(g_sbh_probe_placeholder, fraction);
        tick++;
        id view = sbh_probe_icon_view_for(g_sbh_probe_icon);
        if (view && view != g_sbh_probe_icon_view) {
            g_sbh_probe_icon_view = view;
            if ([view respondsToSelector:sel_registerName("setAllowsProgressState:")])
                @try { ((void(*)(id,SEL,BOOL))objc_msgSend)(view, sel_registerName("setAllowsProgressState:"), YES); }
                @catch (NSException *e) { CLOG("[ph-probe] allows progress threw %s", e.reason.UTF8String); }
            sbh_probe_dump_view("appeared");
        }
        if (tick % 5 == 0) sbh_probe_dump_view("tick");
    }];
    [NSRunLoop.mainRunLoop addTimer:g_sbh_probe_timer forMode:NSRunLoopCommonModes];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sbh_probe_dump_view("settled");
    });
    // Leave it visible for inspection, then remove without saving.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sbh_probe_finish();
    });
}

// --- Native install progress for real IPA installs -------------------------
// The ring is SpringBoardHome's own SBIconProgressView attached to a
// fake application placeholder, so the home keeps native layout and gestures.
static id g_sbh_install_placeholder;
static id g_sbh_install_icon;
static id g_sbh_install_icon_view;
static NSTimer *g_sbh_install_creep;
static double g_sbh_install_shown;
static double g_sbh_install_target;
static NSString *g_sbh_install_saved_state_path;
static CFTimeInterval g_sbh_install_began;
static BOOL g_sbh_install_running;
static const NSTimeInterval kSBHInstallMinimumVisible = 1.4;

static void sbh_install_creep_tick(NSTimer *timer) {
    if (!g_sbh_install_placeholder) return;
    double target = g_sbh_install_target;
    double next = g_sbh_install_shown + (target - g_sbh_install_shown) * 0.2;
    if (next > target) next = target;
    if (next - g_sbh_install_shown < 0.002) return;
    g_sbh_install_shown = next;
    sbh_probe_set_progress(g_sbh_install_placeholder, next);
}

static void sbh_install_attach_view(void) {
    if (!g_sbh_install_icon) return;
    id view = sbh_probe_icon_view_for(g_sbh_install_icon);
    if (!view) return;
    g_sbh_install_icon_view = view;
    if ([view respondsToSelector:sel_registerName("setAllowsProgressState:")])
        @try { ((void(*)(id,SEL,BOOL))objc_msgSend)(view, sel_registerName("setAllowsProgressState:"), YES); }
        @catch (NSException *e) { CLOG("[ipa-progress] allows progress threw %s", e.reason.UTF8String); }
    CLOG("[ipa-progress] icon view attached=%p", view);
}

static BOOL sbh_install_ui_begin(NSString *displayName) {
    if (g_sbh_install_placeholder) return YES;
    Class fake = NSClassFromString(@"SBHFakeApplicationPlaceholder");
    if (!fake || !g_sbh_model || !g_sbh_icon_repository || !g_sbh_rfc) {
        CLOG("[ipa-progress] native home unavailable; no icon progress");
        return NO;
    }
    id placeholder = [[fake alloc] init];
    SEL setIdentifier = sel_registerName("setApplicationBundleIdentifier:");
    if (![placeholder respondsToSelector:setIdentifier]) return NO;
    ((void(*)(id,SEL,id))objc_msgSend)(placeholder, setIdentifier, @"jp.amania.kagura.installing");
    SEL setDisplayName = sel_registerName("setApplicationDisplayName:");
    if ([placeholder respondsToSelector:setDisplayName])
        ((void(*)(id,SEL,id))objc_msgSend)(placeholder, setDisplayName, displayName.length ? displayName : @"Installing");
    sbh_probe_set_progress(placeholder, 0.02);
    g_sbh_install_placeholder = placeholder;
    g_sbh_install_shown = 0.02;
    g_sbh_install_target = 0.06;
    g_sbh_install_began = CACurrentMediaTime();

    // The placeholder must never reach the saved home layout. Existing icons are
    // not saved during install either; the final layout is written on completion.
    g_sbh_install_saved_state_path = g_sbh_icon_state_path;
    g_sbh_icon_state_path = nil;
    if ([g_sbh_model respondsToSelector:sel_registerName("disableIconStateAutosaveForReason:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("disableIconStateAutosaveForReason:"), @"ipa-install"); }
        @catch (NSException *e) { CLOG("[ipa-progress] autosave disable threw %s", e.reason.UTF8String); }

    id icon = nil;
    SEL repoAdd = sel_registerName("addApplicationIconForApplicationPlaceholder:");
    if ([g_sbh_icon_repository respondsToSelector:repoAdd])
        @try { icon = ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, repoAdd, placeholder); }
        @catch (NSException *e) { CLOG("[ipa-progress] repository add threw %s", e.reason.UTF8String); }
    if (!icon) {
        CLOG("[ipa-progress] no placeholder icon");
        if (g_sbh_install_saved_state_path) {
            g_sbh_icon_state_path = g_sbh_install_saved_state_path;
            g_sbh_install_saved_state_path = nil;
        }
        g_sbh_install_placeholder = nil;
        return NO;
    }
    g_sbh_install_icon = icon;
    if ([g_sbh_model respondsToSelector:sel_registerName("addIcon:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("addIcon:"), icon); }
        @catch (NSException *e) { CLOG("[ipa-progress] model add threw %s", e.reason.UTF8String); }
    sbh_home_place_icon_on_first_page(icon);

    g_sbh_install_creep = [NSTimer timerWithTimeInterval:0.12 repeats:YES block:^(NSTimer *timer) {
        sbh_install_creep_tick(timer);
        if (!g_sbh_install_icon_view) sbh_install_attach_view();
    }];
    [NSRunLoop.mainRunLoop addTimer:g_sbh_install_creep forMode:NSRunLoopCommonModes];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        sbh_install_attach_view();
    });
    CLOG("[ipa-progress] begin name=%s", (displayName ?: @"Installing").UTF8String);
    return YES;
}

static void sbh_install_ui_progress(double target) {
    if (!g_sbh_install_placeholder) return;
    if (target > g_sbh_install_target) g_sbh_install_target = target > 0.99 ? 0.99 : target;
}

static BOOL sbh_home_icon_is_placed(id icon) {
    if (!icon) return NO;
    id lists = sbh_home_object(sbh_root_folder_for_home(), "lists");
    for (id list in lists) {
        id icons = sbh_home_object(list, "icons");
        if ([icons containsObject:icon]) return YES;
    }
    return NO;
}

static BOOL sbh_home_install_app_icon(NSString *bundleID) {
    if (!bundleID.length || !g_sbh_icon_repository || !g_sbh_model) return NO;
    // Rebuild the launch catalog even when the old icon stays in place: an
    // update may change the bundle's executable or display metadata.
    sbh_unmark_bundle_uninstalled(bundleID);
    sbh_build_local_apps();
    SEL iconFor = sel_registerName("applicationIconForBundleIdentifier:");
    id existing = nil;
    if ([g_sbh_icon_repository respondsToSelector:iconFor])
        @try { existing = ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, iconFor, bundleID); }
        @catch (NSException *e) { CLOG("[ipa-progress] icon lookup threw %s", e.reason.UTF8String); }
    if (existing && sbh_home_icon_is_placed(existing)) {
        CLOG("[ipa-progress] icon already present for %s", bundleID.UTF8String);
        if ([g_sbh_rfc respondsToSelector:sel_registerName("reloadData")])
            @try { ((void(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("reloadData")); } @catch (NSException *e) {}
        return YES;
    }
    if (existing) {
        // A reinstall can hand back a cached icon that is not on any page yet.
        sbh_home_place_icon_on_first_page(existing);
        CLOG("[ipa-progress] placed cached icon for %s", bundleID.UTF8String);
        return sbh_home_icon_is_placed(existing);
    }
    id app = nil;
    SEL bundleSel = sel_registerName("bundleIdentifier");
    for (id candidate in g_sbh_local_apps) {
        if (![candidate respondsToSelector:bundleSel]) continue;
        NSString *identifier = ((id(*)(id,SEL))objc_msgSend)(candidate, bundleSel);
        if ([identifier isEqual:bundleID]) { app = candidate; break; }
    }
    if (!app) { CLOG("[ipa-progress] app not in catalog %s", bundleID.UTF8String); return NO; }
    SEL addApp = sel_registerName("addApplicationIconForApplication:");
    id icon = nil;
    if ([g_sbh_icon_repository respondsToSelector:addApp])
        @try { icon = ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, addApp, app); }
        @catch (NSException *e) { CLOG("[ipa-progress] repository app add threw %s", e.reason.UTF8String); }
    if (!icon) return NO;
    if ([g_sbh_model respondsToSelector:sel_registerName("addIcon:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("addIcon:"), icon); }
        @catch (NSException *e) { CLOG("[ipa-progress] model add threw %s", e.reason.UTF8String); }
    sbh_home_place_icon_on_first_page(icon);
    CLOG("[ipa-progress] placed %s on the first page", bundleID.UTF8String);
    return YES;
}

// Native removal APIs do not always prune the live folder lists, which left the
// install placeholder on the first page. Remove the icon from every list as well.
static void sbh_home_forget_icon(id icon, const char *tag) {
    if (!icon) return;
    id root = sbh_root_folder_for_home();
    id lists = sbh_home_object(root, "lists");
    NSUInteger removedFromLists = 0;
    for (id list in lists) {
        id icons = sbh_home_object(list, "icons");
        if (![icons containsObject:icon]) continue;
        if ([list respondsToSelector:sel_registerName("removeIcon:")])
            @try { ((void(*)(id,SEL,id))objc_msgSend)(list, sel_registerName("removeIcon:"), icon); removedFromLists++; }
            @catch (NSException *e) { CLOG("[ipa-progress] %s list removal threw %s", tag, e.reason.UTF8String); }
    }
    if ([g_sbh_model respondsToSelector:sel_registerName("removeIcon:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("removeIcon:"), icon); }
        @catch (NSException *e) { CLOG("[ipa-progress] %s model removal threw %s", tag, e.reason.UTF8String); }
    CLOG("[ipa-progress] %s removed from %lu lists", tag, (unsigned long)removedFromLists);
}

static BOOL sbh_install_ui_finish_now(NSString *bundleID) {
    g_sbh_install_running = NO;
    [g_sbh_install_creep invalidate];
    g_sbh_install_creep = nil;
    if (g_sbh_install_icon) {
        if ([g_sbh_model respondsToSelector:sel_registerName("removeApplicationPlaceholder:")])
            @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_model, sel_registerName("removeApplicationPlaceholder:"), g_sbh_install_placeholder); }
            @catch (NSException *e) { CLOG("[ipa-progress] model removal threw %s", e.reason.UTF8String); }
        if ([g_sbh_icon_repository respondsToSelector:sel_registerName("removeApplicationIconForApplicationPlaceholder:")])
            @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_repository, sel_registerName("removeApplicationIconForApplicationPlaceholder:"), g_sbh_install_placeholder); }
            @catch (NSException *e) { CLOG("[ipa-progress] repo removal threw %s", e.reason.UTF8String); }
        sbh_home_forget_icon(g_sbh_install_icon, "placeholder");
    }
    g_sbh_install_placeholder = nil;
    g_sbh_install_icon = nil;
    g_sbh_install_icon_view = nil;
    if (g_sbh_install_saved_state_path) {
        g_sbh_icon_state_path = g_sbh_install_saved_state_path;
        g_sbh_install_saved_state_path = nil;
    }
    BOOL placed = bundleID.length ? sbh_home_install_app_icon(bundleID) : NO;
    if (placed) {
        if ([g_sbh_rfc respondsToSelector:sel_registerName("reloadData")])
            @try { ((void(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("reloadData")); } @catch (NSException *e) {}
        sbh_save_home_state();
    }
    CLOG("[ipa-progress] finish bundle=%s placed=%d elapsed=%.2f", bundleID.UTF8String ?: "-", (int)placed,
         CACurrentMediaTime() - g_sbh_install_began);
    return placed;
}

// A small IPA can install in milliseconds; keep the native ring on screen long
// enough to be seen, then swap the placeholder for the real icon.
static void sbh_install_ui_finish(NSString *bundleID, void (^done)(BOOL placed)) {
    NSTimeInterval remaining = kSBHInstallMinimumVisible - (CACurrentMediaTime() - g_sbh_install_began);
    if (g_sbh_install_placeholder && remaining > 0) {
        sbh_install_ui_progress(0.97);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(remaining * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            BOOL placed = sbh_install_ui_finish_now(bundleID);
            if (done) done(placed);
        });
        return;
    }
    BOOL placed = sbh_install_ui_finish_now(bundleID);
    if (done) done(placed);
}

static void sbh_soft_respring(void) {
    CLOG("[respring] home reload requested");
    [[KGGuestHost shared] returnHome];
    sbh_save_home_state();
    @try {
        if ([g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
            ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), NO);
        if ([g_sbh_icon_manager respondsToSelector:sel_registerName("reloadData")])
            ((void(*)(id,SEL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("reloadData"));
        if ([g_sbh_rfc respondsToSelector:sel_registerName("reloadData")])
            ((void(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("reloadData"));
        if (g_sbh_root_folder_view) {
            [g_sbh_root_folder_view setNeedsLayout];
            [g_sbh_root_folder_view layoutIfNeeded];
        }
        sbh_refresh_native_library(g_sbh_model);
    } @catch (NSException *e) { CLOG("[respring] threw %s", e.reason.UTF8String); }
}
static void sbh_present_bootloader_mode(void) {
    [[KGGuestHost shared] returnHome];
    UIViewController *presenter = g_sbh_homeView.window.rootViewController;
    if (!presenter || presenter.presentedViewController) return;
    KGBootloaderController *boot = [[KGBootloaderController alloc] initWithContinue:^{
        [presenter dismissViewControllerAnimated:YES completion:nil];
    }];
    [boot presentMenu];
    boot.modalPresentationStyle = UIModalPresentationFullScreen;
    [presenter presentViewController:boot animated:YES completion:nil];
    CLOG("[settings] bootloader menu presented");
}
static BOOL g_sbh_importing_ipa;
static BOOL g_sbh_home_ready_for_import;
static BOOL g_sbh_remote_confirmation;
static NSString *g_sbh_import_directory;
static BOOL sbh_install_ui_busy(void) { return g_sbh_remote_confirmation || g_sbh_importing_ipa || g_sbh_install_running || g_sbh_install_placeholder != nil; }

static void sbh_install_local_ipa(NSString *path) {
    if (!path.length) { KGIPAAlert(@"Install IPA", @"No IPA path was supplied."); return; }
    NSString *standard = [path.stringByStandardizingPath stringByResolvingSymlinksInPath];
    CLOG("[ipa] local install path=%s exists=%d", standard.UTF8String, (int)[NSFileManager.defaultManager fileExistsAtPath:standard]);
    if (![standard.pathExtension.lowercaseString isEqualToString:@"ipa"] ||
        ![NSFileManager.defaultManager fileExistsAtPath:standard]) {
        KGIPAAlert(@"Install IPA", @"The selected IPA could not be found.");
        return;
    }
    if (sbh_install_ui_busy()) {
        KGIPAAlert(@"Install IPA", @"Another installation is already running.");
        return;
    }
    g_sbh_install_running = YES;
    [[KGGuestHost shared] returnHome];
    if (!sbh_install_ui_begin(standard.lastPathComponent))
        KGIPAAlert(@"Install IPA", @"Installing…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        NSString *installedBundle = nil;
        BOOL ok = [KGIPAInstaller installIPAAtURL:[NSURL fileURLWithPath:standard]
            progress:^(double fraction) {
                double target = 0.05 + fraction * 0.93;
                dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_progress(target); });
            } installedBundleIdentifier:&installedBundle error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            sbh_install_ui_finish(ok ? installedBundle : nil, ^(BOOL placed) {
                g_sbh_install_running = NO;
                if (g_sbh_import_directory &&
                    [standard.stringByDeletingLastPathComponent isEqualToString:
                        g_sbh_import_directory.stringByStandardizingPath.stringByResolvingSymlinksInPath]) {
                    [NSFileManager.defaultManager removeItemAtPath:g_sbh_import_directory error:nil];
                    g_sbh_import_directory = nil;
                }
                if (!ok) {
                    KGIPAAlert(@"Install Failed", error.localizedDescription ?: @"Unknown error");
                } else if (!placed) {
                    KGIPAAlert(@"IPA Installed", @"Restart KAGURA to show the new app icon.");
                }
            });
        });
    });
}

static void sbh_run_dpkg_configure(void) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-dpkg-configure.out"];
        int fd = open(outPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (fd < 0) { CLOG("[dpkg-configure] open failed errno=%d", errno); return; }
        char *argv[] = { (char *)"/var/jb/usr/bin/dpkg", (char *)"--configure", (char *)"-a", NULL };
        char *envp[] = {
            (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin",
            (char *)"HOME=/var/jb/var/mobile",
            (char *)"DEBIAN_FRONTEND=noninteractive",
            NULL
        };
        int status = KGExecBridgeRunCaptured("/var/jb/usr/bin/dpkg", argv, envp, fd, fd);
        close(fd);
        NSString *text = [NSString stringWithContentsOfFile:outPath encoding:NSUTF8StringEncoding error:nil] ?: @"";
        CLOG("[dpkg-configure] status=%d output=%s", status,
             text.length > 2000 ? [[text substringToIndex:2000] UTF8String] : text.UTF8String);
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *message = status == 0 ? @"dpkg --configure -a completed." : [NSString stringWithFormat:@"dpkg --configure -a exited with status %d.\n%@", status, text];
            KGIPAAlert(@"DPKG", message);
        });
    });
}
static void sbh_reset_tweak_safety(void) {
    NSString *home = NSHomeDirectory();
    NSString *dir = [home stringByAppendingPathComponent:@"Documents/tweaks"];
    [[NSFileManager defaultManager] removeItemAtPath:[dir stringByAppendingPathComponent:@".kagura_disabled"] error:nil];
    [[NSFileManager defaultManager] removeItemAtPath:[dir stringByAppendingPathComponent:@".kagura_pending"] error:nil];
    CLOG("[tw] safety state reset");
    KGIPAAlert(@"Tweak Safe Mode", @"Disabled tweaks were re-enabled. Respring to load them.");
}
// File-provider URLs are borrowed. Coordinate a private copy while their security
// scope is open; never pass the original file to the installer or delete it.
static void KGInstallSharedIPAWhenReady(NSString *path, NSUInteger remaining) {
    if (g_sbh_home_ready_for_import && g_sbh_model && g_sbh_rfc) {
        g_sbh_importing_ipa = NO;
        sbh_install_local_ipa(path);
        return;
    }
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        id delegate = scene.delegate;
        SEL start = sel_registerName("startHomeInScene:");
        if ([delegate respondsToSelector:start]) {
            ((void(*)(id,SEL,id))objc_msgSend)(delegate, start, scene);
            break;
        }
    }
    if (!remaining) {
        [NSFileManager.defaultManager removeItemAtPath:g_sbh_import_directory error:nil];
        g_sbh_import_directory = nil;
        g_sbh_importing_ipa = NO;
        KGIPAAlert(@"Install Failed", @"The home screen could not be started. Open KAGURA and try sharing the IPA again.");
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 4), dispatch_get_main_queue(), ^{
        KGInstallSharedIPAWhenReady(path, remaining - 1);
    });
}

static void KGURLRouterAlert(NSString *title, NSString *message);

static BOOL KGHandleSharedIPA(NSURL *url) {
    NSString *extension = url.pathExtension.lowercaseString;
    if ([extension isEqualToString:@"tendies"]) {
        if (sbh_install_ui_busy()) return YES;
        g_sbh_importing_ipa = YES;
        // Shared files are security-scoped: stage a copy exactly like the IPA
        // flow before handing the path to the importer.
        NSString *directory = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"kagura-shared-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        NSString *destination = [directory stringByAppendingPathComponent:url.lastPathComponent];
        BOOL scoped = [url startAccessingSecurityScopedResource];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSFileManager *fm = NSFileManager.defaultManager;
            __block NSError *copyError = nil;
            NSError *coordinationError = nil;
            __block BOOL copied = NO;
            @try {
                if ([fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&copyError]) {
                    NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
                    [coordinator coordinateReadingItemAtURL:url options:0 error:&coordinationError byAccessor:^(NSURL *readURL) {
                        copied = [fm copyItemAtURL:readURL toURL:[NSURL fileURLWithPath:destination] error:&copyError];
                    }];
                }
            } @finally {
                if (scoped) [url stopAccessingSecurityScopedResource];
            }
            if (!copied) {
                [fm removeItemAtPath:directory error:nil];
                dispatch_async(dispatch_get_main_queue(), ^{
                    g_sbh_importing_ipa = NO;
                    KGURLRouterAlert(@"壁紙の読み込みに失敗",
                        (copyError ?: coordinationError).localizedDescription ?: @"ファイルを読み取れませんでした。");
                });
                return;
            }
            [KGTendiesImporter importTendiesAtURL:[NSURL fileURLWithPath:destination]
                                       completion:^(NSString *summary, NSString *error) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    g_sbh_importing_ipa = NO;
                    [fm removeItemAtPath:directory error:nil];
                    if (error) {
                        KGURLRouterAlert(@"壁紙の読み込みに失敗", error);
                        return;
                    }
                    KGURLRouterAlert(@"ポスターを読み込みました",
                        [NSString stringWithFormat:@"%@\n\n壁紙としての表示はまだ対応していません。", summary]);
                });
            }];
        });
        return YES;
    }
    if (!url.isFileURL || ![extension isEqualToString:@"ipa"]) return NO;
    if (sbh_install_ui_busy()) {
        KGIPAAlert(@"Install IPA", @"Another installation is already running.");
        return YES;
    }
    g_sbh_importing_ipa = YES;
    NSString *directory = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"kagura-shared-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    g_sbh_import_directory = directory;
    NSString *destination = [directory stringByAppendingPathComponent:url.lastPathComponent];
    // Start access before returning to UIKit, including for cold-launch delivery.
    BOOL scoped = [url startAccessingSecurityScopedResource];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = NSFileManager.defaultManager;
        __block NSError *copyError = nil;
        NSError *coordinationError = nil;
        __block BOOL copied = NO;
        @try {
            if ([fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&copyError]) {
                NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
                [coordinator coordinateReadingItemAtURL:url options:0 error:&coordinationError byAccessor:^(NSURL *readURL) {
                    NSNumber *regular = nil, *size = nil;
                    if (![readURL getResourceValue:&regular forKey:NSURLIsRegularFileKey error:&copyError] || !regular.boolValue) return;
                    if (![readURL getResourceValue:&size forKey:NSURLFileSizeKey error:&copyError] || size.unsignedLongLongValue > 1024ULL * 1024 * 1024) return;
                    copied = [fm copyItemAtURL:readURL toURL:[NSURL fileURLWithPath:destination] error:&copyError];
                }];
            }
        } @finally {
            if (scoped) [url stopAccessingSecurityScopedResource];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!copied) {
                [fm removeItemAtPath:directory error:nil];
                g_sbh_import_directory = nil;
                g_sbh_importing_ipa = NO;
                KGIPAAlert(@"Install Failed", (copyError ?: coordinationError).localizedDescription ?: @"Select a readable IPA file smaller than 1 GB.");
                return;
            }
            CLOG("[ipa-share] copied IPA; waiting for native home");
            KGInstallSharedIPAWhenReady(destination, 240);
        });
    });
    return YES;
}

static BOOL KGValidRemoteIPAURL(NSURL *url) {
    NSURLComponents *parts = url ? [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO] : nil;
    return [parts.scheme.lowercaseString isEqualToString:@"https"] && parts.host.length > 0 &&
        !parts.user.length && !parts.password.length && !parts.fragment.length;
}

@interface KGIPADownloadDelegate : NSObject <NSURLSessionTaskDelegate>
@end
@implementation KGIPADownloadDelegate
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest *))completionHandler {
    completionHandler(KGValidRemoteIPAURL(request.URL) ? request : nil);
}
@end

static void KGStartRemoteIPADownload(NSURL *ipaURL);

@interface KGIPAConfirmationController : UIViewController <UIAdaptivePresentationControllerDelegate>
@property (nonatomic, strong) NSURL *downloadURL;
@property (nonatomic, copy) NSString *sourceName;
@property (nonatomic, copy) void (^onInstall)(void);
@property (nonatomic, copy) void (^onCancel)(void);
@end

@implementation KGIPAConfirmationController {
    BOOL _didFinish;
}
- (UIVisualEffectView *)glassCardWithRadius:(CGFloat)radius {
    UIVisualEffectView *card = [[UIVisualEffectView alloc] initWithEffect:
        [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterialDark]];
    card.layer.cornerRadius = radius;
    card.clipsToBounds = YES;
    return card;
}
- (void)addGlassContent:(UIView *)content toCard:(UIVisualEffectView *)card {
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [card.contentView addSubview:content];
    [NSLayoutConstraint activateConstraints:@[
        [content.leadingAnchor constraintEqualToAnchor:card.contentView.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:card.contentView.trailingAnchor],
        [content.topAnchor constraintEqualToAnchor:card.contentView.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:card.contentView.bottomAnchor],
    ]];
}
- (void)loadView {
    self.view = [UIView new];
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    self.view.backgroundColor = UIColor.clearColor;
    UIScrollView *scroll = [UIScrollView new];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];
    UIStackView *header = [UIStackView new];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.alignment = UIStackViewAlignmentCenter;
    UILabel *title = [UILabel new];
    title.text = @"Install IPA";
    title.font = [UIFont preferredFontForTextStyle:UIFontTextStyleTitle2];
    title.adjustsFontForContentSizeCategory = YES;
    title.numberOfLines = 0;
    title.accessibilityTraits |= UIAccessibilityTraitHeader;
    [header addArrangedSubview:title];
    UIButton *close = [UIButton buttonWithType:UIButtonTypeSystem];
    [close setImage:[UIImage systemImageNamed:@"xmark.circle.fill"] forState:UIControlStateNormal];
    close.tintColor = UIColor.secondaryLabelColor;
    close.accessibilityLabel = @"Cancel";
    [close.widthAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
    [close.heightAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
    [close addTarget:self action:@selector(cancelTapped) forControlEvents:UIControlEventTouchUpInside];
    [header addArrangedSubview:close];
    [stack addArrangedSubview:header];
    NSString *filename = self.downloadURL.lastPathComponent.length ? self.downloadURL.lastPathComponent : @"IPA Package";
    UIStackView *package = [UIStackView new];
    package.axis = UILayoutConstraintAxisHorizontal;
    package.alignment = UIStackViewAlignmentCenter;
    package.spacing = 16;
    package.layoutMargins = UIEdgeInsetsMake(14, 16, 14, 16);
    package.layoutMarginsRelativeArrangement = YES;
    UIVisualEffectView *packageCard = [self glassCardWithRadius:20];
    [self addGlassContent:package toCard:packageCard];
    UIImageView *icon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"doc.zipper"]];
    icon.tintColor = UIColor.systemBlueColor;
    icon.contentMode = UIViewContentModeScaleAspectFit;
    icon.isAccessibilityElement = NO;
    [icon.widthAnchor constraintEqualToConstant:42].active = YES;
    [icon.heightAnchor constraintEqualToConstant:52].active = YES;
    [package addArrangedSubview:icon];
    UIStackView *packageText = [UIStackView new];
    packageText.axis = UILayoutConstraintAxisVertical;
    packageText.spacing = 4;
    UILabel *name = [UILabel new];
    name.text = filename;
    name.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    name.adjustsFontForContentSizeCategory = YES;
    name.numberOfLines = 0;
    [packageText addArrangedSubview:name];
    UILabel *kind = [UILabel new];
    kind.text = @"IPA Package";
    kind.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    kind.textColor = UIColor.secondaryLabelColor;
    kind.adjustsFontForContentSizeCategory = YES;
    [packageText addArrangedSubview:kind];
    [package addArrangedSubview:packageText];
    [stack addArrangedSubview:packageCard];
    UIVisualEffectView *detailsCard = [self glassCardWithRadius:20];
    UIStackView *details = [UIStackView new];
    details.axis = UILayoutConstraintAxisVertical;
    [self addGlassContent:details toCard:detailsCard];
    NSArray *rows = @[@[@"Source", self.sourceName ?: @"Unknown", @"link"],
                      @[@"File name", filename, @"doc"]];
    for (NSArray<NSString *> *row in rows) {
        if (details.arrangedSubviews.count) {
            UIView *separator = [UIView new];
            separator.backgroundColor = [UIColor colorWithWhite:1 alpha:0.12];
            [separator.heightAnchor constraintEqualToConstant:0.5].active = YES;
            [details addArrangedSubview:separator];
        }
        UIStackView *line = [UIStackView new];
        line.axis = UILayoutConstraintAxisHorizontal;
        line.alignment = UIStackViewAlignmentCenter;
        line.spacing = 12;
        line.layoutMargins = UIEdgeInsetsMake(12, 14, 12, 14);
        line.layoutMarginsRelativeArrangement = YES;
        UIImageView *symbol = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:row[2]]];
        symbol.tintColor = UIColor.secondaryLabelColor;
        symbol.contentMode = UIViewContentModeScaleAspectFit;
        symbol.isAccessibilityElement = NO;
        [symbol.widthAnchor constraintEqualToConstant:22].active = YES;
        [line addArrangedSubview:symbol];
        UILabel *key = [UILabel new];
        key.text = row[0]; key.textColor = UIColor.secondaryLabelColor;
        key.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
        key.adjustsFontForContentSizeCategory = YES;
        key.numberOfLines = 0;
        [line addArrangedSubview:key];
        UILabel *value = [UILabel new];
        value.text = row[1]; value.textAlignment = NSTextAlignmentRight;
        value.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
        value.adjustsFontForContentSizeCategory = YES;
        value.numberOfLines = 0;
        [line addArrangedSubview:value];
        [details addArrangedSubview:line];
    }
    [stack addArrangedSubview:detailsCard];
    UIButton *install = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *config = [UIButtonConfiguration filledButtonConfiguration];
    config.title = @"Install IPA";
    config.image = [UIImage systemImageNamed:@"square.and.arrow.down"];
    config.imagePadding = 8;
    config.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    install.configuration = config;
    [install.heightAnchor constraintGreaterThanOrEqualToConstant:48].active = YES;
    [install addTarget:self action:@selector(installTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:install];
    UIButton *cancel = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *cancelConfig = [UIButtonConfiguration tintedButtonConfiguration];
    cancelConfig.title = @"Cancel";
    cancelConfig.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    cancel.configuration = cancelConfig;
    [cancel.heightAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
    [cancel addTarget:self action:@selector(cancelTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:cancel];
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-24],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:24],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-16],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-48],
    ]];
}
- (void)installTapped {
    if (_didFinish) return;
    _didFinish = YES;
    void (^action)(void) = self.onInstall;
    self.onInstall = nil; self.onCancel = nil;
    [self dismissViewControllerAnimated:YES completion:action];
}
- (void)cancelTapped {
    if (_didFinish) return;
    _didFinish = YES;
    void (^action)(void) = self.onCancel;
    self.onInstall = nil; self.onCancel = nil;
    [self dismissViewControllerAnimated:YES completion:action];
}
- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
    if (_didFinish) return;
    _didFinish = YES;
    if (self.onCancel) self.onCancel();
    self.onCancel = nil; self.onInstall = nil;
}
@end

static void KGPresentRemoteIPAConfirmation(NSURL *url, NSString *source, NSUInteger attempts) {
    if (!g_sbh_home_ready_for_import) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            id delegate = scene.delegate;
            SEL start = sel_registerName("startHomeInScene:");
            if ([delegate respondsToSelector:start]) { ((void(*)(id,SEL,id))objc_msgSend)(delegate, start, scene); break; }
        }
    }
    // Present above the active hosted guest, without hiding or restarting it.
    // When home is visible, use its own window instead of an arbitrary scene window.
    KGGuestHost *host = [KGGuestHost shared];
    UIViewController *presenter = host.guestVisible ? host.guestPresentationController : g_sbh_homeView.window.rootViewController;
    while (presenter.presentedViewController && !presenter.presentedViewController.isBeingDismissed)
        presenter = presenter.presentedViewController;
    if (!g_sbh_home_ready_for_import || !presenter || !presenter.view.window || UIApplication.sharedApplication.applicationState != UIApplicationStateActive) {
        if (attempts) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 2), dispatch_get_main_queue(), ^{
                KGPresentRemoteIPAConfirmation(url, source, attempts - 1);
            });
        } else {
            g_sbh_remote_confirmation = NO;
            KGIPAAlert(@"Install IPA", @"Unable to show the confirmation. Open KAGURA and try again.");
        }
        return;
    }
    KGIPAConfirmationController *sheet = [KGIPAConfirmationController new];
    sheet.downloadURL = url;
    sheet.sourceName = source;
    sheet.modalPresentationStyle = UIModalPresentationPageSheet;
    sheet.sheetPresentationController.detents = @[[UISheetPresentationControllerDetent mediumDetent], [UISheetPresentationControllerDetent largeDetent]];
    sheet.sheetPresentationController.prefersGrabberVisible = YES;
    sheet.presentationController.delegate = sheet;
    sheet.onInstall = ^{
        g_sbh_remote_confirmation = NO;
        g_sbh_install_running = YES;
        // Wait for the native home before creating the progress placeholder.
        __block void (^waitForHome)(NSUInteger);
        waitForHome = ^(NSUInteger remaining) {
            if (g_sbh_home_ready_for_import && g_sbh_model && g_sbh_rfc) {
                KGStartRemoteIPADownload(url);
                waitForHome = nil;
                return;
            }
            for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
                id delegate = scene.delegate;
                SEL start = sel_registerName("startHomeInScene:");
                if ([delegate respondsToSelector:start]) { ((void(*)(id,SEL,id))objc_msgSend)(delegate, start, scene); break; }
            }
            if (!remaining) {
                waitForHome = nil;
                g_sbh_install_running = NO;
                KGIPAAlert(@"Install Failed", @"The home screen could not be started.");
                return;
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 4), dispatch_get_main_queue(), ^{ if (waitForHome) waitForHome(remaining - 1); });
        };
        waitForHome(240);
    };
    sheet.onCancel = ^{
        g_sbh_remote_confirmation = NO;
    };
    [presenter presentViewController:sheet animated:YES completion:nil];
}

static void KGURLRouterPresentBrowserSettings(void);

static BOOL KGHandleIPAURL(NSURL *url) {
    if (url.isFileURL) return KGHandleSharedIPA(url);
    CLOG("[ipa] URL scheme=%s host=%s", url.scheme.UTF8String ?: "-", url.host.UTF8String ?: "-");
    if (![url.scheme.lowercaseString isEqual:@"kagura"]) return NO;
    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *routeHost = components.host;
    NSString *routePath = components.path ?: @"";
    CLOG("[ipa] route host=%s path=%s", routeHost.UTF8String ?: "-", routePath.UTF8String ?: "-");
    if ([routeHost isEqualToString:@"settings"] || [routePath hasPrefix:@"/settings"]) {
        NSString *action = routePath.lastPathComponent;
        CLOG("[ipa] settings action=%s", action.UTF8String ?: "-");
        if (!action.length) action = routeHost;
        if ([action isEqualToString:@"wallpaper"]) {
            sbh_reload_wallpaper();
            return YES;
        }
        if ([action isEqualToString:@"wallpaper-reset"]) {
            sbh_reset_wallpaper();
            return YES;
        }
        if ([action isEqualToString:@"dpkg-configure"]) {
            CLOG("[ipa] dpkg-configure route");
            sbh_run_dpkg_configure();
            return YES;
        }
        if ([action isEqualToString:@"tweaks-reset"]) {
            sbh_reset_tweak_safety();
            return YES;
        }
        if ([action isEqualToString:@"respring"]) {
            sbh_soft_respring();
            return YES;
        }
        if ([action isEqualToString:@"bootloader"]) {
            sbh_present_bootloader_mode();
            return YES;
        }
        if ([action isEqualToString:@"browser"]) {
            KGURLRouterPresentBrowserSettings();
            return YES;
        }
        if ([action isEqualToString:@"install-local"]) {
            NSString *path = nil;
            for (NSURLQueryItem *item in components.queryItems)
                if ([item.name isEqualToString:@"path"]) path = item.value;
            sbh_install_local_ipa(path);
            return YES;
        }
        KGIPAAlert(@"Settings", @"Unknown KAGURA settings command.");
        return YES;
    }
    // AltStore/SideStore certificate share: the host app fills the callback
    // template we passed it (kagura://certificate?cert=$(BASE64_CERT)&password=
    // $(PASSWORD)) and opens it. Import through the same validated path as the
    // manual p12 picker so team/validity/RSA checks still apply. Base64 may
    // arrive with literal spaces when the producer treats '+' as form-encoding.
    if ([routeHost isEqualToString:@"certificate"]) {
        NSString *certBase64 = nil, *password = nil;
        for (NSURLQueryItem *item in components.queryItems) {
            if ([item.name isEqualToString:@"cert"]) certBase64 = item.value;
            else if ([item.name isEqualToString:@"password"]) password = item.value;
        }
        NSData *p12 = nil;
        if (certBase64.length) {
            NSString *tolerant = [certBase64 stringByReplacingOccurrencesOfString:@" " withString:@"+"];
            NSData *decoded = [[NSData alloc] initWithBase64EncodedString:tolerant
                                                                  options:NSDataBase64DecodingIgnoreUnknownCharacters];
            if (decoded.length && decoded.length <= 4 * 1024 * 1024) p12 = decoded;
        }
        if (!p12) {
            KGIPAAlert(@"Import Identity", @"The certificate callback did not include a usable p12.");
            return YES;
        }
        NSError *error = nil;
        if ([KGEnvironmentStore importIdentity:p12 password:password ?: @"" error:&error]) {
            NSDictionary *info = [KGEnvironmentStore signingInfo];
            NSDateFormatter *format = [[NSDateFormatter alloc] init];
            format.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
            format.dateStyle = NSDateFormatterMediumStyle;
            KGIPAAlert(@"Identity Imported", [NSString stringWithFormat:@"%@\nExpires %@\nRestart KAGURA to re-sign staged guests.",
                info[@"name"] ?: @"Certificate", info[@"expires"] ? [format stringFromDate:info[@"expires"]] : @""]);
            CLOG("[ipa] certificate imported from store callback");
        } else {
            KGIPAAlert(@"Import Identity", error.localizedDescription ?: @"Could not import the certificate.");
        }
        return YES;
    }
    NSString *remote = nil;
    NSString *source = nil;
    for (NSURLQueryItem *item in components.queryItems)
        if ([item.name isEqual:@"url"]) remote = item.value;
        else if ([item.name isEqual:@"source"]) source = item.value;
    source = [source stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!source.length) source = @"Unknown";
    if (!remote.length && components.path.length > 1)
        remote = [components.path substringFromIndex:1].stringByRemovingPercentEncoding;
    if (![routeHost.lowercaseString isEqualToString:@"install"]) return NO;
    NSURL *ipaURL = remote.length ? [NSURL URLWithString:remote] : nil;
    if (!KGValidRemoteIPAURL(ipaURL)) {
        KGIPAAlert(@"Install IPA", @"Enter a valid HTTPS URL without credentials.");
        return YES;
    }
    if (sbh_install_ui_busy() || g_sbh_remote_confirmation) {
        KGIPAAlert(@"Install IPA", @"Another installation is already running.");
        return YES;
    }
    g_sbh_remote_confirmation = YES;
    dispatch_async(dispatch_get_main_queue(), ^{ KGPresentRemoteIPAConfirmation(ipaURL, source, 120); });
    return YES;
}

static void KGStartRemoteIPADownload(NSURL *ipaURL) {
    if (!KGValidRemoteIPAURL(ipaURL)) {
        g_sbh_install_running = NO;
        KGIPAAlert(@"Install IPA", @"The download URL is invalid.");
        return;
    }
    CLOG("[ipa-download] start scheme=%s host=%s", ipaURL.scheme.UTF8String ?: "-", ipaURL.host.UTF8String ?: "-");
    [[KGGuestHost shared] returnHome];
    NSString *downloadName = ipaURL.lastPathComponent.length ? ipaURL.lastPathComponent : @"Installing";
    BOOL progressShown = sbh_install_ui_begin(downloadName);
    if (progressShown) sbh_install_ui_progress(0.30);
    else KGIPAAlert(@"Install IPA", @"Downloading…");
    NSURLSession *session = [NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.defaultSessionConfiguration
        delegate:[KGIPADownloadDelegate new] delegateQueue:nil];
    NSURLSessionDownloadTask *task = [session downloadTaskWithURL:ipaURL
        completionHandler:^(NSURL *location, NSURLResponse *response, NSError *downloadError) {
            [session finishTasksAndInvalidate];
            if (downloadError) {
                CLOG("[ipa-download] error domain=%s code=%ld", downloadError.domain.UTF8String ?: "-", (long)downloadError.code);
                dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_finish(nil, nil); });
                KGIPAAlert(@"Install IPA", downloadError.localizedDescription); return;
            }
            if (!KGValidRemoteIPAURL(response.URL) || ![response isKindOfClass:NSHTTPURLResponse.class]) {
                dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_finish(nil, nil); });
                KGIPAAlert(@"Install IPA", @"The download did not return a valid HTTPS response."); return;
            }
            if ([response isKindOfClass:NSHTTPURLResponse.class] &&
                ((NSHTTPURLResponse *)response).statusCode / 100 != 2) {
                dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_finish(nil, nil); });
                KGIPAAlert(@"Install IPA", [NSString stringWithFormat:@"HTTP %ld", (long)((NSHTTPURLResponse *)response).statusCode]);
                return;
            }
            NSString *copy = [NSTemporaryDirectory() stringByAppendingPathComponent:
                [@"kagura-download-" stringByAppendingString:NSUUID.UUID.UUIDString]];
            NSError *copyError = nil;
            if (![[NSFileManager defaultManager] copyItemAtURL:location toURL:[NSURL fileURLWithPath:copy] error:&copyError]) {
                dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_finish(nil, nil); });
                KGIPAAlert(@"Install IPA", copyError.localizedDescription); return;
            }
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                NSError *error = nil;
                NSString *installedBundle = nil;
                BOOL ok = [KGIPAInstaller installIPAAtURL:[NSURL fileURLWithPath:copy]
                    progress:^(double fraction) {
                        double target = 0.32 + fraction * 0.66;
                        dispatch_async(dispatch_get_main_queue(), ^{ sbh_install_ui_progress(target); });
                    } installedBundleIdentifier:&installedBundle error:&error];
                [[NSFileManager defaultManager] removeItemAtPath:copy error:nil];
                dispatch_async(dispatch_get_main_queue(), ^{
                    sbh_install_ui_finish(ok ? installedBundle : nil, ^(BOOL placed) {
                        if (!ok) {
                            KGIPAAlert(@"Install Failed", error.localizedDescription ?: @"Unknown error");
                        } else if (!placed) {
                            KGIPAAlert(@"IPA Installed", @"Restart KAGURA to show the new app icon.");
                        }
                    });
                });
            });
        }];
    [task resume];
}

// CAML authored with Mica uses legacy LayerKit class names. On systems that
// provide their Core Animation equivalents, let Apple's parser resolve those
// four known names; all other missing classes remain explicit errors.
@interface KGCAMLCompatibilityDelegate : NSObject
@end
@implementation KGCAMLCompatibilityDelegate
- (Class)CAMLParser:(id)parser didFailToFindClassWithName:(NSString *)name {
    NSDictionary *aliases = @{@"LKState": @"CAState",
                              @"LKStateSetValue": @"CAStateSetValue",
                              @"LKStateTransition": @"CAStateTransition",
                              @"LKStateTransitionElement": @"CAStateTransitionElement"};
    NSString *target = aliases[name];
    return target ? NSClassFromString(target) : Nil;
}
@end

@interface KGShowSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow* window;
@property (nonatomic) BOOL homeStarted;
- (void)startHomeInScene:(UIScene *)scene;
@end

// Keep native SBIconDragManager in charge of interactive mutations. Its preview
// window belongs to the host scene, not a synthetic SpringBoard system scene.
static void sbh_log_window_state(const char *tag) {
    UIApplication *app = UIApplication.sharedApplication;
    UIWindow *key = app.keyWindow;
    NSMutableString *desc = [NSMutableString string];
    for (UIWindow *w in app.windows) {
        [desc appendFormat:@" [%s lvl=%.0f hid=%d key=%d frame=%@ scene=%p act=%ld]",
         class_getName(w.class), w.windowLevel, (int)w.hidden, (int)(w == key),
         NSStringFromCGRect(w.frame), w.windowScene,
         (long)(w.windowScene ? w.windowScene.activationState : -1)];
    }
    CLOG("[winstate] %s appState=%ld scenes=%lu key=%s windows=%@",
         tag, (long)app.applicationState, (unsigned long)app.connectedScenes.count,
         key ? class_getName(key.class) : "nil", desc);
}

static BOOL g_sbh_native_icon_input;
static char g_sbh_catalog_input_key;
static IMP g_orig_edit_fire;

// Diagnostic only: an idle recognizer makes the native handler return before
// requesting editing. Do not change a live recognizer's state or inject touches.
@interface KGEditingDiagnosticGesture : UILongPressGestureRecognizer
@end
@implementation KGEditingDiagnosticGesture
- (UIGestureRecognizerState)state { return UIGestureRecognizerStateBegan; }
@end

static void sbh_log_editing_state(const char *tag, id iconView) {
    BOOL viewEditing = NO, managerEditing = NO;
    BOOL allowedManager = NO, allowedView = NO;
    @try {
        if (iconView && [iconView respondsToSelector:sel_registerName("isEditing")])
            viewEditing = ((BOOL(*)(id,SEL))objc_msgSend)(iconView, sel_registerName("isEditing"));
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("isEditing")])
            managerEditing = ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("isEditing"));
        id delegate = sbh_home_object(g_sbh_icon_manager, "delegate");
        SEL managerGate = sel_registerName("isEditingAllowedForIconManager:");
        SEL viewGate = sel_registerName("iconManager:isEditingAllowedForIconView:");
        if (delegate && [delegate respondsToSelector:managerGate])
            allowedManager = ((BOOL(*)(id,SEL,id))objc_msgSend)(delegate, managerGate, g_sbh_icon_manager);
        if (delegate && [delegate respondsToSelector:viewGate])
            allowedView = ((BOOL(*)(id,SEL,id,id))objc_msgSend)(delegate, viewGate, g_sbh_icon_manager, iconView);
    } @catch (NSException *exception) {}
    id reasons = sbh_home_object(iconView, "forbidEditingModeReasons");
    CLOG("[native-edit] %s view=%d manager=%d allowedManager=%d allowedView=%d reasons=%s", tag,
        viewEditing, managerEditing, allowedManager, allowedView,
        [[reasons description] UTF8String] ?: "-");
}
static void g_edit_fire_trace(id self, SEL _cmd, id recognizer) {
    sbh_log_editing_state("before", self);
    if (g_orig_edit_fire) ((void(*)(id,SEL,id))g_orig_edit_fire)(self, _cmd, recognizer);
    sbh_log_editing_state("after", self);
}

@interface KGHomeRootVC : KGStatusBarHostVC
@end
@implementation KGHomeRootVC
// With the native CoverSheet host installed, the top edge belongs to the in-app
// sheet. Deferring the system gesture means the FIRST top-edge swipe reaches the
// app (our CoverSheet); the system notification sheet then needs a second swipe.
- (UIRectEdge)preferredScreenEdgesDeferringSystemGestures {
    return [KGCoverSheetHost isInstalled] ? UIRectEdgeTop : UIRectEdgeNone;
}
- (UIViewController *)childForScreenEdgesDeferringSystemGestures {
    return nil;   // this controller's own preference applies
}
- (void)iconManagerEditingDidChange:(id)manager {
    // The embedding host owns presentation. Native gesture handling updates the
    // manager, then asks its delegate to apply that state to the visible root.
    if (manager != g_sbh_icon_manager || !g_sbh_rfc) return;
    SEL getter = sel_registerName("isEditing");
    SEL setter = sel_registerName("setEditing:animated:");
    Method getMethod = class_getInstanceMethod(object_getClass(manager), getter);
    Method setMethod = class_getInstanceMethod(object_getClass(g_sbh_rfc), setter);
    if (!getMethod || !setMethod ||
        !KGMethodSignaturesMatch(method_getTypeEncoding(getMethod), "B@:") ||
        !KGMethodSignaturesMatch(method_getTypeEncoding(setMethod), "v@:BB")) return;
    BOOL editing = ((BOOL(*)(id,SEL))objc_msgSend)(manager, getter);
    ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(g_sbh_rfc, setter, editing, YES);
    CLOG("[native-edit] host applied editing=%d", editing);
}
- (BOOL)isEditingAllowedForIconManager:(id)manager { return YES; }
- (BOOL)iconManager:(id)manager isEditingAllowedForIconView:(id)iconView { return YES; }
- (BOOL)iconManagerCanBeginIconDrags:(id)manager { return YES; }
- (BOOL)iconManager:(id)manager canBeginDragForIconView:(id)iconView { return YES; }
- (UIWindow *)windowForIconDragPreviewsForIconManager:(id)manager {
    UIWindow *window = self.view.window;
    CLOG("[drag-preview] window=%p cls=%s key=%d hidden=%d level=%.0f scene=%p act=%ld",
         window, window ? class_getName(window.class) : "nil", (int)(window == UIApplication.sharedApplication.keyWindow),
         (int)(window ? window.hidden : YES), window ? window.windowLevel : -1,
         window.windowScene, (long)(window.windowScene ? window.windowScene.activationState : -1));
    return window;
}
- (CGFloat)iconManager:(id)manager additionalDragLiftScaleForIconView:(id)iconView { return 1.0; }
- (void)iconManager:(id)manager willUseRootFolderControllerConfiguration:(id)configuration {}
- (NSArray<UIViewController *> *)libraryViewControllersForIconManager:(id)manager {
    if (g_sbh_native_library && [g_sbh_native_library isKindOfClass:UIViewController.class])
        return @[(UIViewController *)g_sbh_native_library];
    return @[];
}
- (BOOL)isLibraryPresentationModal { return NO; }
- (BOOL)hasBackgroundBlur { return YES; }
- (UIView *)containerViewForModalLibraryPresenter:(id)presenter { return self.view; }
- (id)animatorForTransition:(id)transition {
    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("animatorForTransition:")])
        return ((id(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, sel_registerName("animatorForTransition:"), transition);
    return nil;
}
- (id)animator:(id)animator animationSettingsForOperation:(NSUInteger)operation childViewController:(id)child {
    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("animator:animationSettingsForOperation:childViewController:")])
        return ((id(*)(id,SEL,id,NSUInteger,id))objc_msgSend)(g_sbh_icon_manager,
            sel_registerName("animator:animationSettingsForOperation:childViewController:"), animator, operation, child);
    return nil;
}
- (BOOL)isPresentingLibraryInMostForegroundState:(id)library { return YES; }
- (void)libraryViewControllerRequestsDismissal:(id)library {
    if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("dismissLibraryAnimated:completion:")])
        ((void(*)(id,SEL,BOOL,id))objc_msgSend)(g_sbh_rfc, sel_registerName("dismissLibraryAnimated:completion:"), YES, nil);
}
@end
// --- custom icon drag (move / folder) -------------------------------------
static UIView* g_dv_lifted = nil;      // snapshot view that follows the finger
static UIView* g_dv_srcIconView = nil; // source SBIconView
static UIView* g_dv_srcList = nil;     // source SBIconListView
static id      g_dv_srcModel = nil;    // source SBIconListModel
static id      g_dv_srcIcon = nil;     // source SBIcon
static CGPoint g_dv_grabOffset = {0,0};
static UIView* g_dv_hv = nil;

static UIView* sbh_ancestor(UIView* v, NSString* cls) {
    Class c = NSClassFromString(cls);
    for (UIView* p = v; p; p = p.superview) if ([p isKindOfClass:c]) return p;
    return nil;
}
static UIView* sbh_icon_list_at_point(UIView* root, CGPoint ptInRoot) {
    Class listClass = NSClassFromString(@"SBIconListView");
    if (!root || !listClass) return nil;
    UIView* best = nil;
    NSMutableArray* stack = [NSMutableArray arrayWithObject:root];
    while (stack.count) {
        UIView* v = stack.lastObject; [stack removeLastObject];
        if ([v isKindOfClass:listClass] && !v.hidden && v.alpha > 0.05) {
            CGRect frame = [v convertRect:v.bounds toView:root];
            if (CGRectContainsPoint(frame, ptInRoot)) {
                if (!best || frame.size.width * frame.size.height <= [best convertRect:best.bounds toView:root].size.width * [best convertRect:best.bounds toView:root].size.height)
                    best = v;
            }
        }
        [stack addObjectsFromArray:v.subviews];
    }
    return best;
}
// Icon lookup by geometry, not by hit testing: SpringBoard's SBIconViews can have
// userInteractionEnabled = NO (the list view takes the touches), so -hitTest: never returns them.
static UIView* sbh_iconview_at(UIView* root, CGPoint pt) {
    Class icvClass = NSClassFromString(@"SBIconView");
    if (!root || !icvClass) return nil;
    UIView* found = nil;
    NSMutableArray* stack = [NSMutableArray arrayWithObject:root];
    while (stack.count) {
        UIView* v = stack.lastObject;
        [stack removeLastObject];
        if ([v isKindOfClass:icvClass] && !v.hidden && v.alpha > 0.01) {
            CGPoint p = [root convertPoint:pt toView:v];
            // Small tolerance so taps that land just outside the icon (labels, gaps between icons)
            // still open the app, like SpringBoard's own slop.
            if (CGRectContainsPoint(CGRectInset(v.bounds, -10.0, -10.0), p)) found = v;
        }
        [stack addObjectsFromArray:v.subviews];
    }
    if (!found) {
        UIView* hit = [root hitTest:pt withEvent:nil];
        if (hit) {
            Class icv = icvClass;
            for (UIView* p = hit; p; p = p.superview) {
                if ([p isKindOfClass:icv]) { found = p; break; }
            }
        }
    }
    return found;
}
static id sbh_icv_icon(UIView* icv) { @try { return ((id(*)(id,SEL))objc_msgSend)(icv, sel_registerName("icon")); } @catch (NSException* e) { return nil; } }
static NSString* sbh_icon_bundle_id(id icon) {
    if (!icon) return nil;
    for (NSString* sel in @[@"applicationBundleIdentifier", @"bundleIdentifier", @"applicationIdentifier"]) {
        SEL s = sel_registerName(sel.UTF8String);
        if ([icon respondsToSelector:s]) {
            @try { id v = ((id(*)(id,SEL))objc_msgSend)(icon, s); if ([v isKindOfClass:[NSString class]] && [v length]) return v; } @catch (NSException* e) {}
        }
    }
    // SBApplicationIcon -> SBApplication -> bundleIdentifier
    SEL appSel = sel_registerName("application");
    if ([icon respondsToSelector:appSel]) {
        @try {
            id app = ((id(*)(id,SEL))objc_msgSend)(icon, appSel);
            if (app && [app respondsToSelector:sel_registerName("bundleIdentifier")]) {
                id v = ((id(*)(id,SEL))objc_msgSend)(app, sel_registerName("bundleIdentifier"));
                if ([v isKindOfClass:[NSString class]]) return v;
            }
        } @catch (NSException* e) {}
    }
    return nil;
}
static BOOL sbh_bundle_is_sileo(NSString* bundleId) {
    if (!bundleId) return NO;
    return [bundleId isEqualToString:@"org.coolstar.SileoStore"] || [bundleId hasSuffix:@"SileoStore"] || [bundleId hasSuffix:@".Sileo"];
}
// Guest backend selection (design doc §4.5): KAGURA_GUEST_BACKEND=apex|inproc|auto.
// - apex: cross-process hosting (blocked in this environment — see RECOVERY.md session 70).
// - inproc: the working in-process driver (default).
// - auto: currently resolves to inproc because the apex attempt hangs inside
//   _UISceneHostingController's FrontBoard round trip; the fallback reason is logged once.
// KAGURA_GUEST_APEX=1 remains a legacy alias for apex.
static BOOL sbh_guest_backend_is_apex(void) {
    const char* backend = KGRGetenv("KAGURA_GUEST_BACKEND");
    if (backend && !strcmp(backend, "inproc")) return NO;
    if (backend && !strcmp(backend, "legacy-inproc")) return NO;
    // Apex is the default: each app runs in its own LiveProcess.appex process.
    // The extension-side UI driver covers guests whose main returns immediately.
    return YES;
}
// In-process guest launch target selection: extend beyond Sileo to any dpkg-installed
// guest we know how to drive (NewTerm 3's scene-based Swift UI lives in the bindfs).
// Repair the common "dpkg was interrupted" state without running dpkg's
// maintainer scripts. A half-configured package (usually SnowBoard) plus a
// numeric updates/NNNN file makes Sileo show its FixingDpkg alert and then
// block/crash while it tries to run `dpkg --configure -a` inside the guest.
// Keep a backup of status and discard only the stale update journal; the
// unpacked package files remain in place.
// Split the dpkg status into stanzas and drop the ones for packages whose unpack
// never completed. A stanza left in "unpacked"/"half-installed" makes apt treat
// the package as installed while its files are missing, which then deadlocks
// dependency resolution.
static NSString *KGDpkgStatusRemovingBrokenPackages(NSString *status,
                                                    NSMutableArray<NSString *> *removed) {
    if (!status.length) return status;
    NSMutableArray<NSString *> *kept = [NSMutableArray array];
    for (NSString *block in [status componentsSeparatedByString:@"\n\n"]) {
        if (!block.length) continue;
        BOOL broken = NO;
        NSString *package = nil;
        for (NSString *line in [block componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Status:"] &&
                ([line containsString:@" unpacked"] || [line containsString:@" half-installed"]))
                broken = YES;
            if ([line hasPrefix:@"Package:"])
                package = [[line substringFromIndex:8]
                    stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        }
        if (broken) {
            if (package.length) [removed addObject:package];
            continue;
        }
        [kept addObject:block];
    }
    NSString *result = [kept componentsJoinedByString:@"\n\n"];
    if ([status hasSuffix:@"\n"] && ![result hasSuffix:@"\n"]) result = [result stringByAppendingString:@"\n"];
    return result;
}

// Some support libraries ship inside KAGURA (Cephei). apt only knows the dpkg
// package, so without a stanza it keeps trying to install a package whose files
// we already provide, and tweak dependencies stay unsatisfied. Declare the
// bundled copy as installed so dependency resolution can finish.
static NSString *KGDpkgStatusDeclaringBundledLibraries(NSString *status) {
    NSString *compatRoot = [[NSBundle mainBundle] pathForResource:@"CompatLibraries" ofType:nil];
    for (NSString *folder in [NSFileManager.defaultManager contentsOfDirectoryAtPath:compatRoot error:nil]) {
        NSData *data = [NSData dataWithContentsOfFile:[[compatRoot stringByAppendingPathComponent:folder]
            stringByAppendingPathComponent:@"manifest.json"]];
        NSDictionary *manifest = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        NSString *identifier = manifest[@"frameworkIdentifier"];
        NSString *version = manifest[@"frameworkVersion"] ?: @"1.0";
        if (![identifier isKindOfClass:NSString.class] || !identifier.length) continue;
        if ([status containsString:[NSString stringWithFormat:@"Package: %@\n", identifier]]) {
            NSMutableArray<NSString *> *blocks = [[status componentsSeparatedByString:@"\n\n"] mutableCopy];
            for (NSUInteger i = 0; i < blocks.count; i++) {
                if (![blocks[i] hasPrefix:[NSString stringWithFormat:@"Package: %@\n", identifier]]) continue;
                NSMutableArray<NSString *> *lines = [[blocks[i] componentsSeparatedByString:@"\n"] mutableCopy];
                BOOL hasVersion = NO, hasStatus = NO;
                for (NSUInteger j = 0; j < lines.count; j++) {
                    if ([lines[j] hasPrefix:@"Status:"]) {
                        lines[j] = @"Status: install ok installed";
                        hasStatus = YES;
                    } else if ([lines[j] hasPrefix:@"Version:"]) {
                        lines[j] = [NSString stringWithFormat:@"Version: %@", version];
                        hasVersion = YES;
                    }
                }
                if (!hasStatus) [lines addObject:@"Status: install ok installed"];
                if (!hasVersion) [lines addObject:[NSString stringWithFormat:@"Version: %@", version]];
                blocks[i] = [lines componentsJoinedByString:@"\n"];
                status = [blocks componentsJoinedByString:@"\n\n"];
            }
            continue;
        }
        NSString *stanza = [NSString stringWithFormat:
            @"Package: %@\nStatus: install ok installed\nPriority: optional\n"
             "Section: Development\nMaintainer: KAGURA <noreply@localhost>\n"
             "Architecture: iphoneos-arm64\nVersion: %@\n"
             "Description: Bundled compatibility library (%@)\n",
            identifier, version, folder];
        status = [status stringByAppendingFormat:@"\n%@", stanza];
    }
    return status;
}

static void sbh_repair_dpkg_state(void) {
    if (KGRGetenv("KAGURA_DPKG_REPAIR_SKIP")) return;
    NSString *home = NSHomeDirectory();
    NSString *dpkg = [[home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/lib/dpkg"] copy];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *updates = [dpkg stringByAppendingPathComponent:@"updates"];
    NSString *statusPath = [dpkg stringByAppendingPathComponent:@"status"];
    NSString *status = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil];
    if (!status.length) return;
    NSMutableArray<NSString *> *brokenPackages = [NSMutableArray array];
    NSString *repaired = KGDpkgStatusRemovingBrokenPackages(status, brokenPackages);
    repaired = KGDpkgStatusDeclaringBundledLibraries(repaired);
    BOOL statusPatched = ![repaired isEqualToString:status];
    NSArray *entries = [fm contentsOfDirectoryAtPath:updates error:nil] ?: @[];
    BOOL hasJournal = NO;
    for (NSString *entry in entries) {
        if (entry.length && [entry rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location == NSNotFound) {
            hasJournal = YES;
            break;
        }
    }
    BOOL halfConfigured = [repaired containsString:@"Status: install ok half-configured"];
    if (!hasJournal && !halfConfigured && !statusPatched) return;
    NSString *stamp = [NSString stringWithFormat:@"status.kagura-repair-%lld", (long long)NSDate.date.timeIntervalSince1970];
    [status writeToFile:[dpkg stringByAppendingPathComponent:stamp] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    if (entries.count) {
        NSString *backup = [dpkg stringByAppendingPathComponent:@"updates.kagura-repair"];
        [fm createDirectoryAtPath:backup withIntermediateDirectories:YES attributes:nil error:nil];
        for (NSString *entry in entries) {
            [fm moveItemAtPath:[updates stringByAppendingPathComponent:entry]
                         toPath:[backup stringByAppendingPathComponent:entry] error:nil];
        }
    }
    if (halfConfigured) {
        repaired = [repaired stringByReplacingOccurrencesOfString:@"Status: install ok half-configured"
                                                        withString:@"Status: install ok installed"];
        statusPatched = YES;
    }
    if (statusPatched) {
        [repaired writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [repaired writeToFile:[dpkg stringByAppendingPathComponent:@"status-old"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        // A removed stanza must not leave maintainer scripts or file lists behind.
        for (NSString *package in brokenPackages) {
            for (NSString *suffix in @[@"list", @"md5sums", @"preinst", @"postinst",
                                       @"prerm", @"postrm", @"conffiles", @"triggers"]) {
                [fm removeItemAtPath:[dpkg stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"info/%@.%@", package, suffix]] error:nil];
            }
        }
        if (brokenPackages.count)
            CLOG("[dpkg-repair] removed broken stanzas: %s",
                 [[brokenPackages componentsJoinedByString:@","] UTF8String]);
    }
    // The SnowBoard postinst only creates these; do it here instead of waiting
    // for a maintainer script that may not return through the exec bridge.
    [fm createDirectoryAtPath:[home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/Themes"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtPath:[home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/mobile/Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    CLOG("[dpkg-repair] cleared journal=%d halfConfigured=%d", (int)hasJournal, (int)halfConfigured);
}
static void sbh_set_guest_target_for_bundle(NSString* bundleId) {
    // Never silently rewrite dpkg's journal, status or package file lists on
    // launch. In particular, unpacked does not mean an unpack failed.
    if (bundleId.length) KGSBHSetCatalogVisible(0);
    if (!bundleId) return;
    extern void KGGuestUISetLaunchTarget(const char* appName, const char* containerUUID, const char* displayName);
    if (sbh_bundle_is_sileo(bundleId)) {
        // The launch target is global state: after opening another guest, tapping Sileo
        // must reset it instead of retaining the previous app.
        KGGuestUISetLaunchTarget("Sileo.app", "SileoData", "Sileo");
        return;
    }
    if ([bundleId isEqualToString:@"jp.amania.kagura.settings"]) {
        KGGuestUISetLaunchTarget("KAGURASettings.app", "KAGURASettingsData", "Settings");
        return;
    }
    if ([bundleId isEqualToString:KGTweakSettingsBundleIdentifier]) {
        KGGuestUISetLaunchTarget("TweakSettingsGuest.app", "TweakSettingsData", "Tweak Settings");
        return;
    }
    NSDictionary* record = g_sbh_guest_catalog[bundleId];
    if (record) {
        KGGuestUISetLaunchTarget([record[@"app"] UTF8String], [record[@"container"] UTF8String],
                                  [record[@"name"] UTF8String]);
    } else if ([bundleId hasPrefix:@"ws.hbang"]) {
        KGGuestUISetLaunchTarget("NewTerm.app", "NewTermData", "NewTerm");
    } else if ([bundleId isEqualToString:@"app.uikit.sbhost.newterm"] || [bundleId hasSuffix:@"Terminal"]) {
        KGGuestUISetLaunchTarget("NewTerm.app", "NewTermData", "NewTerm");
    }
}
// ---------------------------------------------------------------------------------------------
// In-KAGURA URL routing
//
// Guest apps run in a separate extension process. Their UIApplication.openURL calls are
// intercepted in the guest and written to Documents/Library/KAGURA/URLRequests. This side
// owns the policy: KAGURA routes, an in-KAGURA browser, an installed guest that declares the
// scheme, or an explicit external-open choice. No URL leaves KAGURA automatically.
// ---------------------------------------------------------------------------------------------
static NSString *const KGInternalBrowserDefaultsKey = @"KAGURAInternalBrowserBundleID";

// Router diagnostics must reach both kagura.log and the unified log: the guest
// runs in another process, so the host's syslog is the only shared trace.
static void URLLOG(const char *fmt, ...) {
    char line[768];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof(line)) line[sizeof(line) - 1] = 0;
    CLOG("%s", line);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGURL] %{public}s", line);
}

static int g_sbh_url_bridge_token;
static BOOL g_sbh_url_bridge_started;
static BOOL g_sbh_url_processing;
static NSMutableArray<NSDictionary *> *g_sbh_url_queue;
static BOOL g_sbh_url_allow_external = NO;
static IMP g_sbh_url_open_original = NULL;
static int g_sbh_url_listen_fd = -1;
static uint16_t g_sbh_url_port = 0;

uint16_t KGHostURLBridgePort(void) { return g_sbh_url_port; }

static NSArray<NSString *> *KGURLRouterSchemesForRecord(NSDictionary *record) {
    NSDictionary *info = record[@"info"];
    NSArray *types = info[@"CFBundleURLTypes"];
    if (![types isKindOfClass:NSArray.class]) return @[];
    NSMutableArray *schemes = [NSMutableArray array];
    for (NSDictionary *type in types) {
        if (![type isKindOfClass:NSDictionary.class]) continue;
        NSArray *values = type[@"CFBundleURLSchemes"];
        if (![values isKindOfClass:NSArray.class]) continue;
        for (id value in values)
            if ([value isKindOfClass:NSString.class] && [value length]) [schemes addObject:[(NSString *)value lowercaseString]];
    }
    return schemes;
}

static BOOL KGURLRouterRecordHandlesScheme(NSDictionary *record, NSString *scheme) {
    if (!scheme.length) return NO;
    return [KGURLRouterSchemesForRecord(record) containsObject:scheme.lowercaseString];
}

static NSArray<NSDictionary *> *KGURLRouterAppsForScheme(NSString *scheme) {
    NSMutableArray *result = [NSMutableArray array];
    for (NSDictionary *record in g_sbh_guest_catalog.allValues)
        if (KGURLRouterRecordHandlesScheme(record, scheme)) [result addObject:record];
    [result sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedStandardCompare:b[@"name"]];
    }];
    return result;
}

static NSArray<NSDictionary *> *KGURLRouterBrowserApps(void) {
    NSMutableArray *result = [NSMutableArray array];
    for (NSDictionary *record in g_sbh_guest_catalog.allValues) {
        NSArray *schemes = KGURLRouterSchemesForRecord(record);
        if ([schemes containsObject:@"http"] || [schemes containsObject:@"https"])
            [result addObject:record];
    }
    [result sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedStandardCompare:b[@"name"]];
    }];
    return result;
}

static UIWindowScene *KGURLRouterWindowScene(void) {
    UIWindowScene *scene = g_sbh_homeView.window.windowScene;
    if (scene) return scene;
    for (UIScene *connected in UIApplication.sharedApplication.connectedScenes)
        if ([connected isKindOfClass:UIWindowScene.class]) return (UIWindowScene *)connected;
    return nil;
}

static UIViewController *KGURLRouterPresenter(void) {
    KGGuestHost *host = [KGGuestHost shared];
    UIViewController *presenter = host.guestVisible ? host.guestPresentationController : g_sbh_homeView.window.rootViewController;
    if (!presenter) presenter = KGPresentingController();
    while (presenter.presentedViewController && !presenter.presentedViewController.isBeingDismissed)
        presenter = presenter.presentedViewController;
    return presenter;
}

static void KGURLRouterAlert(NSString *title, NSString *message) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *presenter = KGURLRouterPresenter();
        if (!presenter) return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [presenter presentViewController:alert animated:YES completion:nil];
    });
}

static void KGURLRouterOpenExternally(NSURL *url, void (^done)(void)) {
    dispatch_async(dispatch_get_main_queue(), ^{
        g_sbh_url_allow_external = YES;
        // Never leave interception disabled if the system does not call back.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ g_sbh_url_allow_external = NO; });
        [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
            g_sbh_url_allow_external = NO;
            if (!success) KGURLRouterAlert(@"リンクを開けません", @"このURLを開けるアプリが見つかりませんでした。");
            if (done) done();
        }];
    });
}

static BOOL KGURLRouterLaunchRecord(NSDictionary *record, NSURL *url, NSString *source) {
    if (!record || !url) return NO;
    UIWindowScene *scene = KGURLRouterWindowScene();
    if (!scene) { KGURLRouterAlert(@"リンクを開けません", @"表示中のウィンドウがありません。"); return NO; }
    sbh_set_guest_target_for_bundle(record[@"id"]);
    NSString *target = [NSString stringWithFormat:@"%@:%@:%@", record[@"app"], record[@"container"], record[@"name"]];
    // A cold launch takes seconds (extension spawn + scene setup). Show the same
    // wait card the home-icon path uses, but only when this app is not already
    // on screen - resuming a visible guest is instant and a spinner would flash.
    BOOL alreadyVisible = NO;
    for (NSDictionary *session in [KGGuestHost shared].sessions) {
        if ([session[@"container"] isEqual:record[@"container"]] && [session[@"visible"] boolValue]) {
            alreadyVisible = YES;
            break;
        }
    }
    if (!alreadyVisible) sbh_show_launch_wait(record[@"name"] ?: record[@"id"]);
    NSString *error = nil;
    BOOL ok = [[KGGuestHost shared] launchTarget:target inWindowScene:scene pendingURL:url error:&error];
    URLLOG("[url] route %s -> %s ok=%d err=%s", url.absoluteString.UTF8String,
         [record[@"id"] UTF8String], ok, error.UTF8String ?: "-");
    if (!ok) {
        sbh_hide_launch_wait();
        KGURLRouterAlert(@"リンクを開けません", error ?: [NSString stringWithFormat:@"%@ を起動できませんでした。", record[@"name"] ?: @"アプリ"]);
    }
    return ok;
}

static void KGURLRouterChoose(NSString *title, NSString *message, NSArray<NSDictionary *> *apps,
                              NSString *externalTitle, void (^completion)(NSDictionary *record, BOOL external)) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *presenter = KGURLRouterPresenter();
        if (!presenter || presenter.presentedViewController) {
            // Another sheet is already up. Retry rather than stacking two choices.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                KGURLRouterChoose(title, message, apps, externalTitle, completion);
            });
            return;
        }
        UIAlertController *sheet = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleActionSheet];
        for (NSDictionary *record in apps) {
            NSString *name = record[@"name"] ?: record[@"id"] ?: @"アプリ";
            [sheet addAction:[UIAlertAction actionWithTitle:name style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
                if (completion) completion(record, NO);
            }]];
        }
        if (externalTitle.length) {
            [sheet addAction:[UIAlertAction actionWithTitle:externalTitle style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
                URLLOG("[url] external open chosen: %s", title.UTF8String);
                if (completion) completion(nil, YES);
            }]];
        }
        [sheet addAction:[UIAlertAction actionWithTitle:@"キャンセル" style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
            URLLOG("[url] external open cancelled: %s", title.UTF8String);
            if (completion) completion(nil, NO);
        }]];
        if (sheet.popoverPresentationController) {
            sheet.popoverPresentationController.sourceView = presenter.view;
            sheet.popoverPresentationController.sourceRect = CGRectMake(CGRectGetMidX(presenter.view.bounds),
                                                                        CGRectGetMidY(presenter.view.bounds), 1, 1);
        }
        [presenter presentViewController:sheet animated:YES completion:nil];
    });
}

static void KGURLRouterOpenHTTP(NSURL *url, NSString *source, void (^done)(void)) {
    NSArray *browsers = KGURLRouterBrowserApps();
    NSDictionary *selected = nil;
    NSString *saved = nil;
    const char *forcedBrowser = KGRGetenv("KAGURA_URL_BROWSER");
    if (forcedBrowser && forcedBrowser[0]) {
        // Integration-test override; never persisted.
        saved = @(forcedBrowser);
    } else {
        saved = [NSUserDefaults.standardUserDefaults stringForKey:KGInternalBrowserDefaultsKey];
    }
    if (saved.length) {
        for (NSDictionary *record in browsers)
            if ([record[@"id"] isEqual:saved]) { selected = record; break; }
        if (!selected && !(forcedBrowser && forcedBrowser[0]))
            [NSUserDefaults.standardUserDefaults removeObjectForKey:KGInternalBrowserDefaultsKey];
    }
    if (selected) {
        KGURLRouterLaunchRecord(selected, url, source);
        if (done) done();
        return;
    }
    NSString *message = [NSString stringWithFormat:@"%@ で開きます。選んだアプリをKAGURA内のブラウザとして記憶します。", source.length ? source : @"リンク"];
    KGURLRouterChoose(@"リンクを開くアプリ", message, browsers, browsers.count ? @"Safariで開く（外部）" : @"Safariで開く（外部）",
                      ^(NSDictionary *record, BOOL external) {
        if (external) KGURLRouterOpenExternally(url, done);
        else {
            if (record[@"id"]) [NSUserDefaults.standardUserDefaults setObject:record[@"id"] forKey:KGInternalBrowserDefaultsKey];
            KGURLRouterLaunchRecord(record, url, source);
            if (done) done();
        }
    });
}

static void KGURLRouterOpenCustom(NSURL *url, NSString *source, void (^done)(void)) {
    NSArray *apps = KGURLRouterAppsForScheme(url.scheme);
    // A callback into the app that opened the link must go back to that same app,
    // not to whichever app happens to be listed first.
    for (NSDictionary *record in apps) {
        if (source.length && ([record[@"id"] isEqual:source] ||
            [record[@"app"] isEqual:source] || [record[@"name"] isEqual:source])) {
            KGURLRouterLaunchRecord(record, url, source);
            if (done) done();
            return;
        }
    }
    if (apps.count == 1) {
        KGURLRouterLaunchRecord(apps.firstObject, url, source);
        if (done) done();
        return;
    }
    NSString *title = apps.count ? @"リンクを開くアプリ" : @"リンクを開くアプリがありません";
    NSString *message = [NSString stringWithFormat:@"%@ をKAGURA内で開きます。", url.scheme ?: @"このURL"];
    KGURLRouterChoose(title, message, apps, @"外部アプリで開く", ^(NSDictionary *record, BOOL external) {
        if (external) KGURLRouterOpenExternally(url, done);
        else { KGURLRouterLaunchRecord(record, url, source); if (done) done(); }
    });
}

static void KGURLRouterProcessNext(void) {
    if (g_sbh_url_processing || !g_sbh_url_queue.count) return;
    NSDictionary *request = g_sbh_url_queue.firstObject;
    [g_sbh_url_queue removeObjectAtIndex:0];
    g_sbh_url_processing = YES;
    NSString *string = request[@"url"];
    NSString *source = request[@"source"];
    NSURL *url = [string isKindOfClass:NSString.class] ? [NSURL URLWithString:string] : nil;
    void (^done)(void) = ^{
        g_sbh_url_processing = NO;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            KGURLRouterProcessNext();
        });
    };
    if (!url.scheme.length) { done(); return; }
    URLLOG("[url] received %s from %s", url.absoluteString.UTF8String, [source UTF8String] ?: "-");
    if ([request[@"unhandled"] boolValue]) {
        // The guest could not consume a URL that KAGURA decided was an in-app
        // target. Never fall out to the system on our own; ask explicitly.
        NSString *message = [NSString stringWithFormat:@"%@ をKAGURA内で開けるアプリが見つかりませんでした。", url.absoluteString];
        KGURLRouterChoose(@"リンクを開けません", message, @[], @"外部アプリで開く",
                          ^(NSDictionary *record, BOOL external) {
            if (external) KGURLRouterOpenExternally(url, done);
            else if (done) done();
        });
        return;
    }
    if ([url.scheme.lowercaseString isEqualToString:@"kagura"]) {
        if (!KGHandleIPAURL(url)) KGURLRouterAlert(@"KAGURA", @"このKAGURAリンクは未対応です。");
        done();
        return;
    }
    if ([url.scheme.lowercaseString isEqualToString:@"http"] || [url.scheme.lowercaseString isEqualToString:@"https"]) {
        KGURLRouterOpenHTTP(url, source, done);
        return;
    }
    KGURLRouterOpenCustom(url, source, done);
}

static void KGURLRouterDrainRequests(void) {
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/URLRequests"];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSArray<NSString *> *names = [[fm contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    if (!g_sbh_url_queue) g_sbh_url_queue = [NSMutableArray array];
    for (NSString *name in names) {
        if (![name.pathExtension.lowercaseString isEqualToString:@"json"]) continue;
        NSString *path = [dir stringByAppendingPathComponent:name];
        struct stat info;
        if (lstat(path.fileSystemRepresentation, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > 16384) {
            [fm removeItemAtPath:path error:nil];
            continue;
        }
        NSData *data = [NSData dataWithContentsOfFile:path options:0 error:nil];
        [fm removeItemAtPath:path error:nil];
        if (!data.length) continue;
        NSDictionary *payload = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![payload isKindOfClass:NSDictionary.class]) continue;
        NSString *urlString = payload[@"url"];
        if (![urlString isKindOfClass:NSString.class] || !urlString.length) continue;
        NSString *source = payload[@"source"];
        [g_sbh_url_queue addObject:@{@"url": urlString,
                                     @"source": [source isKindOfClass:NSString.class] ? source : @"",
                                     @"unhandled": @([payload[@"unhandled"] boolValue])}];
    }
    KGURLRouterProcessNext();
}

static void KGURLRouterPresentBrowserSettings(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *presenter = KGURLRouterPresenter();
        if (!presenter) return;
        NSArray *browsers = KGURLRouterBrowserApps();
        NSString *saved = [NSUserDefaults.standardUserDefaults stringForKey:KGInternalBrowserDefaultsKey];
        NSString *message = browsers.count
            ? @"HTTP(S)リンクをKAGURA内で開くアプリを選びます。"
            : @"HTTP(S)リンクを開けるアプリがKAGURA内に見つかりません。";
        UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"KAGURA内ブラウザ"
                                                                       message:message
                                                                preferredStyle:UIAlertControllerStyleActionSheet];
        for (NSDictionary *record in browsers) {
            NSString *name = record[@"name"] ?: record[@"id"] ?: @"アプリ";
            BOOL current = [record[@"id"] isEqual:saved];
            NSString *title = current ? [NSString stringWithFormat:@"%@（現在）", name] : name;
            [sheet addAction:[UIAlertAction actionWithTitle:title style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
                [NSUserDefaults.standardUserDefaults setObject:record[@"id"] forKey:KGInternalBrowserDefaultsKey];
                URLLOG("[url] default browser set to %s", [record[@"id"] UTF8String]);
            }]];
        }
        [sheet addAction:[UIAlertAction actionWithTitle:@"毎回選ぶ" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            [NSUserDefaults.standardUserDefaults removeObjectForKey:KGInternalBrowserDefaultsKey];
        }]];
        [sheet addAction:[UIAlertAction actionWithTitle:@"キャンセル" style:UIAlertActionStyleCancel handler:nil]];
        if (sheet.popoverPresentationController) {
            sheet.popoverPresentationController.sourceView = presenter.view;
            sheet.popoverPresentationController.sourceRect = CGRectMake(CGRectGetMidX(presenter.view.bounds),
                                                                        CGRectGetMidY(presenter.view.bounds), 1, 1);
        }
        [presenter presentViewController:sheet animated:YES completion:nil];
    });
}

static void KGURLRouterEnqueuePayload(NSDictionary *payload) {
    if (![payload isKindOfClass:NSDictionary.class]) return;
    NSString *string = payload[@"url"];
    if (![string isKindOfClass:NSString.class] || !string.length) return;
    NSURL *url = [NSURL URLWithString:string];
    if (!url.scheme.length) return;
    NSString *source = payload[@"source"];
    if (![source isKindOfClass:NSString.class] || !source.length) source = @"guest";
    NSNumber *unhandled = @([payload[@"unhandled"] boolValue]);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_sbh_url_queue) g_sbh_url_queue = [NSMutableArray array];
        [g_sbh_url_queue addObject:@{@"url": string, @"source": source, @"unhandled": unhandled}];
        KGURLRouterProcessNext();
    });
}

static void KGURLRouterEnqueue(NSURL *url, NSString *source) {
    if (!url.scheme.length) return;
    KGURLRouterEnqueuePayload(@{@"url": url.absoluteString ?: @"",
                                @"source": source ?: @"host"});
}

// Guest -> host transport. The guest cannot write into the host container, so it
// connects to this loopback listener instead. The port is created once and handed
// to each guest request in its appInfo.
static dispatch_source_t g_sbh_url_listen_source;

static void KGURLRouterAcceptConnection(int fd) {
    struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    NSMutableData *data = [NSMutableData data];
    char buffer[4096];
    BOOL tooLarge = NO;
    while (data.length <= 16384) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count <= 0) break;
        [data appendBytes:buffer length:(NSUInteger)count];
        if (memchr(buffer, '\n', (size_t)count)) break;
    }
    if (data.length > 16384) tooLarge = YES;
    NSDictionary *payload = nil;
    if (!tooLarge && data.length) {
        NSRange newline = [data rangeOfData:[NSData dataWithBytes:"\n" length:1]
                                     options:0 range:NSMakeRange(0, data.length)];
        NSData *json = newline.location == NSNotFound ? data : [data subdataWithRange:NSMakeRange(0, newline.location)];
        payload = [NSJSONSerialization JSONObjectWithData:json options:0 error:nil];
        if (![payload isKindOfClass:NSDictionary.class]) payload = nil;
    }
    if (payload) {
        URLLOG("[url] bridge request from %s",
               [(payload[@"source"] ?: @"?") description].UTF8String);
        KGURLRouterEnqueuePayload(payload);
    } else {
        URLLOG("[url] bridge request rejected (%s, %lu bytes)",
               tooLarge ? "too large" : "malformed", (unsigned long)data.length);
    }
    if (payload) {
        const char ack[] = "OK\n";
        (void)write(fd, ack, sizeof(ack) - 1);
    }
}

static void KGURLRouterStartListener(void) {
    if (g_sbh_url_listen_fd >= 0) return;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        URLLOG("[url] bridge listener socket failed errno=%d", errno);
        return;
    }
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        URLLOG("[url] bridge listener bind failed errno=%d", errno);
        close(fd);
        return;
    }
    socklen_t length = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &length) != 0) {
        URLLOG("[url] bridge listener getsockname failed errno=%d", errno);
        close(fd);
        return;
    }
    g_sbh_url_listen_fd = fd;
    g_sbh_url_port = ntohs(addr.sin_port);
    dispatch_queue_t queue = dispatch_queue_create("jp.amania.kagura.urlbridge", DISPATCH_QUEUE_SERIAL);
    g_sbh_url_listen_source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, queue);
    if (!g_sbh_url_listen_source) {
        close(fd);
        g_sbh_url_listen_fd = -1;
        g_sbh_url_port = 0;
        return;
    }
    dispatch_source_set_event_handler(g_sbh_url_listen_source, ^{
        int client = accept(fd, NULL, NULL);
        if (client < 0) return;
        KGURLRouterAcceptConnection(client);
        close(client);
    });
    dispatch_resume(g_sbh_url_listen_source);
    URLLOG("[url] bridge listening port=%u", (unsigned)g_sbh_url_port);
}

// Code running inside the host (the in-process guest backend, bundled tweaks and
// KAGURA's own UI) can also call -openURL:. Send those through the same policy so
// an HTTP(S) link cannot slip out to the system browser by accident.
static void hKGHostOpenURL(id self, SEL _cmd, NSURL *url, NSDictionary *options, void (^completion)(BOOL)) {
    if (g_sbh_url_allow_external || !url || url.isFileURL) {
        if (g_sbh_url_open_original)
            ((void(*)(id, SEL, id, id, id))g_sbh_url_open_original)(self, _cmd, url, options, completion);
        else if (completion) completion(NO);
        return;
    }
    KGURLRouterEnqueue(url, NSBundle.mainBundle.bundleIdentifier ?: @"host");
    if (completion) completion(YES);
}

static void KGURLRouterInstallHostHook(void) {
    if (g_sbh_url_open_original) return;
    Method method = class_getInstanceMethod(UIApplication.class, @selector(openURL:options:completionHandler:));
    if (!method) return;
    g_sbh_url_open_original = method_setImplementation(method, (IMP)hKGHostOpenURL);
    URLLOG("[url] host openURL hook installed");
}

static void KGURLRouterStart(void) {
    if (g_sbh_url_bridge_started) return;
    g_sbh_url_bridge_started = YES;
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/URLRequests"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    KGURLRouterInstallHostHook();
    KGURLRouterStartListener();
    uint32_t status = notify_register_dispatch("jp.amania.kagura.guest.openURL", &g_sbh_url_bridge_token,
        dispatch_get_main_queue(), ^(int token) { KGURLRouterDrainRequests(); });
    URLLOG("[url] bridge started status=%u", status);
    KGURLRouterDrainRequests();
    const char *selftest = KGRGetenv("KAGURA_URL_SELFTEST");
    if (selftest && selftest[0]) {
        NSMutableArray *labels = [NSMutableArray array];
        for (NSDictionary *record in KGURLRouterBrowserApps())
            [labels addObject:record[@"id"] ?: record[@"name"] ?: @"?"];
        URLLOG("[url] selftest browser candidates=%s",
             [labels componentsJoinedByString:@","].UTF8String ?: "-");
        NSURL *url = [NSURL URLWithString:@(selftest)];
        if (url.scheme.length) {
            URLLOG("[url] selftest enqueue %s", url.absoluteString.UTF8String);
            KGURLRouterEnqueue(url, @"selftest");
        }
    }
}

// Final launch boundary shared by native delegate activation and the explicit
// legacy fallback. No gesture recognition, hit-testing or folder mutation here.
static BOOL sbh_launch_guest_from_icon_view(UIView *iconView, const char *origin) {
    if (![iconView isKindOfClass:UIView.class] || !iconView.window) return NO;
    NSString *bundleID = sbh_icon_bundle_id(sbh_icv_icon(iconView));
    if (!bundleID.length || (!sbh_bundle_is_sileo(bundleID) &&
        ![bundleID hasPrefix:@"ws.hbang"] && !g_sbh_guest_catalog[bundleID])) return NO;
    CLOG("[guest] %s launch boundary bundle=%s", origin, bundleID.UTF8String);
    sbh_set_guest_target_for_bundle(bundleID);
    if (sbh_guest_backend_is_apex()) {
        NSString *name = g_sbh_guest_catalog[bundleID][@"name"] ?: bundleID;
        extern void KGGuestZoomNoteSourceIcon(UIView *iconView);
        extern void KGGuestBeginLaunchZoom(UIView *iconView);
        extern void KGGuestEndLaunchZoom(void);
        KGGuestZoomNoteSourceIcon(iconView);
        // The icon grows to full screen immediately on tap; the loading spinner
        // only appears after that zoom finishes.
        if (iconView) KGGuestBeginLaunchZoom(iconView);
        else sbh_show_launch_wait(name);
        NSString *error = nil;
        BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:iconView.window.windowScene error:&error];
        if (!ok) { sbh_hide_launch_wait(); KGGuestEndLaunchZoom(); }
        CLOG("[guest] %s apex launch ok=%d err=%s", origin, ok, error.UTF8String ?: "-");
    } else {
        extern void KGGuestInProcLaunchOrResume(UIWindowScene *, UIWindow *, UIView *);
        KGGuestInProcLaunchOrResume(iconView.window.windowScene, iconView.window, iconView);
    }
    return YES;
}

static void sbh_present_catalog(UIViewController *presenter, BOOL library, UIWindowScene *scene) {
    if (!presenter || presenter.presentedViewController) return;
    NSArray *apps = g_sbh_guest_catalog.allValues ?: @[];
    void (^launch)(NSString *) = ^(NSString *bundleID) {
        if (!bundleID.length) return;
        sbh_set_guest_target_for_bundle(bundleID);
        NSString *error = nil;
        BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:scene error:&error];
        CLOG("[catalog] launch %s ok=%d err=%s", bundleID.UTF8String, ok, error.UTF8String ?: "(nil)");
    };
    UIViewController *controller = library ? KGCreateHomeLibraryController(apps, launch)
                                           : KGCreateHomeSearchController(apps, launch);
    KGSBHSetCatalogVisible(0);
    __block id closeObserver = nil;
    closeObserver = [[NSNotificationCenter defaultCenter] addObserverForName:@"KGHomeCatalogDidCloseNotification"
        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
        [[NSNotificationCenter defaultCenter] removeObserver:closeObserver];
        if (![KGGuestHost shared].guestRunning) KGSBHSetCatalogVisible(1);
    }];
    [presenter presentViewController:controller animated:!UIAccessibilityIsReduceMotionEnabled() completion:nil];
}

static void sbh_update_page_control_visibility(UIView *view, BOOL hide) {
    if (!view) return;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:view];
    int hidden = 0;
    while (stack.count) {
        UIView *candidate = stack.lastObject; [stack removeLastObject];
        NSString *name = NSStringFromClass(candidate.class) ?: @"";
        if ([name containsString:@"PageControl"] || [name containsString:@"PageIndicator"] ||
            [name containsString:@"PageDot"]) {
            candidate.hidden = hide;
            hidden++;
        }
        [stack addObjectsFromArray:candidate.subviews];
    }
    CLOG("[sbhome] page-control sweep hidden=%d hide=%d", hidden, (int)hide);
}

// The page count changes after startup (native drags create/remove pages), so the
// visibility decision cannot be made once at launch. Re-evaluate on demand.
static void sbh_refresh_page_control_now(void) {
    if (!g_sbh_page_lists_source) return;
    id rootLists = nil;
    @try { rootLists = ((id(*)(id,SEL))objc_msgSend)(g_sbh_page_lists_source, sel_registerName("lists")); } @catch (NSException *e) {}
    NSInteger trailingPages = 0;
    if (g_sbh_root_folder_view && [g_sbh_root_folder_view respondsToSelector:sel_registerName("trailingCustomPageCount")])
        trailingPages = ((NSInteger(*)(id,SEL))objc_msgSend)(g_sbh_root_folder_view, sel_registerName("trailingCustomPageCount"));
    NSUInteger count = rootLists ? [rootLists count] : 0;
    BOOL hide = ((NSInteger)count + trailingPages) < 2;
    UIView *base = g_sbh_homeView.window ?: (g_sbh_root_folder_view ?: g_sbh_homeView);
    sbh_update_page_control_visibility(base, hide);
    CLOG("[sbhome] page control hidden=%d lists=%lu trailing=%ld", (int)hide, count, (long)trailingPages);
}

static void sbh_schedule_page_control_refresh(void) {
    for (double d = 0.4; d <= 2.0; d += 0.8) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_refresh_page_control_now();
        });
    }
}

static void sbh_set_object(id object, const char *selectorName, id value) {
    if (!object) return;
    SEL selector = sel_registerName(selectorName);
    if ([object respondsToSelector:selector]) {
        @try { ((void(*)(id,SEL,id))objc_msgSend)(object, selector, value); }
        @catch (NSException *e) { CLOG("[library] %s threw %s", selectorName, e.reason.UTF8String); }
    }
}
static void sbh_set_bool(id object, const char *selectorName, BOOL value) {
    if (!object) return;
    SEL selector = sel_registerName(selectorName);
    if ([object respondsToSelector:selector]) {
        @try { ((void(*)(id,SEL,BOOL))objc_msgSend)(object, selector, value); }
        @catch (NSException *e) { CLOG("[library] %s threw %s", selectorName, e.reason.UTF8String); }
    }
}

@interface KGLibraryBehaviorDelegate : NSObject
@end
@implementation KGLibraryBehaviorDelegate
- (void)libraryViewControllerRequestsDismissal:(id)library {
    CLOG("[library] dismissal requested");
    if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("dismissLibraryAnimated:completion:")])
        ((void(*)(id,SEL,BOOL,id))objc_msgSend)(g_sbh_rfc, sel_registerName("dismissLibraryAnimated:completion:"), YES, nil);
    else if ([library isKindOfClass:UIViewController.class])
        [(UIViewController *)library dismissViewControllerAnimated:YES completion:nil];
}
- (void)libraryViewControllerDidDismiss:(id)library {
    CLOG("[library] did dismiss");
}
@end

static IMP g_sbh_present_pod_original = NULL;
static BOOL sbh_present_pod_animated(id self, SEL cmd, id category, BOOL animated, id completion) {
    if (!animated || !g_sbh_present_pod_original)
        return g_sbh_present_pod_original ? ((BOOL(*)(id,SEL,id,BOOL,id))g_sbh_present_pod_original)(self, cmd, category, animated, completion) : NO;
    UIViewController *controller = (UIViewController *)self;
    UIView *host = controller.view;
    if (!host) return ((BOOL(*)(id,SEL,id,BOOL,id))g_sbh_present_pod_original)(self, cmd, category, NO, completion);
    UIView *snapshot = [host snapshotViewAfterScreenUpdates:NO];
    if (snapshot) {
        snapshot.frame = host.bounds;
        snapshot.userInteractionEnabled = NO;
        [host addSubview:snapshot];
    }
    void (^finish)(void) = ^{
        if (!snapshot) { if (completion) ((void (^)(void))completion)(); return; }
        [UIView animateWithDuration:UIAccessibilityIsReduceMotionEnabled() ? 0.0 : 0.34
                              delay:0.02
                            options:UIViewAnimationOptionCurveEaseInOut
                         animations:^{
            snapshot.alpha = 0.0;
            snapshot.transform = CGAffineTransformMakeScale(1.06, 1.06);
        } completion:^(BOOL finished) {
            [snapshot removeFromSuperview];
            if (completion) ((void (^)(void))completion)();
        }];
    };
    BOOL result = ((BOOL(*)(id,SEL,id,BOOL,id))g_sbh_present_pod_original)(self, cmd, category, NO, finish);
    if (!result && snapshot) [snapshot removeFromSuperview];
    CLOG("[library] animated pod presentation result=%d", (int)result);
    return result;
}
static void sbh_install_library_animation_hooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class libraryClass = NSClassFromString(@"SBHLibraryViewController");
        SEL selector = sel_registerName("presentPodWithCategory:animated:completion:");
        Method method = libraryClass ? class_getInstanceMethod(libraryClass, selector) : NULL;
        if (method) {
            g_sbh_present_pod_original = method_getImplementation(method);
            method_setImplementation(method, (IMP)sbh_present_pod_animated);
            CLOG("[library] installed animated pod presentation hook");
        }
    });
}

static id sbh_create_native_library(id model, id iconManager, id layoutProvider, id imageCache) {
    Class sourceClass = NSClassFromString(@"SBHLibraryCategoryMapProviderDefaultSource");
    Class providerClass = NSClassFromString(@"SBHLibraryCategoryMapProvider");
    Class libraryClass = NSClassFromString(@"SBHLibraryViewController");
    if (!sourceClass || !providerClass || !libraryClass || !model) {
        CLOG("[library] classes unavailable source=%p provider=%p library=%p model=%p",
             sourceClass, providerClass, libraryClass, model);
        return nil;
    }
    id source = nil;
    @try { source = ((id(*)(id,SEL,id))objc_msgSend)([sourceClass alloc], sel_registerName("initWithIconModel:"), model); }
    @catch (NSException *e) { CLOG("[library] source init threw %s", e.reason.UTF8String); }
    if (!source) { CLOG("[library] source init returned nil"); return nil; }
    id provider = nil;
    @try { provider = ((id(*)(id,SEL,id))objc_msgSend)([providerClass alloc], sel_registerName("initWithSource:"), source); }
    @catch (NSException *e) { CLOG("[library] provider init threw %s", e.reason.UTF8String); }
    if (!provider) { CLOG("[library] provider init returned nil"); return nil; }
    id library = nil;
    @try { library = ((id(*)(id,SEL,id))objc_msgSend)([libraryClass alloc], sel_registerName("initWithCategoryMapProvider:"), provider); }
    @catch (NSException *e) { CLOG("[library] library init threw %s", e.reason.UTF8String); }
    if (!library) { CLOG("[library] library init returned nil"); return nil; }
    sbh_set_object(library, "setListLayoutProvider:", layoutProvider);
    sbh_set_object(library, "setIconViewProvider:", iconManager);
    sbh_set_object(library, "setIconModel:", model);
    sbh_set_object(library, "setIconImageCache:", imageCache);
    id initialMap = sbh_home_object(provider, "libraryCategoryMap");
    // The default category source needs real LaunchServices category metadata.
    // App-local bundles do not have that metadata, so seed a native mutable
    // category map with the local app identifiers. This is still the native
    // SBHLibrary data model, not a replacement view.
    Class mapClass = NSClassFromString(@"SBHLibraryMutableCategoryMap");
    Class identifierClass = NSClassFromString(@"SBHLibraryCategoryIdentifier");
    if (mapClass && identifierClass) {
        id categoryIdentifier = nil;
        SEL makeCategory = sel_registerName("categoryWithLocalizedDisplayName:categoryID:categoryIndex:");
        if ([identifierClass respondsToSelector:makeCategory]) {
            @try { categoryIdentifier = ((id(*)(id,SEL,id,NSUInteger,NSInteger))objc_msgSend)(
                identifierClass, makeCategory, @"KAGURA Apps", (NSUInteger)1, (NSInteger)0); }
            @catch (NSException *e) { CLOG("[library] category identifier threw %s", e.reason.UTF8String); }
        }
        if (categoryIdentifier) {
            id map = nil;
            @try { map = ((id(*)(id,SEL))objc_msgSend)([mapClass alloc], sel_registerName("init")); }
            @catch (NSException *e) { CLOG("[library] mutable map init threw %s", e.reason.UTF8String); }
            if (map) {
                SEL addCategory = sel_registerName("addCategoryIdentifier:");
                SEL setLocalized = sel_registerName("setLocalizedCategoryName:forCategoryIdentifier:");
                SEL addApp = sel_registerName("addApplicationIdentifier:forCategoryIdentifier:");
                @try {
                    ((void(*)(id,SEL,id))objc_msgSend)(map, addCategory, categoryIdentifier);
                    ((void(*)(id,SEL,id,id))objc_msgSend)(map, setLocalized, @"KAGURA Apps", categoryIdentifier);
                    for (NSString *bundleID in g_sbh_guest_catalog.allKeys)
                        ((void(*)(id,SEL,id,id))objc_msgSend)(map, addApp, bundleID, categoryIdentifier);
                    id sorted = nil;
                    if ([map respondsToSelector:sel_registerName("sortedApplicationIdentifiersForCategoryIdentifier:")])
                        sorted = ((id(*)(id,SEL,id))objc_msgSend)(map, sel_registerName("sortedApplicationIdentifiersForCategoryIdentifier:"), categoryIdentifier);
                    CLOG("[library] seeded native category map apps=%lu sorted=%s", (unsigned long)g_sbh_guest_catalog.count,
                         [[sorted description] UTF8String] ?: "-");
                } @catch (NSException *e) { CLOG("[library] category map fill threw %s", e.reason.UTF8String); }
                sbh_set_object(library, "setLibraryCategoryMap:", map);
                if ([provider respondsToSelector:sel_registerName("overrideCategoryMapForTesting:")]) {
                    @try { ((void(*)(id,SEL,id))objc_msgSend)(provider, sel_registerName("overrideCategoryMapForTesting:"), map); }
                    @catch (NSException *e) { CLOG("[library] override category map threw %s", e.reason.UTF8String); }
                }
                initialMap = map;
            }
        }
    }
    if (initialMap) {
        sbh_set_object(library, "setLibraryCategoryMap:", initialMap);
        id cats = sbh_home_object(initialMap, "categoryIdentifiers");
        CLOG("[library] initial categoryMap=%p categories=%s", initialMap, [[cats description] UTF8String] ?: "-");
    }
    sbh_set_bool(library, "setAllowsBadging:", YES);
    KGLibraryBehaviorDelegate *delegate = [KGLibraryBehaviorDelegate new];
    sbh_set_object(library, "setBehaviorDelegate:", delegate);
    sbh_set_object(library, "setIconViewDelegate:", iconManager);
    @try { if ([provider respondsToSelector:sel_registerName("addObserver:")])
        ((void(*)(id,SEL,id))objc_msgSend)(provider, sel_registerName("addObserver:"), library); }
    @catch (NSException *e) { CLOG("[library] provider observer threw %s", e.reason.UTF8String); }
    // Native category generation is asynchronous. Request a refresh immediately;
    // the library observes the provider and reloads when the map arrives.
    SEL refresh = sel_registerName("requestLibraryCategoryMapRefreshWithOptions:reason:");
    if ([provider respondsToSelector:refresh]) {
        @try {
            ((void(*)(id,SEL,NSUInteger,id))objc_msgSend)(provider, refresh, (NSUInteger)0, @"KAGURA App Library");
            CLOG("[library] category refresh requested");
        } @catch (NSException *e) { CLOG("[library] category refresh threw %s", e.reason.UTF8String); }
    }
    sbh_install_library_animation_hooks();
    g_sbh_native_library = library;
    g_sbh_native_library_provider = provider;
    g_sbh_native_library_source = source;
    g_sbh_native_library_delegate = delegate;
    CLOG("[library] created source=%p provider=%p library=%p", source, provider, library);
    return library;
}

static void sbh_refresh_native_library(id model) {
    id library = g_sbh_native_library;
    if (!library || !model) return;
    id map = sbh_home_object(g_sbh_native_library_provider, "libraryCategoryMap");
    id pod = sbh_home_object(library, "podFolderViewController");
    id dataSource = sbh_home_object(pod, "dataSource");
    id icons = nil;
    if (g_sbh_icon_repository) @try { icons = ((id(*)(id,SEL))objc_msgSend)(g_sbh_icon_repository, sel_registerName("icons")); } @catch (NSException *e) {}
    if (![icons count]) @try { icons = ((id(*)(id,SEL))objc_msgSend)(model, sel_registerName("icons")); } @catch (NSException *e) {}
    CLOG("[library] refresh model=%p icons=%lu map=%p pod=%p dataSource=%p",
         model, (unsigned long)[icons count], map, pod, dataSource);
    UIView *libView = [library isKindOfClass:UIViewController.class] ? ((UIViewController *)library).view : nil;
    int iconViewCount = 0;
    NSMutableArray *viewStack = libView ? [NSMutableArray arrayWithObject:libView] : [NSMutableArray array];
    while (viewStack.count) {
        UIView *v = viewStack.lastObject; [viewStack removeLastObject];
        if ([v isKindOfClass:NSClassFromString(@"SBIconView")]) iconViewCount++;
        [viewStack addObjectsFromArray:v.subviews];
    }
    id dsCats = sbh_home_object(dataSource, "categoryIdentifiers");
    CLOG("[library] libraryView=%p iconViews=%d dataSourceCats=%lu provider=%s", libView, iconViewCount,
         (unsigned long)[dsCats count], [[[library valueForKey:@"iconViewProvider"] description] UTF8String] ?: "-");
    for (id icon in (icons ?: @[])) {
        NSString *leaf = sbh_home_object(icon, "leafIdentifier");
        NSString *appID = sbh_home_object(icon, "applicationBundleIdentifier");
        CLOG("[library] model icon %s class=%s leaf=%s app=%s", [[icon description] UTF8String] ?: "-",
             class_getName([icon class]), leaf.UTF8String ?: "-", appID.UTF8String ?: "-");
        break;
    }
    if ([dsCats count]) {
        id firstCat = dsCats[0];
        id sorted = sbh_home_object(map, "sortedApplicationIdentifiersForCategoryIdentifier:");
        if ([map respondsToSelector:sel_registerName("sortedApplicationIdentifiersForCategoryIdentifier:")])
            sorted = ((id(*)(id,SEL,id))objc_msgSend)(map, sel_registerName("sortedApplicationIdentifiersForCategoryIdentifier:"), firstCat);
        CLOG("[library] first category=%s sorted=%s", [[firstCat description] UTF8String] ?: "-",
             [[sorted description] UTF8String] ?: "-");
    }
    if (dataSource && map && [dataSource respondsToSelector:sel_registerName("reloadDataSourceUsingIcons:categoryMap:")]) {
        @try {
            id iconSet = [icons isKindOfClass:NSSet.class] ? icons : [NSSet setWithArray:icons ?: @[]];
            ((void(*)(id,SEL,id,id))objc_msgSend)(dataSource, sel_registerName("reloadDataSourceUsingIcons:categoryMap:"),
                iconSet, map);
            CLOG("[library] dataSource reloaded with icons");
            if (pod && [pod respondsToSelector:sel_registerName("_reloadAppIcons")])
                @try { ((void(*)(id,SEL))objc_msgSend)(pod, sel_registerName("_reloadAppIcons")); } @catch (NSException *e) {}
        } @catch (NSException *e) { CLOG("[library] dataSource reload threw %s", e.reason.UTF8String); }
    }
    if (pod && map && [pod respondsToSelector:sel_registerName("setLibraryCategoryMap:")])
        @try { ((void(*)(id,SEL,id))objc_msgSend)(pod, sel_registerName("setLibraryCategoryMap:"), map); } @catch (NSException *e) {}
    if ([library respondsToSelector:sel_registerName("layoutIconListsWithAnimationType:forceRelayout:")])
        @try { ((void(*)(id,SEL,NSInteger,BOOL))objc_msgSend)(library, sel_registerName("layoutIconListsWithAnimationType:forceRelayout:"), (NSInteger)0, YES); }
        @catch (NSException *e) { CLOG("[library] layout threw %s", e.reason.UTF8String); }
}

static BOOL sbh_present_native_library(UIViewController *presenter) {
    id library = g_sbh_native_library;
    if (!library) { CLOG("[library] no native library"); return NO; }
    if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("presentLibraryAnimated:completion:")]) {
        @try {
            ((void(*)(id,SEL,BOOL,id))objc_msgSend)(g_sbh_rfc, sel_registerName("presentLibraryAnimated:completion:"), YES, nil);
            CLOG("[library] presentLibraryAnimated requested");
            return YES;
        } @catch (NSException *e) { CLOG("[library] present threw %s", e.reason.UTF8String); }
    }
    if ([library isKindOfClass:UIViewController.class] && presenter) {
        @try {
            [(UIViewController *)library setModalPresentationStyle:UIModalPresentationFullScreen];
            [presenter presentViewController:(UIViewController *)library animated:YES completion:nil];
            CLOG("[library] modal presentation requested");
            return YES;
        } @catch (NSException *e) { CLOG("[library] modal present threw %s", e.reason.UTF8String); }
    }
    return NO;
}

static void sbh_install_catalog_buttons(UIView *host, UIViewController *presenter, UIWindowScene *scene) {
    if (!host || !presenter) return;
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisHorizontal;
    stack.spacing = 8;
    stack.distribution = UIStackViewDistributionFillEqually;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    NSArray *titles = @[@"検索", @"一覧", @"切替"];
    NSArray *symbols = @[@"magnifyingglass", @"square.grid.2x2", @"rectangle.on.rectangle"];
    for (NSUInteger i = 0; i < titles.count; i++) {
        UIButtonConfiguration *configuration = [UIButtonConfiguration tintedButtonConfiguration];
        configuration.title = titles[i];
        configuration.image = [UIImage systemImageNamed:symbols[i]];
        configuration.imagePadding = 5;
        configuration.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
        configuration.baseBackgroundColor = [UIColor colorWithWhite:0.5 alpha:0.28];
        configuration.baseForegroundColor = UIColor.whiteColor;
        configuration.contentInsets = NSDirectionalEdgeInsetsMake(9, 10, 9, 10);
        UIButton *button = [UIButton buttonWithConfiguration:configuration primaryAction:nil];
        button.translatesAutoresizingMaskIntoConstraints = NO;
        button.titleLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
        button.titleLabel.adjustsFontSizeToFitWidth = YES;
        button.titleLabel.minimumScaleFactor = 0.70;
        button.titleLabel.numberOfLines = 1;
        button.backgroundColor = [UIColor colorWithWhite:0.12 alpha:0.26];
        button.layer.cornerRadius = 22;
        button.layer.cornerCurve = kCACornerCurveContinuous;
        button.clipsToBounds = YES;
        button.accessibilityLabel = i == 0 ? @"KAGURAのアプリを検索" : i == 1 ? @"KAGURA App Library" : @"KAGURA App Switcher";
        button.accessibilityHint = i == 0 ? @"インストール済みのローカルアプリを検索します" : i == 1 ? @"最後のページのApp Libraryを開きます" : @"実行中と最近のアプリを切り替えます";
        __weak typeof(presenter) weakPresenter = presenter;
        [button addAction:[UIAction actionWithHandler:^(__kindof UIAction *action) {
            CLOG("[catalog] button %lu action", (unsigned long)i);
            if (i == 2) {
                extern void KGGuestUIShowAppSwitcherForTest(void);
                KGGuestUIShowAppSwitcherForTest();
            } else if (i == 1) {
                BOOL onTrailing = NO;
                if (g_sbh_root_folder_view && [g_sbh_root_folder_view respondsToSelector:sel_registerName("isOnTrailingCustomPage")])
                    onTrailing = ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_root_folder_view, sel_registerName("isOnTrailingCustomPage"));
                if (onTrailing && g_sbh_floating_dock && [g_sbh_floating_dock respondsToSelector:sel_registerName("dismissLibraryForIconManager:windowScene:animated:")])
                    ((void(*)(id,SEL,id,id,BOOL))objc_msgSend)(g_sbh_floating_dock, sel_registerName("dismissLibraryForIconManager:windowScene:animated:"), g_sbh_icon_manager, scene, YES);
                else if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("presentTrailingCustomViewWithCompletion:")])
                    ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, sel_registerName("presentTrailingCustomViewWithCompletion:"), nil);
                else
                    sbh_present_native_library(weakPresenter);
            } else {
                sbh_present_catalog(weakPresenter, NO, scene);
            }
        }] forControlEvents:UIControlEventTouchUpInside];
        [stack addArrangedSubview:button];
    }
    // A normal subview of the home view can be covered by SpringBoardHome's
    // page list for hit testing. The buttons are therefore visual-only; the
    // home tap recognizer maps the bottom strip to the three actions. This
    // avoids a separate key window swallowing touches on the Dock/page.
    [host addSubview:stack];
    [host bringSubviewToFront:stack];
    stack.userInteractionEnabled = NO;
    g_sbh_catalog_buttons = stack;
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:host.centerXAnchor],
        [stack.bottomAnchor constraintEqualToAnchor:host.safeAreaLayoutGuide.bottomAnchor constant:-122],
        [stack.heightAnchor constraintEqualToConstant:44],
        [stack.widthAnchor constraintEqualToConstant:356],
    ]];
    if (KGRGetenv("KAGURA_CATALOG_TEST")) {
        BOOL library = !strcmp(KGRGetenv("KAGURA_CATALOG_TEST"), "library");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_present_catalog(presenter, library, scene);
        });
    }
    CLOG("[catalog] search/library/switcher controls installed");
}

void KGSBHSetCatalogVisible(int visible) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_sbh_catalog_buttons) return;
        g_sbh_catalog_buttons.hidden = visible ? NO : YES;
        if (visible) {
            [g_sbh_catalog_buttons.superview bringSubviewToFront:g_sbh_catalog_buttons];
        }
    });
}

static void sbh_set_guest_target_from_env(void) {
    const char* t = KGRGetenv("KAGURA_GUEST_TARGET");   // "NewTerm.app:NewTermData:NewTerm"
    if (!t || !t[0]) return;
    NSString* s = [NSString stringWithUTF8String:t];
    NSArray<NSString*>* parts = [s componentsSeparatedByString:@":"];
    extern void KGGuestUISetLaunchTarget(const char* appName, const char* containerUUID, const char* displayName);
    KGGuestUISetLaunchTarget(parts.count > 0 ? [(NSString*)parts[0] UTF8String] : NULL,
                              parts.count > 1 ? [(NSString*)parts[1] UTF8String] : NULL,
                              parts.count > 2 ? [(NSString*)parts[2] UTF8String] : NULL);
}
static id sbh_lv_model(UIView* lv) { @try { return ((id(*)(id,SEL))objc_msgSend)(lv, sel_registerName("model")); } @catch (NSException* e) { return nil; } }
static void sbh_strip_drag_interactions(UIView* v) {
    Class di = NSClassFromString(@"UIDragInteraction");
    for (id it in [v.interactions copy]) if (di && [it isKindOfClass:di]) [v removeInteraction:it];
    for (UIView* sv in v.subviews) sbh_strip_drag_interactions(sv);
}

// ---------------------------------------------------------------------------------------------
// Icon taps: a touch at an icon's centre is delivered to the SBIconView itself, and the tap
// recogniser on the home view above it does not win there (verified on device:
// `hit=SBIconView underHv=1`). Every SBIconView therefore gets its own tap recogniser — added when
// it moves into a window, plus a sweep over the icons that are already placed.
// ---------------------------------------------------------------------------------------------
@interface KGIconTapGesture : UITapGestureRecognizer
@end
@implementation KGIconTapGesture
@end

static __weak id g_sbh_scene_delegate = nil;

static BOOL sbh_is_library_icon_view(UIView *view) {
    for (UIView *candidate = view; candidate; candidate = candidate.superview) {
        NSString *name = NSStringFromClass(candidate.class) ?: @"";
        if ([name containsString:@"Library"] || [name containsString:@"Pod"]) return YES;
        if ([candidate isKindOfClass:UIWindow.class]) break;
    }
    return NO;
}
static BOOL sbh_is_state_ignored_identifier(NSString *identifier) {
    return identifier.length && [g_sbh_state_ignored_ids containsObject:identifier];
}
static void sbh_hide_state_ignored_views(UIView *rootView) {
    Class icvClass = NSClassFromString(@"SBIconView");
    if (!rootView || !icvClass) return;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:rootView];
    while (stack.count) {
        UIView *view = stack.lastObject; [stack removeLastObject];
        if ([view isKindOfClass:icvClass] && !sbh_is_library_icon_view(view)) {
            NSString *identifier = sbh_icon_bundle_id(sbh_icv_icon(view));
            if (sbh_is_state_ignored_identifier(identifier)) view.hidden = YES;
        }
        [stack addObjectsFromArray:view.subviews];
    }
}
static void sbh_augment_icon_view(UIView* icv) {
    if (!icv || !g_sbh_scene_delegate) return;
    NSString *ignoredID = sbh_icon_bundle_id(sbh_icv_icon(icv));
    if (!sbh_is_library_icon_view(icv) && sbh_is_state_ignored_identifier(ignoredID)) {
        icv.hidden = YES;
        CLOG("[home-hidden] hid ignored icon view %s before restore", ignoredID.UTF8String);
        return;
    }
    if (g_sbh_native_icon_input) {
        // Remove only recognizers owned by this host; never alter UIKit's or a
        // tweak's recognizers, failure relationships, tap counts or hit regions.
        for (UIGestureRecognizer *gesture in [icv.gestureRecognizers copy])
            if ([gesture isKindOfClass:KGIconTapGesture.class]) [icv removeGestureRecognizer:gesture];
        static char tracedKey;
        static int tracedViews;
        if (KGRGetenv("KAGURA_NATIVE_INPUT_TRACE") && tracedViews < 4 &&
            !objc_getAssociatedObject(icv, &tracedKey)) {
            objc_setAssociatedObject(icv, &tracedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            tracedViews++;
            for (NSString *name in @[@"delegate", @"actionDelegate", @"behaviorDelegate", @"dragDelegate", @"tapGestureRecognizer"]) {
                id value = sbh_home_object(icv, name.UTF8String);
                CLOG("[native-input] view=%p %s=%s", icv, name.UTF8String,
                    value ? class_getName(object_getClass(value)) : "nil");
            }
            NSMutableArray *gestures = [NSMutableArray array];
            for (UIGestureRecognizer *gesture in icv.gestureRecognizers)
                [gestures addObject:NSStringFromClass(gesture.class) ?: @"?"];
            CLOG("[native-input] view=%p gestures=%s", icv,
                gestures.count ? [gestures componentsJoinedByString:@","].UTF8String : "-");
        }
        return;
    }
    for (UIGestureRecognizer* g in icv.gestureRecognizers) {
        if ([g isKindOfClass:[KGIconTapGesture class]]) return;
    }
    KGIconTapGesture* t = [[KGIconTapGesture alloc] initWithTarget:g_sbh_scene_delegate action:@selector(sbhIconTap:)];
    t.cancelsTouchesInView = NO;
    t.delegate = (id<UIGestureRecognizerDelegate>)g_sbh_scene_delegate;
    [icv addGestureRecognizer:t];
    CLOG("[sbhome] icon tap gesture added to %s", class_getName([icv class]));
}

static void sbh_augment_all_icon_views(UIView* rootView) {
    Class icvClass = NSClassFromString(@"SBIconView");
    if (!rootView || !icvClass) return;
    NSMutableArray* stack = [NSMutableArray arrayWithObject:rootView];
    int n = 0;
    while (stack.count) {
        UIView* v = stack.lastObject; [stack removeLastObject];
        if ([v isKindOfClass:icvClass]) { sbh_augment_icon_view(v); n++; }
        [stack addObjectsFromArray:v.subviews];
    }
    if (n) CLOG("[sbhome] icon sweep: %d icon views", n);
}

static IMP o_icv_didMove;
static void h_icv_didMove(UIView* self, SEL _cmd) {
    if (o_icv_didMove) ((void(*)(id,SEL))o_icv_didMove)(self, _cmd);
    if (g_sbh_scene_delegate && self.window) sbh_augment_icon_view(self);
}
static void sbh_install_icon_tap_hook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class icv = NSClassFromString(@"SBIconView");
        if (!icv) { CLOG("[sbhome] no SBIconView for icon tap hook"); return; }
        if (KGReplaceInstanceMethod(icv, sel_registerName("didMoveToWindow"),
                                    (IMP)h_icv_didMove, &o_icv_didMove, "v@:")) {
            CLOG("[sbhome] SBIconView scoped didMoveToWindow observer installed");
        } else {
            CLOG("[sbhome] SBIconView didMoveToWindow missing/incompatible");
        }
    });
}

// Explicit separation of manual and automated input. Native UIDragInteraction is
// only selected for a manual-touch session; automated HID sessions use the
// deterministic custom path so a test harness can never be confused with a
// real finger drag.
static BOOL sbh_editing_now(void);
static BOOL sbh_icon_tap_is_close_box(UIView *iconView, CGPoint localPoint) {
    if (!sbh_editing_now()) return NO;
    id icon = sbh_icv_icon(iconView);
    NSString *className = icon ? NSStringFromClass([icon class]) : @"";
    if ([className containsString:@"Folder"]) return NO;
    // SpringBoardHome draws the close box at the icon view's top-left corner.
    // The list view (not the close box) receives the touch, so use geometry.
    return localPoint.x >= -14.0 && localPoint.x <= 14.0 &&
           localPoint.y >= -14.0 && localPoint.y <= 14.0;
}

static BOOL sbh_editing_now(void) {
    @try {
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("isEditing")])
            return ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("isEditing"));
        if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("isEditing")])
            return ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("isEditing"));
    } @catch (NSException *e) {}
    return NO;
}

static void sbh_leave_editing(void) {
    @try {
        if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
            ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), NO);
        if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("setEditing:animated:")])
            ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(g_sbh_rfc, sel_registerName("setEditing:animated:"), NO,
                !UIAccessibilityIsReduceMotionEnabled());
    } @catch (NSException *e) { CLOG("[sbhome] leave editing threw %s", e.reason.UTF8String); }
}

static BOOL sbh_native_background_busy(void) {
    // Query the native state instead of inferring a drag from touch count or
    // custom recognizers. Recheck on recognition as a drag may start mid-tap.
    id dragManager = sbh_home_object(g_sbh_icon_manager, "iconDragManager");
    id targets[] = { g_sbh_icon_manager, dragManager, dragManager };
    const char *names[] = { "hasOpenFolder", "isTrackingActiveOrDroppingIconDrags", "isIconDragging" };
    BOOL folderOpen = NO, dragging = NO;
    for (unsigned i = 0; i < 3; i++) {
        SEL selector = sel_registerName(names[i]);
        Method method = class_getInstanceMethod(object_getClass(targets[i]), selector);
        if (method && KGMethodSignaturesMatch(method_getTypeEncoding(method), "B@:") &&
            ((BOOL(*)(id,SEL))objc_msgSend)(targets[i], selector)) {
            if (i == 0) folderOpen = YES;
            else dragging = YES;
        }
    }
    return !KGHomeBackgroundMayEndEditing(YES, folderOpen, dragging);
}

static BOOL sbh_icon_content_hit(UIView *iconView, CGPoint localPoint) {
    // SBIconView's 64x64 cell includes transparent padding. Use the rendered
    // image (inset) and the label as the activation area, not the whole cell.
    BOOL sawImage = NO;
    NSMutableArray *stack = [NSMutableArray arrayWithArray:iconView.subviews];
    while (stack.count) {
        UIView *view = stack.lastObject; [stack removeLastObject];
        NSString *name = NSStringFromClass(view.class) ?: @"";
        CGPoint point = [view convertPoint:localPoint fromView:iconView];
        if ([name containsString:@"Legibility"] || [name containsString:@"Label"]) {
            if (CGRectContainsPoint(view.bounds, point)) return YES;
        }
        if ([name containsString:@"IconImageView"] || [name containsString:@"IconLayerView"]) {
            sawImage = YES;
            CGFloat insetX = view.bounds.size.width * 0.14;
            CGFloat insetY = view.bounds.size.height * 0.14;
            if (CGRectContainsPoint(CGRectInset(view.bounds, insetX, insetY), point)) return YES;
        }
        [stack addObjectsFromArray:view.subviews];
    }
    if (sawImage) return NO;
    CGFloat insetX = iconView.bounds.size.width * 0.14;
    CGFloat insetY = iconView.bounds.size.height * 0.14;
    return CGRectContainsPoint(CGRectInset(iconView.bounds, insetX, insetY), localPoint);
}

static BOOL sbh_drag_mode_native(void) {
    const char *mode = KGRGetenv("KAGURA_DRAG_MODE");
    if (mode && !strcmp(mode, "native")) return YES;
    if (mode && !strcmp(mode, "custom")) return NO;
    if (KGRGetenv("KAGURA_NATIVE_DRAG")) return YES;
    if (KGRGetenv("KAGURA_CUSTOM_DRAG")) return NO;
    if (KGRGetenv("KAGURA_AUTOMATED_TOUCH")) return NO;
    if (KGRGetenv("KAGURA_MANUAL_TOUCH")) return YES;
    // Native drag is the default now that the drag hooks are type-safe and
    // performIconDrop receives its full argument list. Automated HID can still
    // opt into the deterministic path with KAGURA_AUTOMATED_TOUCH=1.
    return YES;
}

@implementation KGShowSceneDelegate
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)recognizer shouldReceiveTouch:(UITouch *)touch {
    if (!g_sbh_native_icon_input || !objc_getAssociatedObject(recognizer, &g_sbh_catalog_input_key)) return YES;
    if (sbh_native_background_busy()) return NO;
    // Keep native icon/folder actions untouched. The host additionally owns
    // dismissal when a new tap starts on the empty home while already editing.
    UIStackView *controls = (UIStackView *)g_sbh_catalog_buttons;
    for (UIView *view = touch.view; view; view = view.superview)
        if ([view isKindOfClass:NSClassFromString(@"SBIconView")]) return NO;
    CGPoint point = [touch locationInView:recognizer.view];
    for (UIView *button in controls.hidden ? @[] : controls.arrangedSubviews) {
        CGRect frame = [button convertRect:button.bounds toView:recognizer.view];
        if (CGRectContainsPoint(CGRectInset(frame, -4, -4), point)) return YES;
    }
    for (UIView *view = touch.view; view; view = view.superview)
        if ([view isKindOfClass:UIControl.class] || [view isKindOfClass:UITextView.class]) return NO;
    return sbh_editing_now() && !sbh_iconview_at(recognizer.view, point);
}
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)otherGestureRecognizer {
    // Never starve SpringBoardHome's own long-press/drag recognizers.
    return YES;
}
- (void)sbhHomeLongPress:(UILongPressGestureRecognizer*)g {
    UIView* hv = g.view;
    CGPoint pt = [g locationInView:hv];
    if (g.state == UIGestureRecognizerStateBegan) {
        g_sbh_long_press_end_uptime = 0;
    } else if (g.state == UIGestureRecognizerStateEnded || g.state == UIGestureRecognizerStateCancelled) {
        // Suppress the synthetic tap that arrives on finger-up. Keying this to
        // the release time (not the press start) works for any hold duration.
        g_sbh_long_press_end_uptime = NSProcessInfo.processInfo.systemUptime;
    }
    BOOL nativeDrag = sbh_drag_mode_native();
    if (g.state == UIGestureRecognizerStateBegan)
        CLOG("[drag] lp began sbhome=%s native=%d", KGRGetenv("KAGURA_SBHOME") ?: "(null)", (int)nativeDrag);
    if (nativeDrag) {
        if (g.state == UIGestureRecognizerStateBegan) {
            if (class_getInstanceMethod(object_getClass(g_sbh_icon_manager), sel_registerName("setEditing:")))
                ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), YES);
            if (class_getInstanceMethod(object_getClass(g_sbh_rfc), sel_registerName("setEditing:animated:")))
                ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(g_sbh_rfc, sel_registerName("setEditing:animated:"), YES, !UIAccessibilityIsReduceMotionEnabled());
        }
        return; // Native SBIconDragManager owns all interactive model mutations.
    }
    if (g.state == UIGestureRecognizerStateBegan) {
        if (g_sbh_rfc) @try { ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(g_sbh_rfc, sel_registerName("setEditing:animated:"), YES, YES); } @catch (NSException* e) {}
        UIView* icv = sbh_iconview_at(hv, pt);
        if (!icv) { CLOG("[drag] begin: no icon at %.0f,%.0f", pt.x, pt.y); return; }
        UIView* lv = sbh_ancestor(icv, @"SBIconListView");
        id icon = sbh_icv_icon(icv);
        if (!icon || !lv) { CLOG("[drag] begin: missing icon/list"); return; }
        g_dv_srcIconView = icv; g_dv_srcList = lv; g_dv_srcModel = sbh_lv_model(lv); g_dv_srcIcon = icon;
        g_dv_hv = hv;
        CGPoint origin = [icv convertPoint:CGPointZero toView:hv];
        g_dv_grabOffset = CGPointMake(pt.x - origin.x, pt.y - origin.y);
        UIView* snap = [icv snapshotViewAfterScreenUpdates:NO];
        snap.frame = CGRectMake(origin.x, origin.y, icv.bounds.size.width, icv.bounds.size.height);
        snap.alpha = 0.85; snap.userInteractionEnabled = NO;
        [hv addSubview:snap]; g_dv_lifted = snap;
        icv.alpha = 0.3;
        CLOG("[drag] begin icon=%s", class_getName([icon class]));
        return;
    }
    if (!g_dv_lifted) return;
    if (g.state == UIGestureRecognizerStateChanged) {
        g_dv_lifted.center = CGPointMake(pt.x - g_dv_grabOffset.x + g_dv_lifted.bounds.size.width/2.0,
                                         pt.y - g_dv_grabOffset.y + g_dv_lifted.bounds.size.height/2.0);
        return;
    }
    if (g.state == UIGestureRecognizerStateEnded || g.state == UIGestureRecognizerStateCancelled) {
        UIView *dropSnapshot = g_dv_lifted;
        g_dv_lifted = nil;
        UIView* dstIcv = sbh_iconview_at(hv, pt);
        id dstIcon = dstIcv ? sbh_icv_icon(dstIcv) : nil;
        if (g_dv_srcIconView) g_dv_srcIconView.alpha = 1.0;
        if (g_dv_srcIcon) {
            UIView* dstList = dstIcv ? sbh_ancestor(dstIcv, @"SBIconListView") : nil;
            if (!dstList) dstList = sbh_icon_list_at_point(hv, pt);
            BOOL sameList = dstList && dstList == g_dv_srcList;
            if (dstIcon && dstIcon != g_dv_srcIcon && sameList) {
                [self sbhFolderFromIcon:g_dv_srcIcon andIcon:dstIcon];
            } else {
                [self sbhMoveIcon:g_dv_srcIcon toListView:dstList atPoint:pt];
            }
        }
        if (dropSnapshot) {
            if (UIAccessibilityIsReduceMotionEnabled()) {
                [dropSnapshot removeFromSuperview];
            } else {
                [UIView animateWithDuration:0.22 delay:0 options:UIViewAnimationOptionCurveEaseOut animations:^{
                    dropSnapshot.center = pt;
                    dropSnapshot.alpha = 0.0;
                    dropSnapshot.transform = CGAffineTransformMakeScale(0.86, 0.86);
                } completion:^(BOOL finished) {
                    [dropSnapshot removeFromSuperview];
                }];
            }
        }
        g_dv_srcIconView = nil; g_dv_srcList = nil; g_dv_srcModel = nil; g_dv_srcIcon = nil;
        @try { [hv setNeedsLayout]; [hv layoutIfNeeded]; } @catch (NSException* e) {}
    }
}
- (void)sbhIconTap:(UITapGestureRecognizer*)g {
    if (g_sbh_native_icon_input) return;
    UIView* icv = g.view;
    CGPoint local = [g locationInView:icv];
    if (sbh_editing_now() && sbh_icon_tap_is_close_box(icv, local)) {
        CLOG("[uninstall] icon-gesture close-box tap");
        sbh_icon_close_box_tapped(nil, NULL, icv);
        return;
    }
    if (!sbh_icon_content_hit(icv, local)) {
        CLOG("[tap] ignored icon padding");
        return;
    }
    if ([self sbhOpenFolderForIconView:icv]) return;
    sbh_launch_guest_from_icon_view(icv, "legacy-input");
}
- (BOOL)sbhFolderIsOpen {
    // Use the actual presented folder view. The manager's openedFolder
    // properties can remain non-nil during/after the close transition, which
    // previously left the search controls hidden on the home screen.
    Class folderViewClass = NSClassFromString(@"SBFolderView");
    UIView *rootView = g_sbh_homeView.window ?: g_sbh_homeView;
    if (!folderViewClass || !rootView) return NO;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:rootView];
    while (stack.count) {
        UIView *view = stack.lastObject; [stack removeLastObject];
        if ([view isKindOfClass:folderViewClass] && !view.hidden && view.alpha > 0.05 && view.window)
            return YES;
        [stack addObjectsFromArray:view.subviews];
    }
    return NO;
}
- (void)sbhUpdateCatalogVisibility {
    if (!g_sbh_catalog_buttons) return;
    // A folder temporarily covers the home view. Hide the controls during the
    // transition, then restore them; a persistent openedFolder flag must not
    // leave search/library inaccessible after the folder closes.
    g_sbh_catalog_buttons.hidden = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.9 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        (void)weakSelf;
        if ([KGGuestHost shared].guestRunning) return;
        g_sbh_catalog_buttons.hidden = NO;
        [g_sbh_catalog_buttons.superview bringSubviewToFront:g_sbh_catalog_buttons];
    });
}
- (BOOL)sbhOpenFolderForIconView:(UIView *)iconView {
    id icon = sbh_icv_icon(iconView);
    if (!icon) return NO;
    NSString *className = NSStringFromClass([icon class]) ?: @"";
    if (![className containsString:@"Folder"]) return NO;
    id folder = sbh_home_object(icon, "folder");
    CLOG("[folder-open] icon=%s folder=%s", className.UTF8String, folder ? class_getName([folder class]) : "-");
    if (g_sbh_catalog_buttons) {
        g_sbh_catalog_buttons.hidden = YES;
        // The folder transition is asynchronous. Re-evaluate after it settles; the
        // manager's openedFolder property is the authoritative signal.
        __weak typeof(self) weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [weakSelf sbhUpdateCatalogVisibility];
        });
    }
    // SBHIconManager performs the transition; location is the icon's grid
    // location context (0 = current root folder list, which is correct for a
    // home-screen folder icon).
    SEL openIcon = sel_registerName("openFolderIcon:location:animated:withCompletion:");
    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:openIcon]) {
        NSMethodSignature *signature = [g_sbh_icon_manager methodSignatureForSelector:openIcon];
        NSInvocation *call = [NSInvocation invocationWithMethodSignature:signature];
        call.target = g_sbh_icon_manager; call.selector = openIcon;
        NSUInteger location = 0;
        BOOL animated = !UIAccessibilityIsReduceMotionEnabled();
        id completion = nil;
        @try {
            [call setArgument:&icon atIndex:2];
            [call setArgument:&location atIndex:3];
            [call setArgument:&animated atIndex:4];
            [call setArgument:&completion atIndex:5];
            [call invoke];
            CLOG("[folder-open] SBHIconManager openFolderIcon ok");
            return YES;
        } @catch (NSException *e) { CLOG("[folder-open] openFolderIcon threw %s", e.reason.UTF8String); }
    }
    NSMutableArray *targets = [NSMutableArray array];
    if (g_sbh_rfc) [targets addObject:g_sbh_rfc];
    if (g_sbh_icon_manager) [targets addObject:g_sbh_icon_manager];
    for (id target in targets) {
        for (NSString *name in @[@"presentFolderForIcon:location:animated:completion:", @"openFolder:animated:", @"openFolder:", @"presentFolder:animated:", @"pushFolder:animated:"]) {
            SEL selector = NSSelectorFromString(name);
            if (![target respondsToSelector:selector]) continue;
            NSMethodSignature *signature = [target methodSignatureForSelector:selector];
            NSInvocation *call = [NSInvocation invocationWithMethodSignature:signature];
            call.target = target; call.selector = selector;
            @try {
                [call setArgument:&icon atIndex:2];
                if (signature.numberOfArguments > 3) { NSUInteger location = 0; [call setArgument:&location atIndex:3]; }
                if (signature.numberOfArguments > 4) { BOOL animated = !UIAccessibilityIsReduceMotionEnabled(); [call setArgument:&animated atIndex:4]; }
                if (signature.numberOfArguments > 5) { id completion = nil; [call setArgument:&completion atIndex:5]; }
                [call invoke];
                CLOG("[folder-open] %s %s ok", class_getName([target class]), name.UTF8String);
                return YES;
            } @catch (NSException *e) { CLOG("[folder-open] %s %s threw %s", class_getName([target class]), name.UTF8String, e.reason.UTF8String); }
        }
    }
    return NO;
}

- (void)sbhMonitorTrailingLibraryPage {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [g_sbh_scene_delegate sbhMonitorTrailingLibraryPage];
    });
    if (!g_sbh_native_library || !g_sbh_root_folder_view || !g_sbh_icon_manager) return;
    BOOL onTrailing = NO;
    if ([g_sbh_root_folder_view respondsToSelector:sel_registerName("isOnTrailingCustomPage")])
        onTrailing = ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_root_folder_view, sel_registerName("isOnTrailingCustomPage"));
    if (!onTrailing) {
        g_sbh_library_page_presented = NO;
        return;
    }
    if (g_sbh_library_page_presented) return;
    g_sbh_library_page_presented = YES;
    if ([g_sbh_icon_manager respondsToSelector:sel_registerName("presentTrailingCustomViewWithCompletion:")]) {
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, sel_registerName("presentTrailingCustomViewWithCompletion:"), nil); }
        @catch (NSException *e) { CLOG("[library] trailing monitor threw %s", e.reason.UTF8String); }
    }
}

- (void)sbhLibraryPan:(UIPanGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateEnded) return;
    CGPoint translation = [gesture translationInView:gesture.view];
    if (translation.x < -40.0) {
        [self sbhLibrarySwipe:nil];
    } else if (translation.x > 40.0) {
        BOOL onTrailing = NO;
        if (g_sbh_root_folder_view && [g_sbh_root_folder_view respondsToSelector:sel_registerName("isOnTrailingCustomPage")])
            onTrailing = ((BOOL(*)(id,SEL))objc_msgSend)(g_sbh_root_folder_view, sel_registerName("isOnTrailingCustomPage"));
        if (onTrailing && g_sbh_floating_dock && [g_sbh_floating_dock respondsToSelector:sel_registerName("dismissLibraryForIconManager:windowScene:animated:")])
            ((void(*)(id,SEL,id,id,BOOL))objc_msgSend)(g_sbh_floating_dock, sel_registerName("dismissLibraryForIconManager:windowScene:animated:"),
                g_sbh_icon_manager, g_sbh_homeView.window.windowScene, YES);
    }
}

- (void)sbhLibrarySwipe:(UISwipeGestureRecognizer *)gesture {
    if (!g_sbh_native_library || !g_sbh_icon_manager) return;
    id rootLists = nil;
    @try { rootLists = ((id(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("rootFolder")); } @catch (NSException *e) {}
    id lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rootLists, sel_registerName("lists")); } @catch (NSException *e) {}
    NSInteger current = 0;
    if (g_sbh_root_folder_view && [g_sbh_root_folder_view respondsToSelector:sel_registerName("currentPageIndex")])
        current = ((NSInteger(*)(id,SEL))objc_msgSend)(g_sbh_root_folder_view, sel_registerName("currentPageIndex"));
    if (lists && current < (NSInteger)[lists count] - 1) return;
    if ([g_sbh_icon_manager respondsToSelector:sel_registerName("presentTrailingCustomViewWithCompletion:")]) {
        @try { ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager, sel_registerName("presentTrailingCustomViewWithCompletion:"), nil); }
        @catch (NSException *e) { CLOG("[library] swipe present threw %s", e.reason.UTF8String); }
    }
}

- (BOOL)sbhHandleCatalogTapAtPoint:(CGPoint)pt inView:(UIView *)hv {
    UIStackView *stack = (UIStackView *)g_sbh_catalog_buttons;
    if (!stack || stack.hidden) return NO;
    for (NSUInteger i = 0; i < stack.arrangedSubviews.count; i++) {
        UIView *button = stack.arrangedSubviews[i];
        CGRect frame = [button convertRect:button.bounds toView:hv];
        if (!CGRectContainsPoint(CGRectInset(frame, -4, -4), pt)) continue;
        CLOG("[catalog] tap control %lu", (unsigned long)i);
        if (i == 2) {
            extern void KGGuestUIShowAppSwitcherForTest(void);
            KGGuestUIShowAppSwitcherForTest();
        } else {
            UIViewController *presenter = hv.window.rootViewController;
            sbh_present_catalog(presenter, i == 1, hv.window.windowScene);
        }
        return YES;
    }
    return NO;
}

- (void)sbhHomeTap:(UITapGestureRecognizer*)g {    UIView* hv = g.view;
    if (g_sbh_native_icon_input) {
        if (g.state != UIGestureRecognizerStateRecognized) return;
        if (sbh_native_background_busy()) return;
        CGPoint point = [g locationInView:hv];
        if ([self sbhHandleCatalogTapAtPoint:point inView:hv]) return;
        if (sbh_editing_now() && !sbh_iconview_at(hv, point)) {
            CLOG("[native-edit] empty home tap -> leave editing");
            sbh_leave_editing();
        }
        return;
    }
    if (g_sbh_long_press_end_uptime > 0 &&
        NSProcessInfo.processInfo.systemUptime - g_sbh_long_press_end_uptime < 0.5) {
        // The tap recognizer can fire on finger-up after a long press. Do not
        // interpret that release as an "empty space" tap and leave editing.
        CLOG("[sbhome] tap suppressed after long press");
        return;
    }
    CGPoint pt = [g locationInView:hv];
    if ([self sbhHandleCatalogTapAtPoint:pt inView:hv]) return;
    UIView* icv = sbh_iconview_at(hv, pt);
    if (!icv) {
        UIView* hit = [hv hitTest:pt withEvent:nil];
        if (sbh_editing_now()) {
            UIView *closeIconView = sbh_close_box_icon_view(hit);
            if (closeIconView) {
                CLOG("[uninstall] home tap on close box (%s)", class_getName(closeIconView.class));
                sbh_icon_close_box_tapped(nil, NULL, closeIconView);
                return;
            }
            CLOG("[sbhome] empty tap -> leave editing mode");
            sbh_leave_editing();
            return;
        }
        CLOG("[guest] tap: no icon at %.0f,%.0f (hit=%s)", pt.x, pt.y, hit?class_getName([hit class]):"nil");
        return;
    }
    CGPoint local = [hv convertPoint:pt toView:icv];
    if (sbh_editing_now() && sbh_icon_tap_is_close_box(icv, local)) {
        CLOG("[uninstall] close-box tap on icon");
        sbh_icon_close_box_tapped(nil, NULL, icv);
        return;
    }
    // App/folder activation belongs to the SBIconView tap recogniser. If this
    // tap only hit the transparent padding around an icon, treat it as empty.
    if (!sbh_icon_content_hit(icv, local)) {
        CLOG("[tap] ignored icon padding");
        if (sbh_editing_now()) sbh_leave_editing();
        return;
    }
}
- (void)sbhMoveIcon:(id)icon toPoint:(CGPoint)ptInHv {
    UIView* lv = g_dv_srcList; id model = g_dv_srcModel;
    if (!lv || !model || !icon) return;
    CGPoint p = [lv convertPoint:ptInHv fromView:g_dv_hv ?: lv];
    NSArray* icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(model, sel_registerName("icons")); } @catch (NSException* e) {}
    NSUInteger idx = [icons count];
    double best = 1e18;
    for (UIView* sv in lv.subviews) {
        if (![sv isKindOfClass:NSClassFromString(@"SBIconView")]) continue;
        if (sv == g_dv_srcIconView) continue;
        CGPoint c = [sv convertPoint:CGPointMake(sv.bounds.size.width/2.0, sv.bounds.size.height/2.0) toView:lv];
        double dx = c.x - p.x, dy = c.y - p.y, d = dx*dx + dy*dy;
        if (d < best) { best = d; id svIcon = sbh_icv_icon(sv); NSUInteger i = [icons indexOfObject:svIcon]; if (i != NSNotFound) idx = (p.x < c.x) ? i : i + 1; }
    }
    CLOG("[drag] move icon -> index %lu (of %lu) in %s", (unsigned long)idx, (unsigned long)[icons count], class_getName([lv class]));
    NSUInteger src = [icons indexOfObject:icon];
    if (src != NSNotFound && src < idx) idx -= 1;
    @try {
        if ([model respondsToSelector:sel_registerName("removeIcon:")]) ((void(*)(id,SEL,id))objc_msgSend)(model, sel_registerName("removeIcon:"), icon);
        ((void(*)(id,SEL,id,unsigned long,NSUInteger))objc_msgSend)(model, sel_registerName("insertIcons:atIndex:options:"), @[icon], (unsigned long)idx, (NSUInteger)0);
    } @catch (NSException* e) { CLOG("[drag] move threw %s", e.reason.UTF8String); }
    if ([lv respondsToSelector:sel_registerName("reloadData")]) @try { ((void(*)(id,SEL))objc_msgSend)(lv, sel_registerName("reloadData")); } @catch (NSException* e) {}
    if ([lv respondsToSelector:sel_registerName("layoutIconsIfNeeded")]) @try { ((void(*)(id,SEL))objc_msgSend)(lv, sel_registerName("layoutIconsIfNeeded")); } @catch (NSException* e) {}
    [UIView animateWithDuration:UIAccessibilityIsReduceMotionEnabled() ? 0.0 : 0.24 animations:^{
        [lv setNeedsLayout]; [lv layoutIfNeeded];
    }];
    NSArray* after = nil; @try { after = ((id(*)(id,SEL))objc_msgSend)(model, sel_registerName("icons")); } @catch (NSException* e) {}
    CLOG("[drag] after move icons=%lu", (unsigned long)[after count]);
}
- (void)sbhMoveIcon:(id)icon toListView:(UIView *)dstList atPoint:(CGPoint)ptInHv {
    UIView* srcList = g_dv_srcList;
    id srcModel = g_dv_srcModel;
    if (!icon || !srcModel) return;
    if (!dstList || dstList == srcList) {
        [self sbhMoveIcon:icon toPoint:ptInHv];
        return;
    }
    id dstModel = sbh_lv_model(dstList);
    if (!dstModel) { [self sbhMoveIcon:icon toPoint:ptInHv]; return; }
    CGPoint p = [dstList convertPoint:ptInHv fromView:g_dv_hv ?: dstList];
    NSArray* dstIcons = nil; @try { dstIcons = ((id(*)(id,SEL))objc_msgSend)(dstModel, sel_registerName("icons")); } @catch (NSException* e) {}
    NSUInteger idx = [dstIcons count];
    double best = 1e18;
    for (UIView* sv in dstList.subviews) {
        if (![sv isKindOfClass:NSClassFromString(@"SBIconView")]) continue;
        CGPoint c = [sv convertPoint:CGPointMake(sv.bounds.size.width/2.0, sv.bounds.size.height/2.0) toView:dstList];
        double dx = c.x - p.x, dy = c.y - p.y, d = dx*dx + dy*dy;
        if (d < best) { best = d; id svIcon = sbh_icv_icon(sv); NSUInteger i = [dstIcons indexOfObject:svIcon]; if (i != NSNotFound) idx = (p.x < c.x) ? i : i + 1; }
    }
    CLOG("[drag] move icon across lists src=%s dst=%s index=%lu", class_getName(srcList.class), class_getName(dstList.class), (unsigned long)idx);
    @try {
        if ([srcModel respondsToSelector:sel_registerName("removeIcon:")])
            ((void(*)(id,SEL,id))objc_msgSend)(srcModel, sel_registerName("removeIcon:"), icon);
        else if ([srcModel respondsToSelector:sel_registerName("removeIcons:options:")])
            ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(srcModel, sel_registerName("removeIcons:options:"), @[icon], (NSUInteger)0);
        ((void(*)(id,SEL,id,NSUInteger,NSUInteger))objc_msgSend)(dstModel, sel_registerName("insertIcons:atIndex:options:"), @[icon], (NSUInteger)idx, (NSUInteger)0);
        CLOG("[drag] cross-list insert ok");
    } @catch (NSException* e) { CLOG("[drag] cross-list move threw %s", e.reason.UTF8String); }
    if ([srcList respondsToSelector:sel_registerName("reloadData")]) @try { ((void(*)(id,SEL))objc_msgSend)(srcList, sel_registerName("reloadData")); } @catch (NSException* e) {}
    if ([dstList respondsToSelector:sel_registerName("reloadData")]) @try { ((void(*)(id,SEL))objc_msgSend)(dstList, sel_registerName("reloadData")); } @catch (NSException* e) {}
    for (UIView* list in @[srcList, dstList]) {
        if ([list respondsToSelector:sel_registerName("layoutIconsIfNeeded")]) @try { ((void(*)(id,SEL))objc_msgSend)(list, sel_registerName("layoutIconsIfNeeded")); } @catch (NSException* e) {}
        [UIView animateWithDuration:UIAccessibilityIsReduceMotionEnabled() ? 0.0 : 0.24 animations:^{
            [list setNeedsLayout]; [list layoutIfNeeded];
        }];
    }
    sbh_save_home_state();
}

// Folder construction belongs to the active model, including its size classes.
static id sbh_make_private_folder(Class folderClass, NSString *uniqueID, NSString *name, NSUInteger maxLists) {
    (void)folderClass; (void)maxLists;
    SEL selector = sel_registerName("makeFolderWithDisplayName:uniqueIdentifier:");
    if (!g_sbh_model || !class_getInstanceMethod(object_getClass(g_sbh_model), selector)) {
        CLOG("[folder] active model has no folder factory");
        return nil;
    }
    @try {
        id folder = ((id(*)(id,SEL,id,id))objc_msgSend)(g_sbh_model, selector, name, uniqueID);
        CLOG("[folder] model factory model=%p folder=%p", g_sbh_model, folder);
        return folder;
    } @catch (NSException *e) { CLOG("[folder] model factory threw: %s", e.reason.UTF8String); }
    return nil;
}

- (void)sbhFolderFromIcon:(id)a andIcon:(id)b {
    Class folderClass = NSClassFromString(@"SBFolder");
    Class folderIconClass = NSClassFromString(@"SBFolderIcon");
    id sourceModel = g_dv_srcModel;
    if (!folderClass || !folderIconClass || !sourceModel || !a || !b) {
        CLOG("[folder] missing class/model/icon");
        return;
    }
    if (a == b) return;
    NSArray *sourceIcons = nil;
    @try { sourceIcons = ((id(*)(id,SEL))objc_msgSend)(sourceModel, sel_registerName("icons")); } @catch (NSException *e) {}
    NSUInteger idxA = [sourceIcons indexOfObject:a];
    NSUInteger idxB = [sourceIcons indexOfObject:b];
    sourceIcons = [sourceIcons copy];
    if (idxA == NSNotFound || idxB == NSNotFound) {
        CLOG("[folder] refusing cross-list/stale selection");
        return;
    }
    NSUInteger insertIndex = (idxA != NSNotFound && idxB != NSNotFound) ? MIN(idxA, idxB) : 0;
    CLOG("[folder] create source=%p icons=%lu idxA=%lu idxB=%lu", sourceModel,
         (unsigned long)[sourceIcons count], (unsigned long)idxA, (unsigned long)idxB);

    id folder = sbh_make_private_folder(folderClass,
        [NSString stringWithFormat:@"com.apple.springboard.folder.%@", NSUUID.UUID.UUIDString],
        @"Folder", 1);
    if (!folder) { CLOG("[folder] init returned nil"); return; }
    id parentFolder = nil;
    if (g_sbh_model && class_getInstanceMethod(object_getClass(g_sbh_model), sel_registerName("rootFolder")))
        parentFolder = ((id(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("rootFolder"));
    if (parentFolder && class_getInstanceMethod(object_getClass(folder), sel_registerName("setTreeParent:")))
        ((void(*)(id,SEL,id))objc_msgSend)(folder, sel_registerName("setTreeParent:"), parentFolder);
    // Roll back the two selected icons on every failed stage. Never commit an
    // empty folder simply because the mutation selector returned normally.
    void (^restoreSelection)(void) = ^{
        @try {
            if ([folder respondsToSelector:sel_registerName("removeIcons:options:")])
                ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(folder, sel_registerName("removeIcons:options:"), @[a,b], (NSUInteger)0);
            for (id icon in sourceIcons) {
                if (icon != a && icon != b) continue;
                NSArray *current = ((id(*)(id,SEL))objc_msgSend)(sourceModel, sel_registerName("icons"));
                if (![current containsObject:icon]) {
                    NSUInteger index = MIN([sourceIcons indexOfObject:icon], current.count);
                    ((void(*)(id,SEL,id,NSUInteger,NSUInteger))objc_msgSend)(sourceModel,
                        sel_registerName("insertIcons:atIndex:options:"), @[icon], index, (NSUInteger)0);
                }
            }
            CLOG("[folder] selection restored after failed creation");
        } @catch (NSException *e) { CLOG("[folder] restore failed: %s", e.reason.UTF8String); }
    };

    // An icon belongs to only one list. Remove the originals before creating the
    // folder list, then use SBFolder's own list constructor so its model/folder
    // back-links are established by SpringBoardHome.
    @try {
        if ([sourceModel respondsToSelector:sel_registerName("removeIcons:options:")])
            ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(sourceModel, sel_registerName("removeIcons:options:"), @[a,b], (NSUInteger)0);
        else {
            if ([sourceModel respondsToSelector:sel_registerName("removeIcon:")]) {
                ((void(*)(id,SEL,id))objc_msgSend)(sourceModel, sel_registerName("removeIcon:"), a);
                ((void(*)(id,SEL,id))objc_msgSend)(sourceModel, sel_registerName("removeIcon:"), b);
            }
        }
    } @catch (NSException *e) { CLOG("[folder] source remove threw: %s", e.reason.UTF8String); }
    NSArray *afterRemoval = ((id(*)(id,SEL))objc_msgSend)(sourceModel, sel_registerName("icons"));
    CLOG("[folder] source after removal count=%lu containsA=%d containsB=%d", (unsigned long)afterRemoval.count,
         [afterRemoval containsObject:a], [afterRemoval containsObject:b]);

    BOOL added = NO;
    @try {
        if ([folder respondsToSelector:sel_registerName("addListWithIcons:")]) {
            ((void(*)(id,SEL,id))objc_msgSend)(folder, sel_registerName("addListWithIcons:"), @[a,b]);
            added = YES;
            CLOG("[folder] addListWithIcons accepted");
        }
    } @catch (NSException *e) { CLOG("[folder] addListWithIcons threw: %s", e.reason.UTF8String); }
    if (!added) {
        @try {
            if ([folder respondsToSelector:sel_registerName("addEmptyList")])
                ((void(*)(id,SEL))objc_msgSend)(folder, sel_registerName("addEmptyList"));
            id list = nil;
            @try { list = ((id(*)(id,SEL,NSUInteger))objc_msgSend)(folder, sel_registerName("listAtIndex:"), (NSUInteger)0); } @catch (NSException *e) {}
            if (list) {
                if (class_getInstanceMethod(object_getClass(list), sel_registerName("setTreeParent:")))
                    ((void(*)(id,SEL,id))objc_msgSend)(list, sel_registerName("setTreeParent:"), folder);
                if (class_getInstanceMethod(object_getClass(list), sel_registerName("setDelegate:")))
                    ((void(*)(id,SEL,id))objc_msgSend)(list, sel_registerName("setDelegate:"), folder);
                if ([list respondsToSelector:sel_registerName("insertIcons:atIndex:options:")])
                    ((void(*)(id,SEL,id,NSUInteger,NSUInteger))objc_msgSend)(list, sel_registerName("insertIcons:atIndex:options:"), @[a,b], (NSUInteger)0, (NSUInteger)0);
                added = YES;
            }
        } @catch (NSException *e) { CLOG("[folder] fallback list threw: %s", e.reason.UTF8String); }
    }
    id folderIcon = nil;
    NSArray *createdLists = [((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("lists")) copy];
    NSMutableArray *createdIcons = [NSMutableArray array];
    id createdList = nil;
    for (id list in createdLists) {
        NSArray *icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons"));
        CLOG("[folder] candidate list=%p count=%lu", list, (unsigned long)icons.count);
        [createdIcons addObjectsFromArray:icons ?: @[]];
        if (icons.count) createdList = list;
    }
    CLOG("[folder] validate list=%p count=%lu", createdList, (unsigned long)createdIcons.count);
    for (id object in @[folder, createdList ?: NSNull.null, parentFolder ?: NSNull.null, sourceModel]) {
        if (object == NSNull.null) continue;
        for (NSString *name in @[@"listGridSize", @"gridSize", @"maxIconCount", @"iconGridSizeClassSizes", @"gridSizeClassDomain", @"effectiveGridSizeClassDomain", @"listAllowedGridSizeClasses", @"model", @"folder"]) {
            SEL selector = NSSelectorFromString(name);
            if (!class_getInstanceMethod(object_getClass(object), selector)) continue;
            NSMethodSignature *signature = [object methodSignatureForSelector:selector];
            if (!signature || signature.numberOfArguments != 2 || signature.methodReturnLength > 128) continue;
            NSInvocation *call = [NSInvocation invocationWithMethodSignature:signature];
            call.target = object; call.selector = selector;
            @try {
                [call invoke];
                unsigned char value[128] = {0}; [call getReturnValue:value];
                if (signature.methodReturnType[0] == '@') {
                    __unsafe_unretained id result = nil; [call getReturnValue:&result];
                    CLOG("[folder-diag] %s %s type=%s value=%s", object_getClassName(object), name.UTF8String,
                         signature.methodReturnType, result ? [[result description] UTF8String] : "nil");
                } else {
                    CLOG("[folder-diag] %s %s type=%s first16=%s", object_getClassName(object), name.UTF8String,
                         signature.methodReturnType, [[NSData dataWithBytes:value length:MIN(signature.methodReturnLength, 16)] description].UTF8String);
                }
            } @catch (NSException *e) { CLOG("[folder-diag] %s threw %s", name.UTF8String, e.reason.UTF8String); }
        }
    }
    if (createdIcons.count != 2 || ![createdIcons containsObject:a] || ![createdIcons containsObject:b]) {
        restoreSelection();
        return;
    }
    // The model factory supplies an initial empty page. addListWithIcons: may
    // append a populated second page; do not mistake the first empty page for
    // rejected icons. Remove only empty pages after validating the full folder.
    for (id list in createdLists) {
        if (list == createdList) continue;
        NSArray *icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons"));
        if (!icons.count && class_getInstanceMethod(object_getClass(folder), sel_registerName("removeList:")))
            ((void(*)(id,SEL,id))objc_msgSend)(folder, sel_registerName("removeList:"), list);
    }
    if (added) {
        @try { folderIcon = ((id(*)(id,SEL,id))objc_msgSend)([folderIconClass alloc], sel_registerName("initWithFolder:"), folder); } @catch (NSException *e) { CLOG("[folder] folderIcon init threw: %s", e.reason.UTF8String); }
    }
    CLOG("[folder] folder=%p folderIcon=%p added=%d", folder, folderIcon, (int)added);
    if (!folderIcon) { restoreSelection(); return; }
    @try {
        ((void(*)(id,SEL,id,NSUInteger,NSUInteger))objc_msgSend)(sourceModel, sel_registerName("insertIcons:atIndex:options:"), @[folderIcon], insertIndex, (NSUInteger)0);
    } @catch (NSException *e) { CLOG("[folder] root insert threw: %s", e.reason.UTF8String); restoreSelection(); return; }
    NSArray *newSource = ((id(*)(id,SEL))objc_msgSend)(sourceModel, sel_registerName("icons"));
    if (![newSource containsObject:folderIcon]) { restoreSelection(); return; }

    if (g_sbh_model && [g_sbh_model respondsToSelector:sel_registerName("saveIconState")])
        @try { ((void(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("saveIconState")); } @catch (NSException *e) { CLOG("[folder] saveIconState threw: %s", e.reason.UTF8String); }
    sbh_save_home_state();
    if (g_sbh_rfc && [g_sbh_rfc respondsToSelector:sel_registerName("reloadData")])
        @try { ((void(*)(id,SEL))objc_msgSend)(g_sbh_rfc, sel_registerName("reloadData")); } @catch (NSException *e) {}
    if (g_dv_srcList) {
        if ([g_dv_srcList respondsToSelector:sel_registerName("reloadData")])
            @try { ((void(*)(id,SEL))objc_msgSend)(g_dv_srcList, sel_registerName("reloadData")); } @catch (NSException *e) {}
        if ([g_dv_srcList respondsToSelector:sel_registerName("layoutIconsIfNeeded")])
            @try { ((void(*)(id,SEL))objc_msgSend)(g_dv_srcList, sel_registerName("layoutIconsIfNeeded")); } @catch (NSException *e) {}
        [g_dv_srcList setNeedsLayout]; [g_dv_srcList layoutIfNeeded];
    }
    id folderLists = nil; @try { folderLists = ((id(*)(id,SEL))objc_msgSend)(folder, sel_registerName("lists")); } @catch (NSException *e) {}
    id folderFirst = [folderLists count] ? folderLists[0] : nil;
    id folderFirstIcons = nil; @try { folderFirstIcons = ((id(*)(id,SEL))objc_msgSend)(folderFirst, sel_registerName("icons")); } @catch (NSException *e) {}
    CLOG("[folder] result folderLists=%lu firstIcons=%lu", (unsigned long)[folderLists count], (unsigned long)[folderFirstIcons count]);
}

- (void)scene:(UIScene*)scene willConnectToSession:(UISceneSession*)session options:(UISceneConnectionOptions*)opts {
    CLOG("[show] scene willConnect role=%s class=%s", session.role.UTF8String, class_getName([scene class]));
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        [nc addObserverForName:UIApplicationWillResignActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            sbh_log_window_state("UIApplicationWillResignActive");
        }];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            sbh_log_window_state("UIApplicationDidBecomeActive");
        }];
        [nc addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            sbh_log_window_state("UIApplicationDidEnterBackground");
        }];
        [nc addObserverForName:UISceneWillDeactivateNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            sbh_log_window_state("UISceneWillDeactivate");
        }];
        [nc addObserverForName:UISceneDidActivateNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            sbh_log_window_state("UISceneDidActivate");
        }];
    });
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    // The Sileo sandbox dpkg view needs <prefix>/Library/dpkg. KGDpkgDatabase also
    // requires it to be the symlink to var/lib/dpkg; if an older build replaced it
    // with a directory, startup reports "Firmware setup required" every launch.
    {
        NSString *bindfs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
        NSString *libDpkg = [bindfs stringByAppendingPathComponent:@"var/jb/Library/dpkg"];
        NSString *want = @"../var/lib/dpkg";
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *current = [fm destinationOfSymbolicLinkAtPath:libDpkg error:nil];
        if (![current isEqualToString:want]) {
            [fm removeItemAtPath:libDpkg error:nil];
            [fm createDirectoryAtPath:[libDpkg stringByDeletingLastPathComponent]
                withIntermediateDirectories:YES attributes:nil error:nil];
            if (symlink(want.fileSystemRepresentation, libDpkg.fileSystemRepresentation) == 0)
                CLOG("[fs] restored Library/dpkg symlink");
        }
    }
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    window.backgroundColor = UIColor.blackColor;
    __weak typeof(self) weakSelf = self;
    window.rootViewController = [[KGBootloaderController alloc] initWithContinue:^{
        [weakSelf startHomeInScene:scene];
    }];
    self.window = window;
    [window makeKeyAndVisible];
    CLOG("[bootloader] startup gate visible");
    for (UIOpenURLContext *context in opts.URLContexts) KGHandleIPAURL(context.URL);
}
- (void)scene:(UIScene *)scene openURLContexts:(NSSet<UIOpenURLContext *> *)URLContexts {
    for (UIOpenURLContext *context in URLContexts) KGHandleIPAURL(context.URL);
}
- (void)sceneWillResignActive:(UIScene *)scene {
    CLOG("[show] scene will resign active");
}
- (void)sceneDidBecomeActive:(UIScene *)scene {
    CLOG("[show] scene did become active");
    if (KGRGetenv("KAGURA_SSH") || [NSUserDefaults.standardUserDefaults boolForKey:@"KAGURA_SSH_ENABLED"])
        [[KGSSHServer shared] start];
}
- (void)sceneDidEnterBackground:(UIScene *)scene {
    CLOG("[show] scene did enter background");
    sbh_log_window_state("sceneDidEnterBackground");
    sbh_save_home_state();
    [[KGSSHServer shared] stop];
}
- (void)applicationWillResignActive:(UIApplication *)application {
    sbh_log_window_state("applicationWillResignActive");
}
- (void)applicationDidBecomeActive:(UIApplication *)application {
    sbh_log_window_state("applicationDidBecomeActive");
}
- (void)applicationDidEnterBackground:(UIApplication *)application {
    sbh_log_window_state("applicationDidEnterBackground");
}
- (void)startHomeInScene:(UIScene *)scene {
    if (self.homeStarted) return;
    self.homeStarted = YES;
    CLOG("[bootloader] continuing normal startup");
    const char *importPath = KGRGetenv("KAGURA_IMPORT_FIRMWARE");
    if (importPath && importPath[0]) {
        NSString *importFile = @(importPath);
        if (![importFile isAbsolutePath]) importFile = [NSHomeDirectory() stringByAppendingPathComponent:importFile];
        NSError *importError = nil;
        BOOL importOK = [KGEnvironmentStore importFirmware:[NSURL fileURLWithPath:importFile] error:&importError];
        CLOG("[firmware] boot-time import ok=%d error=%s", importOK, importError.localizedDescription.UTF8String ?: "-");
    } else if (KGRGetenv("KAGURA_SETUP")) {
        NSError *setupError = nil;
        BOOL setupOK = [KGEnvironmentStore runSetup:&setupError];
        CLOG("[setup] boot-time run ok=%d error=%s", setupOK, setupError.localizedDescription.UTF8String ?: "-");
    }
    const char *ipaProbe = KGRGetenv("KAGURA_IPA_PROBE");
    if (ipaProbe && ipaProbe[0]) {
        NSString *ipaFile = @(ipaProbe);
        if (![ipaFile isAbsolutePath]) ipaFile = [NSHomeDirectory() stringByAppendingPathComponent:ipaFile];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSError *ipaError = nil;
            BOOL ipaOK = [KGIPAInstaller installIPAAtURL:[NSURL fileURLWithPath:ipaFile] error:&ipaError];
            CLOG("[ipa] probe install ok=%d error=%s", ipaOK, ipaError.localizedDescription.UTF8String ?: "-");
        });
    }
    // Setup has already prepared the runtime. Re-mirroring the raw bootstrap here
    // would turn Library/dpkg back into a second, stale copy of the database.
    NSError *repositoryError = nil;
    if (![KGEnvironmentStore seedDefaultRepositories:&repositoryError])
        CLOG("[repositories] default source setup failed: %s", repositoryError.localizedDescription.UTF8String ?: "unknown");
    // Capture the real host bundle before guests can change NSBundle.mainBundle.
    KGExecBridgeStart();
    if (KGRGetenv("KAGURA_SSH") || [NSUserDefaults.standardUserDefaults boolForKey:@"KAGURA_SSH_ENABLED"]) {
        // Development convenience: pin the password from the environment so the
        // Mac side can script the connection (production keeps the generated one).
        const char *sshPassword = KGRGetenv("KAGURA_SSH_PASSWORD");
        if (sshPassword && strlen(sshPassword) >= 8)
            [NSUserDefaults.standardUserDefaults setObject:@(sshPassword) forKey:@"KAGURA_SSH_PASSWORD"];
        BOOL sshOK = [[KGSSHServer shared] start];
        CLOG("[ssh] start ok=%d hint=%s", sshOK, [[KGSSHServer connectionHint] UTF8String]);
    }
    if (KGRGetenv("KAGURA_FS_PROBE")) {
        NSString *framework = [KGHostBundlePath() stringByAppendingPathComponent:@"Frameworks/KGProbeTool.framework/KGProbeTool"];
        void *probeHandle = dlopen(framework.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
        Class probe = NSClassFromString(@"KGFilesystemProbe");
        if (probeHandle && probe) {
            KGBindfsRebindCNow();
            NSString *virtual = [@"/var/jb/tmp/.kagura-fs-probe-" stringByAppendingString:NSUUID.UUID.UUIDString];
            NSString *physical = [@(g_bindfs_root) stringByAppendingString:virtual];
            NSDictionary *result = ((id(*)(id,SEL,id,id))objc_msgSend)(probe, NSSelectorFromString(@"runAtVirtualRoot:physicalRoot:"), virtual, physical);
            NSDictionary *snapshot = ((id(*)(id,SEL,id))objc_msgSend)(probe, NSSelectorFromString(@"snapshotPaths:"), @[@"/var/jb/Library/dpkg/status", @"/var/jb/var/lib/dpkg/status"]);
            NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"fixture":result ?: @{}, @"snapshots":snapshot ?: @{}} options:NSJSONWritingSortedKeys error:nil];
            NSString *reportPath = [[[KGEnvironmentStore setupLogPath] stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"fs-probe.json"];
            [json writeToFile:reportPath atomically:YES];
            CLOG("[fsprobe] report=%s", reportPath.UTF8String);
            for (NSString *phase in result) CLOG("[fsprobe] %s = %s", phase.UTF8String, [result[phase] description].UTF8String);
            CLOG("[fsprobe] snapshots=%s", [snapshot description].UTF8String);
        } else CLOG("[fsprobe] Debug probe unavailable: %s", dlerror() ?: "missing class");
    }
    self.window.hidden = YES;
    self.window.rootViewController = nil;
    UIWindow* w = nil;
    if ([scene isKindOfClass:[UIWindowScene class]]) {
        w = [[UIWindow alloc] initWithWindowScene:(UIWindowScene*)scene];
    } else {
        w = [[UIWindow alloc] initWithFrame:CGRectMake(0,0,402,874)];
    }
    UIViewController* root = [[KGHomeRootVC alloc] init];
    root.view.backgroundColor = nil;   // let the SpringBoard home view show through
    {
        // Wallpaper behind the home view: the Clear (glass) icons sample this backdrop.
        CAGradientLayer* g = [CAGradientLayer layer];
        g.name = @"KAGURAGradient";
        g.frame = w.bounds;
        g.colors = @[(id)[UIColor colorWithRed:0.98 green:0.45 blue:0.15 alpha:1.0].CGColor,
                     (id)[UIColor colorWithRed:0.20 green:0.50 blue:0.98 alpha:1.0].CGColor];
        g.startPoint = CGPointMake(0.1, 0); g.endPoint = CGPointMake(0.9, 1);
        [root.view.layer insertSublayer:g atIndex:0];
        if (KGRGetenv("KAGURA_LIGHT")) { w.overrideUserInterfaceStyle = UIUserInterfaceStyleLight; CLOG("[show] forced light UI style"); }
        CLOG("[show] wallpaper gradient applied");
        sbh_apply_wallpaper_to_view(root.view);
    }
    w.rootViewController = root;
    w.frame = UIScreen.mainScreen.bounds;
    self.window = w;
    [w makeKeyAndVisible];
    CLOG("[show] host scene window visible before SpringBoard model/layout");
    if (KGRGetenv("KAGURA_MINIMAL") && KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && sbh_guest_backend_is_apex()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString* err = nil;
            BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:(UIWindowScene*)scene error:&err];
            CLOG("[show] minimal guest autolaunch ok=%d err=%s", ok, err.UTF8String ?: "(nil)");
        });
    }
    if (KGRGetenv("KAGURA_HOME")) {
        CLOG("[sbhome] loading SpringBoard frameworks");
        dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome", RTLD_NOW|RTLD_GLOBAL);
        dlopen("/System/Library/PrivateFrameworks/SpringBoardUI.framework/SpringBoardUI", RTLD_NOW|RTLD_GLOBAL);
         dlopen("/System/Library/PrivateFrameworks/SpringBoardFoundation.framework/SpringBoardFoundation", RTLD_NOW|RTLD_GLOBAL);
         dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard", RTLD_NOW|RTLD_GLOBAL);
          // Install host fallback seams FIRST, then let third-party hooks wrap
          // them, before any model/cache/icon view can capture an old IMP/image.
          KGImagePathsStart(nil, KGBindfsMapPath);
          sbh_install_icon_image_seam();
         sbh_hook_icon_image_view();
         sbh_load_tweaks();
         if (KGRGetenv("KAGURA_DUMP_ICON_RUNTIME")) {
             dump_classes_like("IconRepository");
             dump_classes_like("IconViewProvider");
             dump_classes_like("IconViewMap");
             dump_classes_like("IconModel");
             const char* viewClasses[] = {"SBIconViewMap", "KGIconViewMap", "SBIconViewProvider",
                                          "SBIconViewFactory", "SBIconController", "SBDockIconListView",
                                          "SBHIconModel", "SBIconRepository", "SBHApplicationIcon",
                                          "SBIconImageInfo", "SBIconImageCache", "SBHIconImageCache",
                                          "SBIconImageView", "_LSBoundIconInfo", NULL};
             for (int vi = 0; viewClasses[vi]; vi++) {
                 Class vc = NSClassFromString([NSString stringWithUTF8String:viewClasses[vi]]);
                 sbh_dump_methods(vc, viewClasses[vi]);
                 if (vc && (strstr(viewClasses[vi], "ListView") || strstr(viewClasses[vi], "Map"))) {
                     unsigned int vn = 0; Ivar* vars = class_copyIvarList(vc, &vn);
                     for (unsigned int vii = 0; vii < vn; vii++) CLOG("[dm] %s ivar %s", viewClasses[vi], ivar_getName(vars[vii]));
                     if (vars) free(vars);
                 }
             }
             sbh_dump_methods(NSClassFromString(@"SBHIconRepository"), "SBHIconRepository");
             sbh_dump_methods(NSClassFromString(@"SBIconRepositoryInfoProvider"), "SBIconRepositoryInfoProvider");
             sbh_dump_methods(NSClassFromString(@"SBApplicationController"), "SBApplicationController");
             sbh_dump_methods(NSClassFromString(@"SBApplicationPlaceholderController"), "SBApplicationPlaceholderController");
         }
         if (KGRGetenv("KAGURA_DUMP_ICONS")) {
             const char* dumpNames[] = {"SBApplicationIcon", "SBIconView", "SBApplication", "SBApplicationController",
                                        "SBApplicationInfo", "SBApplicationInfoProvider", "LSApplicationProxy",
                                        "LSApplicationWorkspace", "SBIconRepository", "SBIconListModel",
                                        "SBDockIconListView", "SBRootFolder", "SBFolder", "SBFolderIcon", "SBIconModel", NULL};
             for (int di = 0; dumpNames[di]; di++) {
                 Class dc = NSClassFromString([NSString stringWithUTF8String:dumpNames[di]]);
                 sbh_dump_methods(dc, dumpNames[di]);
                 if (dc == NSClassFromString(@"SBIconView")) {
                     unsigned int ivn = 0; Ivar* ivs = class_copyIvarList(dc, &ivn);
                     for (unsigned int ii = 0; ii < ivn; ii++) CLOG("[dm] SBIconView ivar %s", ivar_getName(ivs[ii]));
                     if (ivs) free(ivs);
                 }
             }
         }
         if (KGRGetenv("KAGURA_NATIVE_INPUT_TRACE")) {
             static IMP originalEditFire;
             static BOOL editTracingInstalled;
             if (!editTracingInstalled &&
                 KGReplaceInstanceMethod(NSClassFromString(@"SBIconView"),
                                         sel_registerName("editingModeGestureRecognizerDidFire:"),
                                         (IMP)g_edit_fire_trace, &originalEditFire, "v@:@")) {
                 editTracingInstalled = YES;
                 g_orig_edit_fire = originalEditFire;
                 CLOG("[native-edit] tracing editingModeGestureRecognizerDidFire:");
             }
             for (NSString *name in @[@"SBHIconManager", @"SBRootFolderController", @"SBFolderController", @"SBIconView"]) {
                 Class cls = NSClassFromString(name);
                 for (Class current = cls; current && current != NSObject.class; current = class_getSuperclass(current)) {
                     unsigned int count = 0;
                     Method *methods = class_copyMethodList(current, &count);
                     for (unsigned int i = 0; i < count; i++) {
                         NSString *selector = NSStringFromSelector(method_getName(methods[i]));
                         NSString *lower = selector.lowercaseString;
                         if ([lower containsString:@"tap"] || [lower containsString:@"touch"] ||
                             [lower containsString:@"launch"] || [lower containsString:@"activat"] ||
                             [lower containsString:@"delegate"] || [lower containsString:@"press"])
                             CLOG("[native-input] %s -%s %s", class_getName(current), selector.UTF8String,
                                 method_getTypeEncoding(methods[i]));
                     }
                     free(methods);
                 }
             }
             for (NSString *name in @[@"SBHIconManagerDelegate", @"SBIconViewDelegate", @"SBFolderControllerDelegate"]) {
                 Protocol *protocol = NSProtocolFromString(name);
                 for (int required = 0; protocol && required <= 1; required++) {
                     unsigned int count = 0;
                     struct objc_method_description *methods = protocol_copyMethodDescriptionList(protocol, required, YES, &count);
                     for (unsigned int i = 0; i < count; i++)
                         CLOG("[native-input] protocol %s %s %s", name.UTF8String,
                             sel_getName(methods[i].name), methods[i].types ?: "-");
                     free(methods);
                 }
             }
         }
           if (KGRGetenv("KAGURA_TRY_APPICON") || KGRGetenv("KAGURA_HOME")) {
                Class lsp = NSClassFromString(@"LSApplicationProxy");
                Class sbac = NSClassFromString(@"SBApplication");
                id proxy = nil;
               NSURL* sileoBundleURL = sbh_install_sileo_bindfs_bundle();
               sbh_stage_embedded_settings();
               KGTweakSettingsStage();
               sbh_catalog_icon_cache_reset();
               KGLocalRepoStage();
               SEL supportedTypesSel = sel_registerName("supportedTypes");
               if (lsp && !class_getInstanceMethod(lsp, supportedTypesSel))
                   class_addMethod(lsp, supportedTypesSel, (IMP)sbh_empty_supported_types, "@@:");
               SEL splashSel = sel_registerName("usesSplashBoard");
               if (lsp && !class_getInstanceMethod(lsp, splashSel))
                   class_addMethod(lsp, splashSel, (IMP)sbh_yes_compat, "c@:");
               SEL displayNameSel = sel_registerName("displayName");
               if (lsp) {
                   Method dm = class_getInstanceMethod(lsp, displayNameSel);
                   if (dm) { g_sbh_ls_displayname_orig = method_getImplementation(dm); method_setImplementation(dm, (IMP)sbh_sileo_display_name); }
                   else class_addMethod(lsp, displayNameSel, (IMP)sbh_sileo_display_name, "@@:");
               }
               Class applicationRecordClass = NSClassFromString(@"LSApplicationRecord");
               SEL screenTimeSel = sel_registerName("isBlockedForScreenTimeExpiration");
               if (applicationRecordClass && !class_getInstanceMethod(applicationRecordClass, screenTimeSel))
                   class_addMethod(applicationRecordClass, screenTimeSel, (IMP)sbh_no_compat, "c@:");
               SEL restrictionReasonSel = sel_registerName("restrictionReason");
               if (applicationRecordClass && !class_getInstanceMethod(applicationRecordClass, restrictionReasonSel))
                   class_addMethod(applicationRecordClass, restrictionReasonSel, (IMP)sbh_nil_compat, "@@:");
               // SBIconModel -isIconVisible: -> SBLeafIcon -tags -> SBApplication -tagsForIcon:
               // -> LSApplicationRecord -tags. Without this the Dock icon layout aborts with
               // "-[LSApplicationRecord tags]: unrecognized selector".
               SEL tagsSel = sel_registerName("tags");
               if (applicationRecordClass && !class_getInstanceMethod(applicationRecordClass, tagsSel))
                   class_addMethod(applicationRecordClass, tagsSel, (IMP)sbh_empty_supported_types, "@@:");
               if (lsp && !class_getInstanceMethod(lsp, tagsSel))
                   class_addMethod(lsp, tagsSel, (IMP)sbh_empty_supported_types, "@@:");
               // Absorb any other LS accessors the icon model probes (e.g. -hasHiddenTag).
               sbh_install_tolerant_forwarding(applicationRecordClass);
               sbh_install_tolerant_forwarding(lsp);
               SEL bundleProxySel = sel_registerName("applicationProxyForBundleURL:");
              if (lsp && sileoBundleURL && class_getClassMethod(lsp, bundleProxySel)) {
                  @try { proxy = ((id(*)(id,SEL,id))objc_msgSend)(lsp, bundleProxySel, sileoBundleURL); }
                  @catch (NSException* e) { CLOG("[appicon] bundle proxy threw: %s", e.reason.UTF8String); }
                  CLOG("[appicon] Sileo bundle proxy=%p (%s)", proxy, proxy ? class_getName([proxy class]) : "-");
              }
               if (!proxy) {
                  SEL proxySel = sel_registerName("applicationProxyForIdentifier:");
                  NSDictionary* info = sileoBundleURL ? [NSDictionary dictionaryWithContentsOfURL:[sileoBundleURL URLByAppendingPathComponent:@"Info.plist"]] : nil;
                  NSString* bundleID = info[@"CFBundleIdentifier"] ?: @"jp.amania.kagura";
                  if (lsp && class_getClassMethod(lsp, proxySel)) {
                      @try { proxy = ((id(*)(id,SEL,id))objc_msgSend)(lsp, proxySel, bundleID); }
                      @catch (NSException* e) { CLOG("[appicon] identifier proxy threw: %s", e.reason.UTF8String); }
                   }
               }
                sbh_prepare_local_sileo_proxy(proxy);
                CLOG("[appicon] LS proxy=%p (%s)", proxy, proxy ? class_getName([proxy class]) : "-");
             id sbapp = nil;
             SEL appInfoSel = sel_registerName("initWithApplicationInfo:");
             if (proxy && sbac && [sbac instancesRespondToSelector:appInfoSel]) {
                 @try { sbapp = ((id(*)(id,SEL,id))objc_msgSend)([sbac alloc], appInfoSel, proxy); }
                 @catch (NSException* e) { CLOG("[appicon] SBApplication init threw: %s", e.reason.UTF8String); }
             }
              CLOG("[appicon] SBApplication=%p (%s)", sbapp, sbapp ? class_getName([sbapp class]) : "-");
              g_sbh_sileo_application = sbapp;
              sbh_build_local_apps();
             if (sbapp) {
                 @try { CLOG("[appicon] bundle=%s display=%s", ((NSString*(*)(id,SEL))objc_msgSend)(sbapp, sel_registerName("bundleIdentifier")).UTF8String, ((NSString*(*)(id,SEL))objc_msgSend)(sbapp, sel_registerName("displayName")).UTF8String); }
                 @catch (NSException* e) { CLOG("[appicon] SBApplication properties threw: %s", e.reason.UTF8String); }
             }
         }
         const char* home = NSHomeDirectory().UTF8String;
         sbh_make_fake_tree();
         char iconpath[700]; snprintf(iconpath, sizeof(iconpath),
            "%s/Documents/bindfs/var/mobile/Library/SpringBoard/IconState.plist", home ? home : "/tmp");
         if (KGRGetenv("KAGURA_SBHOME")) {
             // Separate the real SBH layout from the historical boot fixture.
             // Never overwrite a user's saved pages/folders on normal startup.
             NSString *mode = (KGRGetenv("KAGURA_FOLDER_AUTO_TEST") || KGRGetenv("KAGURA_FOLDER_TEST")) ? @"UserAppsTest" :
                 (KGRGetenv("KAGURA_SILEO_ONLY") ? @"Sileo" : @"UserApps-v2");
             NSString *directory = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURAHome"] stringByAppendingPathComponent:mode];
             [NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
             NSString *statePath = [directory stringByAppendingPathComponent:@"IconState.plist"];
             if (![NSFileManager.defaultManager fileExistsAtPath:statePath]) {
                 NSMutableArray *identifiers = [NSMutableArray array];
                 if ([g_sbh_guest_catalog objectForKey:g_sbh_sileo_bundle_id])
                     [identifiers addObject:g_sbh_sileo_bundle_id];
                 if ([g_sbh_guest_catalog objectForKey:KGTweakSettingsBundleIdentifier])
                     [identifiers addObject:KGTweakSettingsBundleIdentifier];
                 for (NSString *identifier in [g_sbh_guest_catalog.allKeys sortedArrayUsingSelector:@selector(compare:)])
                     if (![identifiers containsObject:identifier]) [identifiers addObject:identifier];
                 NSMutableArray *dock = [NSMutableArray array];
                 NSMutableArray *pages = [NSMutableArray array];
                 for (NSUInteger i = 0; i < identifiers.count; i++) {
                     NSDictionary *entry = @{@"iconType": @"app", @"displayIdentifier": identifiers[i]};
                     if (i < 4 && !KGRGetenv("KAGURA_SILEO_ONLY")) [dock addObject:entry];
                     else [pages addObject:entry];
                 }
                 NSMutableArray *iconState = [NSMutableArray array];
                 if (pages.count) [iconState addObject:pages];
                 [@{@"buttonBar": dock, @"iconState": iconState} writeToFile:statePath atomically:YES];
                 CLOG("[home-state] seeded dock=%lu page=%lu", (unsigned long)dock.count, (unsigned long)pages.count);
             }
             g_sbh_icon_state_path = statePath;
             KGTweakSettingsPlaceOnHome(statePath);
             snprintf(iconpath, sizeof(iconpath), "%s", statePath.fileSystemRepresentation);
             CLOG("[home-state] loading %s", iconpath);
         }
         Class storeC = NSClassFromString(@"SBIconModelPropertyListFileStore");
         Class modelC = NSClassFromString(@"SBIconModel");
         if (KGRGetenv("KAGURA_SBH_MODEL")) modelC = NSClassFromString(@"SBHIconModel");
         if (!modelC || ![modelC instancesRespondToSelector:sel_registerName("initWithStore:iconRepository:")]) modelC = NSClassFromString(@"SBHIconModel");
         if (modelC && KGRGetenv("KAGURA_SBHOME")) modelC = sbh_home_model_class(modelC);
         CLOG("[sbhome] modelC=%s", modelC?class_getName(modelC):"-");
          Class infoProviderClass = NSClassFromString(@"SBIconRepositoryInfoProvider");
          Class repoC = NSClassFromString(@"SBHIconRepository");
          id st = nil, mdl = nil, rf = nil, iconRepository = nil;
           id applicationController = [KGLocalApplicationInfoController new];
           id placeholderController = [KGLocalPlaceholderInfoController new];
           id infoProvider = nil;
           CLOG("[sbhome] applicationController=%p (%s)", applicationController, applicationController ? class_getName([applicationController class]) : "-");
           CLOG("[sbhome] placeholderController=%p (%s)", placeholderController, placeholderController ? class_getName([placeholderController class]) : "-");
          SEL infoProviderInit = sel_registerName("initWithApplicationController:applicationPlaceholderController:");
          if (infoProviderClass && applicationController && placeholderController && [infoProviderClass instancesRespondToSelector:infoProviderInit]) {
              @try { infoProvider = ((id(*)(id,SEL,id,id))objc_msgSend)([infoProviderClass alloc], infoProviderInit, applicationController, placeholderController); }
              @catch (NSException* e) { CLOG("[sbhome] icon info provider init threw: %s", e.reason.UTF8String); }
           }
           CLOG("[sbhome] iconInfoProvider=%p (%s)", infoProvider, infoProvider ? class_getName([infoProvider class]) : "-");
           if (applicationController) {
               id localApps = nil;
               @try { localApps = ((id(*)(id,SEL))objc_msgSend)(applicationController, sel_registerName("applications")); } @catch (NSException* e) { CLOG("[sbhome] local apps query threw: %s", e.reason.UTF8String); }
               CLOG("[sbhome] local application controller apps=%lu", (unsigned long)[localApps count]);
           }
           if (infoProvider) {
               id providedApps = nil;
               @try { providedApps = ((id(*)(id,SEL))objc_msgSend)(infoProvider, sel_registerName("applications")); } @catch (NSException* e) { CLOG("[sbhome] info-provider apps query threw: %s", e.reason.UTF8String); }
               CLOG("[sbhome] info-provider apps=%lu", (unsigned long)[providedApps count]);
           }
           SEL repoInit = sel_registerName("initWithApplicationInfoProvider:");
          if (repoC && infoProvider && [repoC instancesRespondToSelector:repoInit]) {
              @try { iconRepository = ((id(*)(id,SEL,id))objc_msgSend)([repoC alloc], repoInit, infoProvider); }
              @catch (NSException* e) { CLOG("[sbhome] icon repository init threw: %s", e.reason.UTF8String); }
           }
           CLOG("[sbhome] iconRepository=%p (%s)", iconRepository, iconRepository ? class_getName([iconRepository class]) : "-");
           g_sbh_icon_repository = iconRepository;
           if (iconRepository) {
               id repositoryIcons = nil;
               @try { repositoryIcons = ((id(*)(id,SEL))objc_msgSend)(iconRepository, sel_registerName("icons")); } @catch (NSException* e) { CLOG("[sbhome] repository icons query threw: %s", e.reason.UTF8String); }
               CLOG("[sbhome] repository icons=%lu", (unsigned long)[repositoryIcons count]);
           }
         id nativeRootController = nil;
         id nativeIconManager = nil;
         if (KGRGetenv("KAGURA_LEGACY_ICON_CONTROLLER") && applicationController && placeholderController && iconRepository) {
             Class icc = NSClassFromString(@"SBIconController");
             SEL fullInit = sel_registerName("initWithApplicationController:applicationPlaceholderController:analyticsClient:iconRepository:lockScreenCoordinator:");
             // The initialiser nil-checks its 5 arguments in order (applicationController@0xe0,
             // applicationPlaceholderController@0xe8, analyticsClient@0xf0, iconRepository@0xf8,
             // lockScreenCoordinator@0x100) and asserts on the first nil. We used to pass nil for
             // analyticsClient + lockScreenCoordinator, which trapped us in .cold.3 / .cold.1.
             id analyticsClient = [KGTolerantInfoStub new];
             id lockCoord = nil;
             // SBLockScreenCoordinator's own -init performs real lock-screen setup and deadlocks
             // in this partial host, so pass a tolerant non-nil stand-in: SBIconController's
             // initialiser only nil-checks this argument (it trapped in .cold.1 when it was nil)
             // and then messages it (-widgetMetricsProvider etc.), which the stub answers.
             lockCoord = [KGTolerantInfoStub new];
             CLOG("[native-ic] analytics=%p(%s) lockCoord=%p(%s)", analyticsClient, class_getName([analyticsClient class]), lockCoord, class_getName([lockCoord class]));
             CLOG("[native-ic] before init icc=%p responds=%d", icc, (int)(icc && [icc instancesRespondToSelector:fullInit]));
             if (icc && [icc instancesRespondToSelector:fullInit]) {
                 CLOG("[native-ic] calling init now");
                 id nic = nil;
                 @try { nic = ((id(*)(id,SEL,id,id,id,id,id))objc_msgSend)([icc alloc], fullInit, applicationController, placeholderController, analyticsClient, iconRepository, lockCoord); }
                 @catch (NSException* e) { CLOG("[native-ic] init threw: %s", e.reason.UTF8String); }
                 CLOG("[native-ic] init returned %p (%s)", nic, nic ? class_getName([nic class]) : "-");
                 if (nic) {
                     g_sbh_icon_controller = nic;
                     @try { id m = ((id(*)(id,SEL))objc_msgSend)(nic, sel_registerName("iconModel")); CLOG("[native-ic] iconModel=%p", m); if (m) mdl = m; } @catch (NSException* e) {}
                     @try { id f = ((id(*)(id,SEL))objc_msgSend)(nic, sel_registerName("rootFolder")); CLOG("[native-ic] rootFolder=%p", f); if (f) rf = f; } @catch (NSException* e) {}
                     // The stock list view only renders icon images when it has an SBHIconImageCache.
                     // SBIconController's SBHIconManager owns the real one; capture it for the Dock list.
                     @try {
                         id im2 = ((id(*)(id,SEL))objc_msgSend)(nic, sel_registerName("iconManager"));
                         CLOG("[native-ic] iconManager=%p (%s)", im2, im2 ? class_getName([im2 class]) : "-");
                         nativeIconManager = im2;
                         g_sbh_icon_manager = im2;
                         if (im2 && class_getInstanceMethod(object_getClass(im2), sel_registerName("rootFolderController")))
                             nativeRootController = ((id(*)(id,SEL))objc_msgSend)(im2, sel_registerName("rootFolderController"));
                         if (im2) { id cc = ((id(*)(id,SEL))objc_msgSend)(im2, sel_registerName("iconImageCache")); CLOG("[native-ic] iconManager.iconImageCache=%p", cc); if (cc) g_sbh_icon_image_cache = cc; }
                     } @catch (NSException* e) { CLOG("[native-ic] iconManager lookup threw: %s", e.reason.UTF8String); }
                 }
             }
         }
         if (storeC) { SEL is1 = sel_registerName("initWithIconStateURL:desiredIconStateURL:");
             if ([storeC instancesRespondToSelector:is1]) {
                 NSURL* u = [NSURL fileURLWithPath:[NSString stringWithUTF8String:iconpath]];
                 NSString* dir0 = [u URLByDeletingLastPathComponent].path;
                 NSURL* du = [NSURL fileURLWithPath:[dir0 stringByAppendingPathComponent:@"DesiredIconState.plist"]];
                 @try { st = ((id(*)(id,SEL,id,id))objc_msgSend)([storeC alloc], is1, u, du); } @catch (NSException* e) {}
             } }
         id loadedState = nil;
         if (st) {
             SEL loadStateSel = sel_registerName("loadCurrentIconState:");
             NSMethodSignature* loadSignature = [st methodSignatureForSelector:loadStateSel];
             if (loadSignature) {
                 NSError* loadError = nil;
                 @try {
                     if (loadSignature.numberOfArguments == 3)
                         loadedState = ((id(*)(id,SEL,NSError**))objc_msgSend)(st, loadStateSel, &loadError);
                     else
                         loadedState = ((id(*)(id,SEL))objc_msgSend)(st, loadStateSel);
                     CLOG("[sbhome] file-store state=%s error=%s", [[loadedState description] UTF8String] ?: "-", loadError.localizedDescription.UTF8String ?: "-");
                    if ([loadedState isKindOfClass:NSDictionary.class] && [loadedState[@"ignored"] isKindOfClass:NSArray.class])
                        g_sbh_state_ignored_ids = loadedState[@"ignored"];
                 } @catch (NSException* e) { CLOG("[sbhome] loadCurrentIconState threw: %s", e.reason.UTF8String); }
             }
         }
         if (modelC) {
             SEL is2 = sel_registerName("initWithStore:iconRepository:");
             // Preserve the icon controller's model. Replacing only the manager's
             // model creates two independent graphs and breaks folder ownership.
             if (!mdl) @try { mdl = ((id(*)(id,SEL,id,id))objc_msgSend)([modelC alloc], is2, st, iconRepository); } @catch (NSException* e) {}
             if (mdl) {
                 @try { ((void(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("loadAllIcons")); } @catch (NSException* e) { CLOG("[sbhome] loadAllIcons threw %s", e.reason.UTF8String); }
                 @try { rf = ((id(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("rootFolder")); } @catch (NSException* e) {}
                 CLOG("[sbhome] after loadAllIcons rootFolder=%p (%s) modelClass=%s", rf, rf?class_getName([rf class]):"-", class_getName([mdl class]));
                 if (!rf && loadedState && [mdl respondsToSelector:sel_registerName("importState:")]) {
                     @try { ((void(*)(id,SEL,id))objc_msgSend)(mdl, sel_registerName("importState:"), loadedState); } @catch (NSException* e) { CLOG("[sbhome] importState threw %s", e.reason.UTF8String); }
                     @try { rf = ((id(*)(id,SEL))objc_msgSend)(mdl, sel_registerName("rootFolder")); } @catch (NSException* e) {}
                     CLOG("[sbhome] after importState rootFolder=%p (%s)", rf, rf?class_getName([rf class]):"-");
                 }
                 if (rf) { id rfl = nil; @try { rfl = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {} CLOG("[sbhome] model rootFolder lists=%lu", (unsigned long)[rfl count]); }
                 sbh_seed_dock_if_empty(rf);
             }
             // SBH home mode: build the root folder from the explicit Sileo-only
             // application icons. The file-store root above can retain old system
             // pages; this constructor starts with exactly the supplied list.
             if (KGRGetenv("KAGURA_SBHOME") && iconRepository) {
                 id repoIcons = nil;
                 @try { repoIcons = ((id(*)(id,SEL))objc_msgSend)(iconRepository, sel_registerName("icons")); } @catch (NSException* e) {}
                 Class rootC = NSClassFromString(@"SBRootFolder");
                 SEL initApps = sel_registerName("initWithApplications:pageCapacity:aliases:readOnly:");
                 CLOG("[sbhome] SBRootFolder=%p apps=%lu respondsApps=%d", rootC, (unsigned long)[repoIcons count],
                      (int)(rootC && [rootC instancesRespondToSelector:initApps]));
                 if (rootC && [repoIcons count] && [rootC instancesRespondToSelector:initApps]) {
                     id appRoot = nil;
                     @try { appRoot = ((id(*)(id,SEL,id,NSUInteger,id,BOOL))objc_msgSend)(
                         [rootC alloc], initApps, repoIcons, (NSUInteger)24, @{}, NO); }
                     @catch (NSException* e) { CLOG("[sbhome] initWithApplications threw: %s", e.reason.UTF8String); }
                     if (appRoot) {
                         rf = appRoot;
                         CLOG("[sbhome] applications rootFolder=%p (%s)", rf, class_getName([rf class]));
                         id lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {}
                         CLOG("[sbhome] applications rootFolder lists=%lu", (unsigned long)[lists count]);
                     }
                 }
             }
             // A stored IconState can contain an empty trailing page. SpringBoardHome's
             // page control would then show two dots for a one-app home. Drop only empty
             // trailing lists; never remove a list that contains an icon.
             if (KGRGetenv("KAGURA_SBHOME") && rf) {
                 id lists = nil;
                 @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {}
                 int guard = 0;
                 while (lists && [lists count] > 1 && guard++ < 8) {
                     id last = [lists lastObject];
                     id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(last, sel_registerName("icons")); } @catch (NSException* e) {}
                     if ([icons count]) break;
                     BOOL removed = NO;
                     @try {
                         if ([rf respondsToSelector:sel_registerName("removeList:")]) {
                             ((void(*)(id,SEL,id))objc_msgSend)(rf, sel_registerName("removeList:"), last);
                             removed = YES;
                         } else if ([rf respondsToSelector:sel_registerName("removeListAtIndex:")]) {
                             ((void(*)(id,SEL,unsigned long))objc_msgSend)(rf, sel_registerName("removeListAtIndex:"), (unsigned long)([lists count] - 1));
                             removed = YES;
                         }
                     } @catch (NSException* e) { CLOG("[sbhome] remove empty list threw: %s", e.reason.UTF8String); }
                     if (!removed) break;
                     @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) { lists = nil; }
                 }
                 CLOG("[sbhome] SBH root lists after trim=%lu", (unsigned long)[lists count]);
             }
         }
          id modelSileoIcon = nil;
          SEL appIconForBundleID = sel_registerName("applicationIconForBundleIdentifier:");
          if (iconRepository && [iconRepository respondsToSelector:appIconForBundleID]) {
              @try { modelSileoIcon = ((id(*)(id,SEL,id))objc_msgSend)(iconRepository, appIconForBundleID, @"org.coolstar.SileoStore"); }
              @catch (NSException* e) { CLOG("[sbhome] repository app icon lookup threw: %s", e.reason.UTF8String); }
          }
          CLOG("[sbhome] repository Sileo icon=%p (%s)", modelSileoIcon, modelSileoIcon ? class_getName([modelSileoIcon class]) : "-");
          // The imported IconState can put Sileo on a later page. Move it to the
          // first page and remove only the resulting empty trailing lists. The
          // root folder and list-model APIs below are present on iOS 27.
          if (KGRGetenv("KAGURA_SILEO_ONLY") && rf && modelSileoIcon) {
              id lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {}
              id firstList = [lists count] ? lists[0] : nil;
              id sourceList = nil;
              for (id list in lists) {
                  id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException* e) {}
                  if ([icons containsObject:modelSileoIcon]) { sourceList = list; break; }
              }
              CLOG("[sbhome] Sileo list before move: lists=%lu first=%p source=%p", (unsigned long)[lists count], firstList, sourceList);
              if (!sourceList && firstList) {
                  if ([firstList respondsToSelector:sel_registerName("insertIcons:atIndex:options:")])
                      @try { ((void(*)(id,SEL,id,unsigned long,NSUInteger))objc_msgSend)(firstList, sel_registerName("insertIcons:atIndex:options:"), @[modelSileoIcon], (unsigned long)0, (NSUInteger)0); } @catch (NSException* e) { CLOG("[sbhome] insert Sileo into first list threw: %s", e.reason.UTF8String); }
                  else if ([firstList respondsToSelector:sel_registerName("addIcon:options:")])
                      @try { ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(firstList, sel_registerName("addIcon:options:"), modelSileoIcon, (NSUInteger)0); } @catch (NSException* e) {}
              } else if (sourceList && sourceList != firstList && firstList) {
                  if ([firstList respondsToSelector:sel_registerName("insertIcons:atIndex:options:")])
                      @try { ((void(*)(id,SEL,id,unsigned long,NSUInteger))objc_msgSend)(firstList, sel_registerName("insertIcons:atIndex:options:"), @[modelSileoIcon], (unsigned long)0, (NSUInteger)0); } @catch (NSException* e) { CLOG("[sbhome] move Sileo into first list threw: %s", e.reason.UTF8String); }
                  if ([sourceList respondsToSelector:sel_registerName("removeIcon:")])
                      @try { ((void(*)(id,SEL,id))objc_msgSend)(sourceList, sel_registerName("removeIcon:"), modelSileoIcon); } @catch (NSException* e) { CLOG("[sbhome] remove Sileo from old list threw: %s", e.reason.UTF8String); }
                  else if ([sourceList respondsToSelector:sel_registerName("removeIcons:options:")])
                      @try { ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(sourceList, sel_registerName("removeIcons:options:"), @[modelSileoIcon], (NSUInteger)0); } @catch (NSException* e) {}
              }
              // Remove trailing pages that no longer contain any icon.
              lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {}
              while (lists && [lists count] > 1) {
                  id last = [lists lastObject];
                  id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(last, sel_registerName("icons")); } @catch (NSException* e) {}
                  if ([icons count]) break;
                  BOOL removed = NO;
                  @try { if ([rf respondsToSelector:sel_registerName("removeList:")]) { ((void(*)(id,SEL,id))objc_msgSend)(rf, sel_registerName("removeList:"), last); removed = YES; } } @catch (NSException* e) {}
                  if (!removed) break;
                  @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) { lists = nil; }
              }
              id firstIcons = nil; @try { firstIcons = ((id(*)(id,SEL))objc_msgSend)(firstList, sel_registerName("icons")); } @catch (NSException* e) {}
              CLOG("[sbhome] Sileo list after move: lists=%lu firstIcons=%lu", (unsigned long)[lists count], (unsigned long)[firstIcons count]);
          }
          id layoutProv = nil; // the SBHDefaultIconListLayoutProvider we install
        // Introspect the controller's ivars to find the folder it built internally
        // Build a root folder with the SAFE 4-arg initialiser, then give it lists and a controller.
        if (!rf) {
            Class rfc2 = NSClassFromString(@"SBRootFolder");
            SEL i4 = sel_registerName("initWithUniqueIdentifier:displayName:maxListCount:listGridSize:");
            CLOG("[sbhome] SBRootFolder=%p responds4=%d", rfc2, (int)(rfc2 && [rfc2 instancesRespondToSelector:i4]));
            if (rfc2 && [rfc2 instancesRespondToSelector:i4]) {
                CLOG("[sbhome] calling 4-arg init...");
                @try {
                    rf = ((id(*)(id,SEL,id,id,unsigned long,unsigned long))objc_msgSend)(
                            [rfc2 alloc], i4, @"com.apple.springboard", @"KAGURA Home", (unsigned long)3, (unsigned long)4);
                    CLOG("[sbhome] rootFolder(4-arg) = %p (%s)", rf, rf?class_getName([rf class]):"-");
                 } @catch (NSException* e) { CLOG("[sbhome] 4-arg init threw: %s", e.reason.UTF8String); }
                 if (rf) {
                     if (mdl && class_getInstanceMethod([rf class], sel_registerName("setModel:"))) {
                         @try { ((void(*)(id,SEL,id))objc_msgSend)(rf, sel_registerName("setModel:"), mdl); CLOG("[sbhome] rootFolder setModel:"); }
                         @catch (NSException* e) { CLOG("[sbhome] rootFolder setModel threw %s", e.reason.UTF8String); }
                     }
                     @try { ((void(*)(id,SEL))objc_msgSend)(rf, sel_registerName("addEmptyList")); CLOG("[sbhome] addEmptyList ok"); } @catch (NSException* e) { CLOG("[sbhome] addEmptyList threw"); }
                    id lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("lists")); } @catch (NSException* e) {}
                    CLOG("[sbhome] rootFolder.lists=%lu", (unsigned long)[lists count]);
                    // Populate the model's lists BEFORE the root folder controller is created, so
                    // SBFolderView builds the page list with its icons present from the start.
                    if (iconRepository) {
                        SEL addOpts = sel_registerName("addIcon:options:");
                        id dockM = nil; @try { dockM = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("dock")); } @catch (NSException* e) {}
                        if (modelSileoIcon && dockM && [dockM respondsToSelector:addOpts]) @try { ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(dockM, addOpts, modelSileoIcon, (NSUInteger)0); } @catch (NSException* e) {}
                        id repoIcons = nil; @try { repoIcons = ((id(*)(id,SEL))objc_msgSend)(iconRepository, sel_registerName("icons")); } @catch (NSException* e) {}
                        for (int li = 0; li < 4; li++) {
                            id lm = nil; @try { lm = ((id(*)(id,SEL,unsigned long))objc_msgSend)(rf, sel_registerName("listAtIndex:"), (unsigned long)li); } @catch (NSException* e) {}
                            if (!lm) break;
                            id ic = nil; @try { ic = ((id(*)(id,SEL))objc_msgSend)(lm, sel_registerName("icons")); } @catch (NSException* e) {}
                            unsigned long gs = 0; @try { gs = (unsigned long)((unsigned long(*)(id,SEL))objc_msgSend)(lm, sel_registerName("gridSize")); } @catch (NSException* e) {}
                            CLOG("[sbhome] list[%d]=%p icons=%lu gridSize=%lu isDock=%d", li, lm, (unsigned long)[ic count], gs, lm==dockM);
                            if (lm == dockM) continue;
                            // A hand-built 4-arg SBRootFolder may not have back-linked its list models
                            // to the icon model; without that the list rejects icon insertions.
                            if (mdl && [lm respondsToSelector:sel_registerName("setModel:")]) { @try { ((void(*)(id,SEL,id))objc_msgSend)(lm, sel_registerName("setModel:"), mdl); } @catch (NSException* e) {} }
                            NSMutableArray* toAdd = [NSMutableArray array];
                            for (id icn in repoIcons) { if (icn == modelSileoIcon) continue; [toAdd addObject:icn]; if (toAdd.count >= 8) break; }
                            SEL insArr = sel_registerName("insertIcons:atIndex:options:");
                            if ([lm respondsToSelector:insArr]) { @try { ((void(*)(id,SEL,id,unsigned long,NSUInteger))objc_msgSend)(lm, insArr, toAdd, (unsigned long)0, (NSUInteger)0); CLOG("[sbhome] list[%d] insertIcons:%lu", li, (unsigned long)toAdd.count); } @catch (NSException* e) { CLOG("[sbhome] insertIcons threw %s", e.reason.UTF8String); } }
                            else CLOG("[sbhome] list[%d] no insertIcons:atIndex:options:", li);
                            id after = nil; @try { after = ((id(*)(id,SEL))objc_msgSend)(lm, sel_registerName("icons")); } @catch (NSException* e) {}
                            CLOG("[sbhome] seeded list[%d] now=%lu", li, (unsigned long)[after count]);
                        }
                    }
                }
            }
        }
        for (Class cc = NSClassFromString(@"SBRootFolderController"); cc && cc != [NSObject class]; cc = class_getSuperclass(cc)) {
            unsigned int n = 0; Ivar* ivs = class_copyIvarList(cc, &n);
            CLOG("[sbhome] class %s ivars=%u", class_getName(cc), n);
            for (unsigned int k = 0; k < n; k++) {
                const char* nm = ivar_getName(ivs[k]);
                if (!nm) continue;
                if (strstr(nm, "folder") || strstr(nm, "Folder") || strstr(nm, "model") || strstr(nm, "Model"))
                    CLOG("[sbhome]  %s :: %s", class_getName(cc), nm);
            }
            if (ivs) free(ivs);
        }
        id rfcProbe = NSClassFromString(@"SBRootFolderController") ? ((id(*)(id,SEL))objc_msgSend)([NSClassFromString(@"SBRootFolderController") alloc], sel_registerName("init")) : nil;
        if (rfcProbe) {
            for (Class cc = object_getClass(rfcProbe); cc && cc != [NSObject class]; cc = class_getSuperclass(cc)) {
                unsigned int n = 0; Ivar* ivs = class_copyIvarList(cc, &n);
                for (unsigned int k = 0; k < n; k++) {
                    const char* nm = ivar_getName(ivs[k]);
                    if (!nm) continue;
                    if (strstr(nm, "folder") || strstr(nm, "Folder")) {
                        id v = object_getIvar(rfcProbe, ivs[k]);
                        CLOG("[sbhome]  probe %s = %p (%s)", nm, v, v?class_getName([v class]):"-");
                    }
                }
                if (ivs) free(ivs);
            }
        }
         CLOG("[sbhome] store=%p model=%p rootFolder=%p", st, mdl, rf);
         if (rf && modelSileoIcon && !KGRGetenv("KAGURA_SBHOME")) {
             id dockModelForInsert = nil;
             @try { dockModelForInsert = ((id(*)(id,SEL))objc_msgSend)(rf, sel_registerName("dock")); } @catch (NSException* e) {}
             SEL addWithOptions = sel_registerName("addIcon:options:");
             if (dockModelForInsert && [dockModelForInsert respondsToSelector:addWithOptions]) {
                 @try { ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(dockModelForInsert, addWithOptions, modelSileoIcon, (NSUInteger)0); CLOG("[sbhome] repository icon inserted into Dock model"); }
                 @catch (NSException* e) { CLOG("[sbhome] Dock model repository insert threw: %s", e.reason.UTF8String); }
             }
         }
         // Feasibility probe: hand our icon model to the real SBHIconManager and see whether it
         // produces a native root folder + root folder controller (which brings the native icon
         // drag manager and folder creation).
         if (!nativeIconManager && mdl) {
             Class managerClass = NSClassFromString(@"SBHIconManager");
             SEL initScene = sel_registerName("initWithWindowScene:");
             if ([managerClass instancesRespondToSelector:initScene]) {
                 @try {
                     nativeIconManager = ((id(*)(id,SEL,id))objc_msgSend)([managerClass alloc], initScene, scene);
                     g_sbh_icon_manager = nativeIconManager;
                     if (nativeIconManager && class_getInstanceMethod(object_getClass(nativeIconManager), sel_registerName("setDelegate:")))
                         ((void(*)(id,SEL,id))objc_msgSend)(nativeIconManager, sel_registerName("setDelegate:"), root);
                     if (nativeIconManager && class_getInstanceMethod(object_getClass(nativeIconManager), sel_registerName("setIconModel:")))
                         ((void(*)(id,SEL,id))objc_msgSend)(nativeIconManager, sel_registerName("setIconModel:"), mdl);
                     id cache = sbh_home_object(nativeIconManager, "iconImageCache");
                     if (cache) g_sbh_icon_image_cache = cache;
                     CLOG("[graph] scene-based manager=%p model=%p cache=%p", nativeIconManager, mdl, cache);
                 } @catch (NSException *e) { CLOG("[graph] scene-based manager threw: %s", e.reason.UTF8String); }
             } else CLOG("[graph] SBHIconManager initWithWindowScene: unavailable");
         }
         if (nativeIconManager && mdl) {
             g_sbh_model = mdl;
             sbh_save_home_state();
             @try {
                 id im0 = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("iconModel"));
                 id imRoot0 = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("rootFolder"));
                 id imRFC0 = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("rootFolderController"));
                 CLOG("[sbhim] own model=%p rootFolder=%p (%s) rfc=%p (%s)", im0, imRoot0, imRoot0?class_getName([imRoot0 class]):"-", imRFC0, imRFC0?class_getName([imRFC0 class]):"-");
                 if (imRFC0) nativeRootController = imRFC0;
                 if (imRoot0 && !rf) rf = imRoot0;
                 if (mdl) {
                     @try {
                         ((void(*)(id,SEL,id))objc_msgSend)(nativeIconManager, sel_registerName("setIconModel:"), mdl);
                         id imRoot = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("rootFolder"));
                         id imRFC = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("rootFolderController"));
                         CLOG("[sbhim] setIconModel -> rootFolder=%p (%s) rfc=%p (%s)", imRoot, imRoot?class_getName([imRoot class]):"-", imRFC, imRFC?class_getName([imRFC class]):"-");
                         if (imRFC) nativeRootController = imRFC;
                         if (imRoot && !rf) rf = imRoot;
                     } @catch (NSException* e) { CLOG("[sbhim] setIconModel threw %s", e.reason.UTF8String); }
                 }
             } @catch (NSException* e) { CLOG("[sbhim] threw %s", e.reason.UTF8String); }
         }
        Class rfcC = NSClassFromString(@"SBRootFolderController");
        id rfc = nativeRootController;
        // Build the grid layout provider first and construct via the stock configuration so that
        // SBFolderView creates a page SBIconListView per list (a bare -init gave only a dock).
        {
            Class pc = NSClassFromString(@"SBHDefaultIconListLayoutProvider");
            SEL lsel = sel_registerName("layoutForIconLocation:");
            if (pc && [pc instancesRespondToSelector:lsel]) {
                @try { layoutProv = ((id(*)(id,SEL))objc_msgSend)([pc alloc], sel_registerName("init")); } @catch (NSException* e) {}
            }
            CLOG("[sbhome] layoutProv=%p (%s)", layoutProv, layoutProv?class_getName([layoutProv class]):"-");
            // Temporarily disabled: do not construct or register a trailing Library page.
            if (NO && !KGRGetenv("KAGURA_DISABLE_NATIVE_LIBRARY") && mdl && nativeIconManager && !g_sbh_native_library) {
                sbh_create_native_library(mdl, nativeIconManager, layoutProv, g_sbh_icon_image_cache);
            }
            Class cfgC = NSClassFromString(@"SBRootFolderControllerConfiguration");
            if (rfcC && rf && cfgC) {
                @try {
                    id cfg = ((id(*)(id,SEL))objc_msgSend)([cfgC alloc], sel_registerName("init"));
                    if ([cfg respondsToSelector:sel_registerName("setFolder:")]) ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setFolder:"), rf);
                    if (layoutProv && [cfg respondsToSelector:sel_registerName("setListLayoutProvider:")]) ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setListLayoutProvider:"), layoutProv);
                    if (g_sbh_icon_image_cache && [cfg respondsToSelector:sel_registerName("setIconImageCache:")]) ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setIconImageCache:"), g_sbh_icon_image_cache);
                    // The stock controller creates its SBIconViews through this provider and
                    // its drag/folder machinery through the folder delegate. Without these the
                    // controller can render the outer folder view but leave the dock/page empty.
                    if (nativeIconManager && [cfg respondsToSelector:sel_registerName("setIconViewProvider:")])
                        ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setIconViewProvider:"), nativeIconManager);
                    if (nativeIconManager && [cfg respondsToSelector:sel_registerName("setFolderDelegate:")])
                        ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setFolderDelegate:"), nativeIconManager);
                    if (nativeIconManager && [cfg respondsToSelector:sel_registerName("setDelegate:")])
                        ((void(*)(id,SEL,id))objc_msgSend)(cfg, sel_registerName("setDelegate:"), nativeIconManager);
                    if (g_sbh_native_library) {
                        sbh_set_object(cfg, "setTrailingCustomViewController:", g_sbh_native_library);
                        sbh_set_object(cfg, "setTrailingCustomViewControllers:", @[g_sbh_native_library]);
                        CLOG("[library] set as trailing custom view controller in config");
                    }
                    rfc = ((id(*)(id,SEL,id))objc_msgSend)([rfcC alloc], sel_registerName("initWithConfiguration:"), cfg);
                    CLOG("[sbhome] rfc initWithConfiguration -> %p (%s)", rfc, rfc?class_getName([rfc class]):"-");
                    if (rfc) {
                        id tvc = sbh_home_object(rfc, "trailingCustomViewControllers");
                        CLOG("[library] rfc trailing after init=%s", [[tvc description] UTF8String] ?: "-");
                    }
                } @catch (NSException* e) { CLOG("[sbhome] initWithConfiguration threw %s", e.reason.UTF8String); }
            }
        }
        if (!rfc && rfcC) { SEL is3 = sel_registerName("initWithFolder:");
            CLOG("[sbhome] rfc responds initWithFolder: %d rf=%p", (int)[rfcC instancesRespondToSelector:is3], rf);
            if (rf && [rfcC instancesRespondToSelector:is3]) { @try { rfc = ((id(*)(id,SEL,id))objc_msgSend)([rfcC alloc], is3, rf); CLOG("[sbhome] rfc initWithFolder -> %p", rfc); } @catch (NSException* e) { CLOG("[sbhome] initWithFolder threw %s", e.reason.UTF8String); } }
            if (!rfc) { @try { rfc = ((id(*)(id,SEL))objc_msgSend)([rfcC alloc], sel_registerName("init")); } @catch (NSException* e) {} }
            if (rfc && mdl) { @try { ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("setModel:"), mdl); } @catch (NSException* e) {} }
            // hand our root folder to the controller and give it a grid layout provider
            if (rfc && rf) {
                @try { ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("setFolder:"), rf);
                       CLOG("[sbhome] rfc setFolder: ok"); } @catch (NSException* e) { CLOG("[sbhome] setFolder threw %s", e.reason.UTF8String); }
                // Do NOT enumerate every class here: objc_getClassList realizes all classes, which
                // triggers Swift metadata initialization and hangs under the hosted SpringBoard.
                const char* provs[] = {"SBHDefaultIconListLayoutProvider", NULL};
                SEL lsel = sel_registerName("layoutForIconLocation:");
                for (int pi = 0; provs[pi]; pi++) {
                    Class pc = NSClassFromString([NSString stringWithUTF8String:provs[pi]]);
                    if (!pc) { CLOG("[sbhome] no class %s", provs[pi]); continue; }
                    BOOL inst = [pc instancesRespondToSelector:lsel];
                    CLOG("[sbhome] %s = %p respondsLayout=%d", provs[pi], pc, (int)inst);
                    if (!inst) continue;
                    @try {
                        id prov = ((id(*)(id,SEL))objc_msgSend)([pc alloc], sel_registerName("init"));
                        if (prov) { ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("setListLayoutProvider:"), prov);
                                    layoutProv = prov;
                                    CLOG("[sbhome] setListLayoutProvider(%s) ok -> %p", provs[pi], prov); break; }
                    } @catch (NSException* e) { CLOG("[sbhome] %s threw: %s", provs[pi], e.reason.UTF8String); }
                }
                // verify the controller took the folder
                for (Class cc = object_getClass(rfc); cc && cc != [NSObject class]; cc = class_getSuperclass(cc)) {
                    unsigned int n2 = 0; Ivar* ivs2 = class_copyIvarList(cc, &n2);
                    for (unsigned int k2 = 0; k2 < n2; k2++) {
                        const char* nm2 = ivar_getName(ivs2[k2]);
                        if (nm2 && !strcmp(nm2, "_folder")) {
                            id fv = object_getIvar(rfc, ivs2[k2]);
                            CLOG("[sbhome] controller _folder = %p (%s)", fv, fv?class_getName([fv class]):"-");
                        }
                    }
                    if (ivs2) free(ivs2);
                }
            } }
        CLOG("[sbhome] rfc=%p", rfc);
        if (NO && !KGRGetenv("KAGURA_DISABLE_NATIVE_LIBRARY") && mdl && nativeIconManager && rfc) {
            id library = g_sbh_native_library ?: sbh_create_native_library(mdl, nativeIconManager, layoutProv, g_sbh_icon_image_cache);
            if (library) {
                Class presenterClass = NSClassFromString(@"SBHModalLibraryPresenter");
                SEL presenterInit = sel_registerName("initWithContainerViewController:libraryViewController:");
                id nativePresenter = nil;
                if (presenterClass && [presenterClass instancesRespondToSelector:presenterInit]) {
                    @try { nativePresenter = ((id(*)(id,SEL,id,id))objc_msgSend)([presenterClass alloc], presenterInit, root, library); }
                    @catch (NSException *e) { CLOG("[library] modal presenter init threw %s", e.reason.UTF8String); }
                }
                (void)nativePresenter;
                sbh_set_object(library, "setPresenter:", root);
                sbh_set_object(library, "setHomeScreenIconTransitionAnimatorDelegate:", root);
                CLOG("[library] using forwarding library presenter %p", root);
                sbh_set_object(rfc, "setOverlayLibraryViewController:", library);
                sbh_set_object(nativeIconManager, "setOverlayLibraryViewController:", library);
                if ([rfc respondsToSelector:sel_registerName("configureForPresentingLibraryViewController:")])
                    ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("configureForPresentingLibraryViewController:"), library);
                id dock = sbh_home_object(nativeIconManager, "floatingDockViewController");
                g_sbh_floating_dock = dock;
                if (dock && [dock respondsToSelector:sel_registerName("configureForPresentingLibraryViewController:")])
                    ((void(*)(id,SEL,id))objc_msgSend)(dock, sel_registerName("configureForPresentingLibraryViewController:"), library);
                sbh_set_bool(rfc, "setLibraryPodIconEnabled:", YES);
                sbh_set_bool(rfc, "setLibraryPodIconVisible:", YES);
                sbh_set_bool(dock, "setLibraryPodIconEnabled:", YES);
                sbh_set_bool(dock, "setLibraryPodIconVisible:", YES);
                CLOG("[library] attached to root folder controller and icon manager");
            }
        }
        CLOG("[graph] ic=%p ic.model=%p im=%p im.model=%p model=%p", g_sbh_icon_controller,
             sbh_home_object(g_sbh_icon_controller, "iconModel"), nativeIconManager,
             sbh_home_object(nativeIconManager, "iconModel"), mdl);
        CLOG("[graph] ic.root=%p im.root=%p model.root=%p rfc.folder=%p root=%p root.model=%p",
             sbh_home_object(g_sbh_icon_controller, "rootFolder"), sbh_home_object(nativeIconManager, "rootFolder"),
             sbh_home_object(mdl, "rootFolder"), sbh_home_object(rfc, "folder"), rf, sbh_home_object(rf, "model"));
        UIView* hv = nil;
        if ([rfc isKindOfClass:UIViewController.class]) [root addChildViewController:(UIViewController *)rfc];
        if (rfc) { @try { hv = ((id(*)(id,SEL))objc_msgSend)(rfc, sel_registerName("view")); } @catch (NSException* e) {} }
        CLOG("[sbhome] homeView=%p (%s)", hv, hv?class_getName([hv class]):"-");
        if (hv) {
            hv.frame = root.view.bounds;
            hv.autoresizingMask = UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
            [root.view addSubview:hv];
            if ([rfc isKindOfClass:UIViewController.class]) [(UIViewController *)rfc didMoveToParentViewController:root];
            g_sbh_rfc = rfc;
            g_sbh_homeView = hv;
            if (g_sbh_native_library) {
                Class rootViewClass = NSClassFromString(@"SBRootFolderView");
                UIView *rootFolderView = nil;
                NSMutableArray *viewQueue = [NSMutableArray arrayWithObject:hv];
                while (viewQueue.count) {
                    UIView *candidate = viewQueue.lastObject; [viewQueue removeLastObject];
                    if (rootViewClass && [candidate isKindOfClass:rootViewClass]) { rootFolderView = candidate; break; }
                    [viewQueue addObjectsFromArray:candidate.subviews];
                }
                if (!rootFolderView) rootFolderView = hv;
                g_sbh_root_folder_view = rootFolderView;
                sbh_set_object(rootFolderView, "setTrailingCustomViewController:", g_sbh_native_library);
                sbh_set_object(rootFolderView, "setTrailingCustomViewControllers:", @[g_sbh_native_library]);
                if ([g_sbh_native_library isKindOfClass:UIViewController.class])
                    [(UIViewController *)g_sbh_native_library loadViewIfNeeded];
                [rootFolderView setNeedsLayout];
                [rootFolderView layoutIfNeeded];
                id controllers = sbh_home_object(rootFolderView, "trailingCustomViewControllers");
                NSInteger pageCount = 0;
                if ([rootFolderView respondsToSelector:sel_registerName("trailingCustomPageCount")])
                    pageCount = ((NSInteger(*)(id,SEL))objc_msgSend)(rootFolderView, sel_registerName("trailingCustomPageCount"));
                CLOG("[library] rootFolderView class=%s respondsSet=%d trailing controllers=%s pages=%ld", class_getName(rootFolderView.class),
                     (int)[rootFolderView respondsToSelector:sel_registerName("setTrailingCustomViewControllers:")],
                     [[controllers description] UTF8String] ?: "-", (long)pageCount);
                id trailingView = sbh_home_object(rootFolderView, "trailingCustomView");
                UIView *libraryView = [g_sbh_native_library isKindOfClass:UIViewController.class] ? ((UIViewController *)g_sbh_native_library).view : nil;
                CLOG("[library] trailingView=%p frame=%s super=%s libraryView=%p frame=%s super=%s hidden=%d",
                     trailingView, trailingView ? NSStringFromCGRect([(UIView *)trailingView frame]).UTF8String : "-",
                     trailingView ? class_getName([(UIView *)trailingView superview].class) : "-",
                     libraryView, libraryView ? NSStringFromCGRect(libraryView.frame).UTF8String : "-",
                     libraryView ? class_getName(libraryView.superview.class) : "-", (int)libraryView.hidden);
                if (trailingView && libraryView) {
                    CGRect pageFrame = ((UIView *)hv).bounds;
                    [(UIView *)trailingView setFrame:pageFrame];
                    [libraryView setFrame:pageFrame];
                    [rootFolderView setNeedsLayout];
                    [rootFolderView layoutIfNeeded];
                    CLOG("[library] forced trailing frame=%s", NSStringFromCGRect(pageFrame).UTF8String);
                }
                [hv setNeedsLayout];
                [hv layoutIfNeeded];
            }

            // Wire the real SBHIconManager as the root folder controller's delegate so SpringBoard's
            // own drag manager handles the drop (reorder) and folder creation.
            if (nativeIconManager && rfc && [rfc respondsToSelector:sel_registerName("setDelegate:")]) {
                @try { ((void(*)(id,SEL,id))objc_msgSend)(rfc, sel_registerName("setDelegate:"), nativeIconManager); CLOG("[sbhome] rfc setDelegate: SBHIconManager"); }
                @catch (NSException* e) { CLOG("[sbhome] rfc setDelegate threw %s", e.reason.UTF8String); }
            }
            // Let the icon manager own our root folder controller so its icon drag manager (which
            // performs the drop/reorder and folder creation) is created and wired.
            if (nativeIconManager && rfc && [nativeIconManager respondsToSelector:sel_registerName("setRootFolderController:")]) {
                @try { ((void(*)(id,SEL,id))objc_msgSend)(nativeIconManager, sel_registerName("setRootFolderController:"), rfc); CLOG("[sbhome] iconManager setRootFolderController: rfc"); }
                @catch (NSException* e) { CLOG("[sbhome] setRootFolderController threw %s", e.reason.UTF8String); }
                @try {
                    id dm = ((id(*)(id,SEL))objc_msgSend)(nativeIconManager, sel_registerName("iconDragManager"));
                    id oldDelegate = sbh_home_object(dm, "delegate");
                    CLOG("[sbhome] iconDragManager=%p (%s) delegate=%p (%s)", dm, dm?class_getName([dm class]):"-",
                         oldDelegate, oldDelegate?class_getName([oldDelegate class]):"-");
                    if (dm && [dm respondsToSelector:sel_registerName("setDelegate:")]) {
                        @try { ((void(*)(id,SEL,id))objc_msgSend)(dm, sel_registerName("setDelegate:"), nativeIconManager); CLOG("[sbhome] iconDragManager delegate -> iconManager"); }
                        @catch (NSException* e) { CLOG("[sbhome] iconDragManager setDelegate threw %s", e.reason.UTF8String); }
                    }
                } @catch (NSException* e) { CLOG("[sbhome] iconDragManager threw %s", e.reason.UTF8String); }
            }
            g_sbh_native_icon_input = NO;
            if (nativeIconManager && !KGRGetenv("KAGURA_LEGACY_ICON_INPUT")) {
                g_sbh_native_icon_input = KGInstallNativeIconLaunchDelegate(nativeIconManager,
                    NSProtocolFromString(@"SBHIconManagerDelegate"),
                    ^BOOL(id manager, id iconView, id actions, NSInteger flags) {
                        CLOG("[native-input] final launch callback flags=%ld actions=%s", (long)flags,
                            [actions description].UTF8String ?: "nil");
                        return sbh_launch_guest_from_icon_view(iconView, "native-input");
                    });
                id launchDelegate = sbh_home_object(nativeIconManager, "delegate");
                CLOG("[native-input] route=%s delegate=%s", g_sbh_native_icon_input ? "native" : "legacy-fallback",
                    launchDelegate ? class_getName(object_getClass(launchDelegate)) : "nil");
            }
            if (hv) {
                if (!g_sbh_native_icon_input) {
                    UILongPressGestureRecognizer* lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(sbhHomeLongPress:)];
                    lp.minimumPressDuration = 0.4;
                    lp.allowableMovement = 1e9;
                    lp.cancelsTouchesInView = NO;
                    lp.delegate = self;
                    [hv addGestureRecognizer:lp];
                }
                UITapGestureRecognizer* tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(sbhHomeTap:)];
                tap.cancelsTouchesInView = NO;
                tap.delegate = self;
                if (g_sbh_native_icon_input)
                    objc_setAssociatedObject(tap, &g_sbh_catalog_input_key, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                [hv addGestureRecognizer:tap];
                // Icon taps land on the SBIconView itself, so give every icon its own recogniser.
                g_sbh_scene_delegate = self;
                sbh_install_icon_tap_hook();
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [self sbhMonitorTrailingLibraryPage];
                });
                for (int i = 1; i <= 5; i++) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        sbh_augment_all_icon_views(g_sbh_homeView ?: root.view);
                    });
                }
                CLOG("[sbhome] input=%s", g_sbh_native_icon_input ? "native icons; host catalog and empty-home dismissal" : "legacy host recognizers");
                if (KGRGetenv("KAGURA_FOLDER_AUTO_TEST")) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        id rootModel = g_sbh_model;
                        id root = nil;
                        @try { root = ((id(*)(id,SEL))objc_msgSend)(rootModel, sel_registerName("rootFolder")); } @catch (NSException *e) {}
                        NSArray *lists = nil; @try { lists = ((id(*)(id,SEL))objc_msgSend)(root, sel_registerName("lists")); } @catch (NSException *e) {}
                        id chosenList = nil, a = nil, b = nil;
                        for (id list in lists) {
                            id icons = nil; @try { icons = ((id(*)(id,SEL))objc_msgSend)(list, sel_registerName("icons")); } @catch (NSException *e) {}
                            for (id icon in icons) {
                                if (!sbh_icon_bundle_id(icon).length) continue;
                                if (!a) a = icon;
                                else { b = icon; chosenList = list; break; }
                            }
                            if (b) break;
                            a = nil;
                        }
                        CLOG("[folder-auto] root=%p lists=%lu source=%p a=%p b=%p", root, (unsigned long)[lists count], chosenList, a, b);
                        if (chosenList && a && b) {
                            g_dv_srcModel = chosenList;
                            g_dv_srcList = nil;
                            [self sbhFolderFromIcon:a andIcon:b];
                        }
                    });
                }
                if (KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && sbh_guest_backend_is_apex()) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        NSString* err = nil;
                        BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:hv.window.windowScene error:&err];
                        CLOG("[guest] autolaunch ok=%d err=%s", ok, err.UTF8String ?: "(nil)");
                    });
                }
                // Our custom long-press drag needs to win over SpringBoard's native UIDragInteraction.
                if (!sbh_drag_mode_native()) sbh_strip_drag_interactions(hv);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (!sbh_drag_mode_native()) {
                        sbh_strip_drag_interactions(hv);
                        CLOG("[sbhome] stripped native drag interactions (custom drag mode)");
                    }
                });
            }
            [hv setNeedsLayout]; [hv layoutIfNeeded];
            CLOG("[sbhome] attached; subviews=%lu", (unsigned long)hv.subviews.count);
            // Probe: does the stock editing mode (jiggle + delete badges + native drag) engage?
            if (KGRGetenv("KAGURA_EDIT")) {
                for (id target in @[rfc ?: (id)[NSNull null]]) {
                    if (target == (id)[NSNull null]) continue;
                    SEL se = sel_registerName("setEditing:animated:");
                    if ([target respondsToSelector:se]) {
                        @try { ((void(*)(id,SEL,BOOL,BOOL))objc_msgSend)(target, se, YES, NO); CLOG("[sbhome] %s setEditing:YES", class_getName([target class])); }
                        @catch (NSException* e) { CLOG("[sbhome] setEditing threw %s", e.reason.UTF8String); }
                    }
                }
            }
        // walk the home view hierarchy looking for the dock / icon list views
        int level = 0;
        __block UIView* dockListView = nil;
        __block UIView* pageListView = nil;
        __block UIView* folderView = nil;
        NSMutableArray* queue = [NSMutableArray arrayWithObject:hv];
        NSMutableArray* depths = [NSMutableArray arrayWithObject:@0];
        int found = 0;
        while (queue.count && found < 24) {
            UIView* v = queue[0]; int d = [depths[0] intValue];
            [queue removeObjectAtIndex:0]; [depths removeObjectAtIndex:0];
            const char* cn = class_getName([v class]);
            if (strstr(cn, "FolderView")) folderView = v;
            if (strstr(cn, "Dock") || strstr(cn, "IconList") || strstr(cn, "Page") || strstr(cn, "Grid")) {
                CLOG("[sbhome]  L%d %s wh=%.0f,%.0f subviews=%lu", d, cn, v.frame.size.width, v.frame.size.height, (unsigned long)v.subviews.count);
                if (strstr(cn, "SBDockIconListView")) dockListView = v;
                else if (strstr(cn, "SBIconListView")) pageListView = v;
                found++;
            }
            for (UIView* sv in v.subviews) { [queue addObject:sv]; [depths addObject:@(d+1)]; }
        }
        (void)level;
        // Observe the model populated through the Sileo IconState and repository.
        // The stock SBDockIconListView owns all SBIconView creation and layout.
        id dockModel = nil;
        if (rf) {
            SEL dk = sel_registerName("dock");
            if ([rf respondsToSelector:dk]) { @try { dockModel = ((id(*)(id,SEL))objc_msgSend)(rf, dk); } @catch (NSException* e) {} }
            CLOG("[sbhome] rootFolder.dock = %p (%s)", dockModel, dockModel?class_getName([dockModel class]):"-");
            if (dockModel) {
                unsigned long ic2 = 0;
                SEL icn = sel_registerName("iconCount");
                if ([dockModel respondsToSelector:icn]) @try { ic2 = (unsigned long)((unsigned long(*)(id,SEL))objc_msgSend)(dockModel, icn); } @catch (NSException* e) {}
                CLOG("[sbhome] dock model iconCount=%lu", ic2);
                id modelIcons = nil;
                @try { modelIcons = ((id(*)(id,SEL))objc_msgSend)(dockModel, sel_registerName("icons")); } @catch (NSException* e) {}
                CLOG("[sbhome] dock model icons=%lu", (unsigned long)[modelIcons count]);
            }
        }
        // Hand the dock's model to its stock list view so SpringBoard's own provider creates and
        // lays out the SBIconView. No view instance is constructed here.
        if (dockListView && dockModel) {
            // Give the stock list the real icon image cache BEFORE it builds cells, so its
            // natively-created SBIconViews can render (our cache seam supplies the Sileo image).
            if (g_sbh_icon_image_cache) {
                SEL sic = sel_registerName("setIconImageCache:");
                if (class_getInstanceMethod([dockListView class], sic)) {
                    @try { ((void(*)(id,SEL,id))objc_msgSend)(dockListView, sic, g_sbh_icon_image_cache); CLOG("[sbhome] dock list setIconImageCache: %p", g_sbh_icon_image_cache); }
                    @catch (NSException* e) { CLOG("[sbhome] dock list setIconImageCache threw: %s", e.reason.UTF8String); }
                }
            }
            SEL dockSetModel = sel_registerName("setModel:");
            if (class_getInstanceMethod([dockListView class], dockSetModel)) {
                @try { ((void(*)(id,SEL,id))objc_msgSend)(dockListView, dockSetModel, dockModel); CLOG("[sbhome] stock dock list setModel:"); }
                @catch (NSException* e) { CLOG("[sbhome] dock list setModel threw: %s", e.reason.UTF8String); }
            }
            SEL dockReload = sel_registerName("reloadData");
            if (class_getInstanceMethod([dockListView class], dockReload)) {
                @try { ((void(*)(id,SEL))objc_msgSend)(dockListView, dockReload); CLOG("[sbhome] stock dock list reloadData"); }
                @catch (NSException* e) { CLOG("[sbhome] dock reloadData threw: %s", e.reason.UTF8String); }
            }
            [dockListView setNeedsLayout];
            [dockListView layoutIfNeeded];
            // SBDockView's blurred background is a sibling; keep the icon list above it.
            if (dockListView.superview) [dockListView.superview bringSubviewToFront:dockListView];
            CLOG("[sbhome] automatic dock layout subviews=%lu front=%d", (unsigned long)dockListView.subviews.count,
                 (int)(dockListView.superview.subviews.lastObject == dockListView));
            NSMutableArray *dockInteractions = [NSMutableArray array];
            for (id interaction in dockListView.interactions) [dockInteractions addObject:NSStringFromClass([interaction class])];
            CLOG("[sbhome] dock interactions=[%s]", [[dockInteractions componentsJoinedByString:@"|"] UTF8String]);
        }
        // Wire the main page's SBIconListView to the root folder's first list and, if the store did
        // not populate it, seed it from the repository icons (same idea as the Dock list). No
        // SBIconView is constructed here; SpringBoard's own list/provider pipeline renders them.
        // The hierarchy walk above can end on *any* page, especially the last
        // one. Native SpringBoardHome already binds every page to its own model;
        // forcing list zero here duplicates page one until the next edit reload.
        // Keep the historical single-page wiring only for the legacy fallback.
        if (!g_sbh_native_icon_input && pageListView && rf) {
            @try {
                id pageModel = ((id(*)(id,SEL,unsigned long))objc_msgSend)(rf, sel_registerName("listAtIndex:"), (unsigned long)0);
                CLOG("[sbhome] page listAtIndex:0 = %p (%s)", pageModel, pageModel?class_getName([pageModel class]):"-");
                if (pageModel) {
                    SEL pSetModel = sel_registerName("setModel:");
                    if (class_getInstanceMethod([pageListView class], pSetModel)) { ((void(*)(id,SEL,id))objc_msgSend)(pageListView, pSetModel, pageModel); CLOG("[sbhome] page list setModel:"); }
                    id pIcons = ((id(*)(id,SEL))objc_msgSend)(pageModel, sel_registerName("icons"));
                    CLOG("[sbhome] page list model icons=%lu", (unsigned long)[pIcons count]);
                    if ([pIcons count] == 0 && iconRepository) {
                        id repoIcons = nil;
                        @try { repoIcons = ((id(*)(id,SEL))objc_msgSend)(iconRepository, sel_registerName("icons")); } @catch (NSException* e) {}
                        SEL addOpts = sel_registerName("addIcon:options:");
                        unsigned long idx = 0;
                        id dockIcons = nil;
                        @try { dockIcons = ((id(*)(id,SEL))objc_msgSend)(dockModel, sel_registerName("icons")); } @catch (NSException* e) {}
                        for (id ic in repoIcons) {
                            if (dockIcons && [dockIcons containsObject:ic]) continue;
                            if ([pageModel respondsToSelector:addOpts]) { @try { ((void(*)(id,SEL,id,NSUInteger))objc_msgSend)(pageModel, addOpts, ic, (NSUInteger)0); idx++; } @catch (NSException* e) { CLOG("[sbhome] page add threw %s", e.reason.UTF8String); } }
                            if (idx >= 8) break;
                        }
                        CLOG("[sbhome] page seeded icons=%lu", idx);
                    }
                    SEL prl = sel_registerName("reloadData");
                    if (class_getInstanceMethod([pageListView class], prl)) @try { ((void(*)(id,SEL))objc_msgSend)(pageListView, prl); } @catch (NSException* e) {}
                    // SBIconListView actually creates its icon views from -layoutIconsIfNeeded /
                    // -layoutIconsNow, which a plain layoutIfNeeded does not drive.
                    if ([pageListView respondsToSelector:sel_registerName("layoutIconsIfNeeded")]) @try { ((void(*)(id,SEL))objc_msgSend)(pageListView, sel_registerName("layoutIconsIfNeeded")); } @catch (NSException* e) {}
                    if ([pageListView respondsToSelector:sel_registerName("layoutIconsNow")]) @try { ((void(*)(id,SEL))objc_msgSend)(pageListView, sel_registerName("layoutIconsNow")); } @catch (NSException* e) {}
                    [(UIView*)pageListView setNeedsLayout]; [(UIView*)pageListView layoutIfNeeded];
                    CLOG("[sbhome] page list subviews(now)=%lu", (unsigned long)((UIView*)pageListView).subviews.count);
                    UIView* plv = (UIView*)pageListView;
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        [plv setNeedsLayout]; [plv layoutIfNeeded];
                        CLOG("[sbhome] page list subviews(later)=%lu", (unsigned long)plv.subviews.count);
                    });
                }
            } @catch (NSException* e) { CLOG("[sbhome] page list wiring threw %s", e.reason.UTF8String); }
        }
        // Live page count source for later refreshes (page 2+ can appear via
        // native drags long after startup).
        g_sbh_page_lists_source = rf;
        for (double delay = 1.0; delay <= 3.0; delay += 1.0) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                sbh_refresh_page_control_now();
            });
        }
        // Inspect and, if needed, repair the drag/drop delegation chain (list -> folder view ->
        // folder controller -> SBHIconManager.iconDragManager).
        @try {
            id pdd = (pageListView && [pageListView respondsToSelector:sel_registerName("effectiveDragDelegate")]) ? ((id(*)(id,SEL))objc_msgSend)(pageListView, sel_registerName("effectiveDragDelegate")) : nil;
            id fvd = (folderView && [folderView respondsToSelector:sel_registerName("_dragDelegate")]) ? ((id(*)(id,SEL))objc_msgSend)(folderView, sel_registerName("_dragDelegate")) : nil;
            CLOG("[sbhome] drag chain list.effective=%p (%s) folderView._drag=%p (%s)", pdd, pdd?class_getName([pdd class]):"-", fvd, fvd?class_getName([fvd class]):"-");
            CLOG("[drag-mode] %s automated=%d manual=%d env=%s", sbh_drag_mode_native()?"native":"custom",
                 (int)(KGRGetenv("KAGURA_AUTOMATED_TOUCH")!=NULL), (int)(KGRGetenv("KAGURA_MANUAL_TOUCH")!=NULL),
                 KGRGetenv("KAGURA_DRAG_MODE") ?: "-");
            if (folderView && !fvd && [folderView respondsToSelector:sel_registerName("setDelegate:")]) {
                @try { ((void(*)(id,SEL,id))objc_msgSend)(folderView, sel_registerName("setDelegate:"), rfc); CLOG("[sbhome] folderView setDelegate: rfc"); } @catch (NSException* e) {}
            }
            if (pageListView) {
                NSMutableArray* ints = [NSMutableArray array];
                for (id it in [(UIView*)pageListView interactions]) [ints addObject:NSStringFromClass([it class])];
                CLOG("[sbhome] pageListView interactions=[%s]", [[ints componentsJoinedByString:@"|"] UTF8String]);
            }
        } @catch (NSException* e) { CLOG("[sbhome] drag chain check threw %s", e.reason.UTF8String); }
        // Icon views are created only by SpringBoard's stock list/provider pipeline.
        // When an icon model is populated, let the scene's normal first layout drive its view
        // provider. Replaying reloadData here can enter SpringBoard's unhosted transition path.
        if (rfc && layoutProv && !modelSileoIcon) {
            SEL sla = sel_registerName("setListLayoutProvider:animated:");
            CLOG("[sbhome] rfc responds setListLayoutProvider:animated: %d", (int)[rfc respondsToSelector:sla]);
            if ([rfc respondsToSelector:sla]) {
                @try { ((void(*)(id,SEL,id,BOOL))objc_msgSend)(rfc, sla, layoutProv, NO);
                       CLOG("[sbhome] setListLayoutProvider:animated: ok"); }
                @catch (NSException* e) { CLOG("[sbhome] sla threw: %s", e.reason.UTF8String); }
            }
            // force the view to reload from the model
            SEL rl = sel_registerName("reloadData");
            if ([rfc respondsToSelector:rl]) { @try { ((void(*)(id,SEL))objc_msgSend)(rfc, rl); CLOG("[sbhome] rfc reloadData ok"); } @catch (NSException* e) {} }
            @try { [hv setNeedsLayout]; [hv layoutIfNeeded]; CLOG("[sbhome] relayout ok, hv subviews=%lu", (unsigned long)hv.subviews.count); } @catch (NSException* e) {}
        }
        if (dockListView && modelSileoIcon) {
            for (int tick = 1; tick <= 5; tick++) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(tick * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    id modelIconsNow = nil;
                    @try { modelIconsNow = ((id(*)(id,SEL))objc_msgSend)(dockModel, sel_registerName("icons")); } @catch (NSException* e) {}
                    CLOG("[auto-observe] t=%d list=%p listModel=%p modelIcons=%lu subviews=%lu", tick, dockListView,
                         ((id(*)(id,SEL))objc_msgSend)(dockListView, sel_registerName("model")),
                         (unsigned long)[modelIconsNow count], (unsigned long)dockListView.subviews.count);
                    for (UIView* child in dockListView.subviews) {
                        CLOG("[auto-observe]  child=%s frame=%s", class_getName([child class]), NSStringFromCGRect(child.frame).UTF8String);
                        id displayedIcon = nil;
                        SEL iconSel = sel_registerName("icon");
                        if (class_getInstanceMethod([child class], iconSel)) {
                            @try { displayedIcon = ((id(*)(id,SEL))objc_msgSend)(child, iconSel); } @catch (NSException* e) {}
                        }
                        id displayedApplication = nil;
                        SEL applicationSel = sel_registerName("application");
                        if (displayedIcon && class_getInstanceMethod([displayedIcon class], applicationSel)) {
                            @try { displayedApplication = ((id(*)(id,SEL))objc_msgSend)(displayedIcon, applicationSel); } @catch (NSException* e) {}
                        }
                        NSString* displayedBundleID = nil;
                        if (displayedApplication && [displayedApplication respondsToSelector:sel_registerName("bundleIdentifier")]) {
                            @try { displayedBundleID = ((NSString*(*)(id,SEL))objc_msgSend)(displayedApplication, sel_registerName("bundleIdentifier")); } @catch (NSException* e) {}
                        }
                        CLOG("[auto-observe]  icon=%s app=%s bundle=%s", displayedIcon ? class_getName([displayedIcon class]) : "-",
                             displayedApplication ? class_getName([displayedApplication class]) : "-",
                             displayedBundleID.UTF8String ?: "-");
                        id imageView = nil;
                        SEL imageViewSel = sel_registerName("iconImageView");
                        if (class_getInstanceMethod([child class], imageViewSel)) {
                            @try { imageView = ((id(*)(id,SEL))objc_msgSend)(child, imageViewSel); } @catch (NSException* e) {}
                        }
                        UIImage* childImage = [imageView isKindOfClass:[UIImageView class]] ? ((UIImageView*)imageView).image : nil;
                        CLOG("[auto-observe]  native icon image view=%s image=%p", imageView ? class_getName([imageView class]) : "-",
                             childImage.CGImage);
                        if (imageView) {
                            Class sup = class_getSuperclass([imageView class]);
                            CLOG("[auto-observe]  imageView super=%s", sup ? class_getName(sup) : "-");
                            SEL dispSel = sel_registerName("displayedImage");
                            if (class_getInstanceMethod([imageView class], dispSel)) {
                                @try { UIImage* di = ((UIImage*(*)(id,SEL))objc_msgSend)(imageView, dispSel);
                                        CLOG("[auto-observe]  displayedImage=%p size=%s", di.CGImage, NSStringFromCGSize(di.size).UTF8String); }
                                @catch (NSException* e) { CLOG("[auto-observe]  displayedImage threw %s", e.reason.UTF8String); }
                            }
                            SEL cacheSel = sel_registerName("iconImageCache");
                            id cache = class_getInstanceMethod([imageView class], cacheSel)
                                ? ((id(*)(id,SEL))objc_msgSend)(imageView, cacheSel) : nil;
                            CLOG("[auto-observe]  imageView cache=%s", cache ? class_getName([cache class]) : "-");
                            if (!cache && g_sbh_icon_image_cache) {
                                // Fallback (normally the SBIconImageView hook already supplied the cache
                                // at configuration time): hand the stock image view the cache so
                                // SpringBoard's own pipeline renders Sileo's artwork, and apply the
                                // icon's continuous corner radius.
                                SEL sicv = sel_registerName("setIconImageCache:");
                                if (class_getInstanceMethod([child class], sicv))
                                    @try { ((void(*)(id,SEL,id))objc_msgSend)(child, sicv, g_sbh_icon_image_cache); } @catch (NSException* e) {}
                                if (class_getInstanceMethod([imageView class], sicv))
                                    @try { ((void(*)(id,SEL,id))objc_msgSend)(imageView, sicv, g_sbh_icon_image_cache); } @catch (NSException* e) {}
                                typedef struct { CGSize size; double scale; double cr; } KGSIII2;
                                KGSIII2 ii2; memset(&ii2, 0, sizeof(ii2));
                                if (class_getInstanceMethod([imageView class], sel_registerName("iconImageInfo")))
                                    ii2 = ((KGSIII2(*)(id,SEL))objc_msgSend)(imageView, sel_registerName("iconImageInfo"));
                                UIView* iv2 = (UIView*)imageView;
                                if (ii2.cr > 0.5 && !KGRGetenv("KAGURA_NOMASK")) {
                                    iv2.layer.cornerRadius = (CGFloat)ii2.cr;
                                    iv2.layer.cornerCurve = kCACornerCurveContinuous;
                                    iv2.layer.masksToBounds = YES;
                                }
                                @try { [child setNeedsLayout]; [child layoutIfNeeded]; } @catch (NSException* e) {}
                                @try { ((void(*)(id,SEL,BOOL))objc_msgSend)(imageView, sel_registerName("updateImageAnimated:"), NO); } @catch (NSException* e) {}
                                CLOG("[auto-observe]  supplied cache+squircle to SBIconView (%s)", displayedBundleID.UTF8String ?: "-");
                                cache = class_getInstanceMethod([imageView class], cacheSel)
                                    ? ((id(*)(id,SEL))objc_msgSend)(imageView, cacheSel) : nil;
                            }
                            if (cache && displayedIcon && [cache respondsToSelector:sel_registerName("imageForIcon:")]) {
                                @try { UIImage* ci = ((UIImage*(*)(id,SEL,id))objc_msgSend)(cache, sel_registerName("imageForIcon:"), displayedIcon);
                                        CLOG("[auto-observe]  cache imageForIcon=%p size=%s", ci.CGImage, NSStringFromCGSize(ci.size).UTF8String); }
                                @catch (NSException* e) { CLOG("[auto-observe]  cache imageForIcon threw %s", e.reason.UTF8String); }
                            }
                        }
                    }
                });
            }
        }
        }
    }
    w.rootViewController = root;
    self.window = w;
    [w makeKeyAndVisible];
    CLOG("[show] scene window shown %p scene=%lu sceneWindows=%lu", w,
         (unsigned long)w.windowScene.hash,
         (unsigned long)w.windowScene.windows.count);
    // Hooks were installed before home construction. Deliver lifecycle only
    // once the real model/controller graph is available to their callbacks.
    sbh_notify_springboard_class();
    sbh_start_icon_state_monitor();
    if (g_sbh_state_ignored_ids.count) {
        sbh_hide_state_ignored_views(g_sbh_homeView);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_hide_state_ignored_views(g_sbh_homeView);
            sbh_restore_ignored_icons(g_sbh_icon_repository);
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_hide_state_ignored_views(g_sbh_homeView);
            sbh_restore_ignored_icons(g_sbh_icon_repository);
        });
    }
    if (KGRGetenv("KAGURA_ICON_STATE_LOG")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_log_icon_state("startup");
        });
    }
    if (KGRGetenv("KAGURA_HOME")) {
        // The replica draws its own status bar (the system one is hidden by KGStatusBarHostVC).
        // Never let a status-bar problem take the whole home down.
        @try {
            [KGReplicaStatusBar installInView:root.view];
            CLOG("[show] replica status bar installed on home view");
        } @catch (NSException* e) {
            CLOG("[show] replica status bar failed: %s", e.reason.UTF8String);
        }
        // Home bar / app switcher strip (single tap = home, double tap = running apps).
        extern void KGGuestUIInstallHomeBar(UIWindowScene* scene);
        @try { KGGuestUIInstallHomeBar((UIWindowScene*)scene); CLOG("[show] home bar installed"); }
        @catch (NSException* e) { CLOG("[show] home bar failed: %s", e.reason.UTF8String); }
        // Floating home button: hosted inside the home window. A standalone
        // UIWindow receives sendEvent: but its UIControl targets never fire in
        // this host, so the known-good home-window pipeline carries the button.
        extern void KGHomeButtonInstallInView(UIView* container);
        @try { KGHomeButtonInstallInView(root.view.window ?: root.view); CLOG("[show] floating home button hosted in home window"); }
        @catch (NSException* e) { CLOG("[show] floating home button failed: %s", e.reason.UTF8String); }
        // Native CoverSheet: a downward pull from the top edge opens it, an upward
        // swipe (or the floating home button) closes it. It runs in this process and
        // is deliberately disconnected from the device notification store.
        @try {
            static KGCoverSheetHost *coverSheetHost = nil;
            coverSheetHost = [KGCoverSheetHost installInView:root.view hostController:root];
            CLOG("[coversheet] host installed=%d deferTopEdge=%d", coverSheetHost != nil,
                 root.preferredScreenEdgesDeferringSystemGestures == UIRectEdgeTop);
            // Same unlock motion as the CoverSheet dismissal: icons fly in from
            // outside once SpringBoard has finished building the grid.
            [KGCoverSheetHost playHomeIconFlyInInView:root.view];
            if (coverSheetHost && KGRGetenv("KAGURA_COVERSHEET_SHOW")) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [coverSheetHost presentAnimated:YES];
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        NSString *summary = [coverSheetHost debugSummary];
                        CLOG("[coversheet] %s", summary.UTF8String);
                        [summary writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-coversheet-state.txt"]
                                  atomically:YES encoding:NSUTF8StringEncoding error:nil];
                        [coverSheetHost dumpViewTree];
                    });
                });
            }
        } @catch (NSException* e) {
            CLOG("[coversheet] host install failed: %s", e.reason.UTF8String);
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_clear_tweak_pending();
        });
        // App Library is the native trailing page; no bottom shortcut buttons.
        if (KGRGetenv("KAGURA_SWITCHER_TEST")) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                extern void KGGuestUIShowAppSwitcherForTest(void);
                KGGuestUIShowAppSwitcherForTest();
            });
        }
    }
    if (KGRGetenv("KAGURA_NATIVE_LIBRARY_TEST")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            id map = sbh_home_object(g_sbh_native_library_provider, "libraryCategoryMap");
            CLOG("[library] categoryMap before present=%p (%s)", map, map ? class_getName([map class]) : "-");
            // Exercise the native last-page/overlay path rather than a modal
            // presentation. SBHIconManager owns this visibility state.
            if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("presentTrailingCustomViewWithCompletion:")]) {
                ((void(*)(id,SEL,id))objc_msgSend)(g_sbh_icon_manager,
                    sel_registerName("presentTrailingCustomViewWithCompletion:"), nil);
                CLOG("[library] SBHIconManager presentTrailingCustomView requested");
            } else if (g_sbh_icon_manager) {
                sbh_set_bool(g_sbh_icon_manager, "setMainDisplayLibraryViewVisibilityTransitioning:", NO);
                sbh_set_bool(g_sbh_icon_manager, "setMainDisplayLibraryViewVisible:", YES);
                CLOG("[library] main display library visible requested");
            } else {
                sbh_present_native_library(root);
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                id map2 = sbh_home_object(g_sbh_native_library_provider, "libraryCategoryMap");
                CLOG("[library] categoryMap after wait=%p (%s)", map2, map2 ? class_getName([map2 class]) : "-");
                if (map2 && g_sbh_native_library) {
                    sbh_set_object(g_sbh_native_library, "setLibraryCategoryMap:", map2);
                    id cats = sbh_home_object(map2, "categoryIdentifiers");
                    CLOG("[library] pushed categories=%s", [[cats description] UTF8String] ?: "-");
                    if (KGRGetenv("KAGURA_LIBRARY_POD_TEST") && [cats count] &&
                        [g_sbh_native_library respondsToSelector:sel_registerName("presentPodWithCategory:animated:completion:")]) {
                        id firstCategory = cats[0];
                        id podController = sbh_home_object(g_sbh_native_library, "podFolderViewController");
                        id podDataSource = sbh_home_object(podController, "dataSource");
                        id categoryFolder = nil;
                        if (podDataSource && [podDataSource respondsToSelector:sel_registerName("categoryForIdentifier:")])
                            @try { categoryFolder = ((id(*)(id,SEL,id))objc_msgSend)(podDataSource, sel_registerName("categoryForIdentifier:"), firstCategory); } @catch (NSException *e) { CLOG("[library] categoryForIdentifier threw %s", e.reason.UTF8String); }
                        CLOG("[library] pod category=%p folder=%p", firstCategory, categoryFolder);
                        if (categoryFolder) {
                            @try {
                                ((void(*)(id,SEL,id,BOOL,id))objc_msgSend)(g_sbh_native_library,
                                    sel_registerName("presentPodWithCategory:animated:completion:"),
                                    categoryFolder, YES, nil);
                                CLOG("[library] presentPod animated requested");
                            } @catch (NSException *e) { CLOG("[library] presentPod threw %s", e.reason.UTF8String); }
                        }
                    }
                }
                sbh_refresh_native_library(g_sbh_model);
            });
        });
    }
    if (KGRGetenv("KAGURA_OPEN_FOLDER_TEST")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            Class icvClass = NSClassFromString(@"SBIconView");
            NSMutableArray *stack = [NSMutableArray arrayWithObject:root.view];
            while (stack.count) {
                UIView *view = stack.lastObject; [stack removeLastObject];
                if ([view isKindOfClass:icvClass]) {
                    id icon = sbh_icv_icon(view);
                    if ([[NSStringFromClass([icon class]) ?: @"" lowercaseString] containsString:@"folder"]) {
                        CLOG("[folder-open-test] found %s", class_getName([icon class]));
                        [self sbhOpenFolderForIconView:view];
                        return;
                    }
                }
                [stack addObjectsFromArray:view.subviews];
            }
            CLOG("[folder-open-test] no folder icon found");
        });
    }
    if (KGRGetenv("KAGURA_ICON_DEBUG")) {
        // Diagnostic: tint every icon's *hit* rect (icon bounds plus the tap slop) so the effective
        // touch area can be judged on screen.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            Class icvClass = NSClassFromString(@"SBIconView");
            NSMutableArray* stack = [NSMutableArray arrayWithObject:root.view];
            int n = 0;
            while (stack.count) {
                UIView* v = stack.lastObject; [stack removeLastObject];
                if (icvClass && [v isKindOfClass:icvClass] && v.superview) {
                    CGRect r = [v convertRect:CGRectInset(v.bounds, -10.0, -10.0) toView:v.superview];
                    UIView* dbg = [[UIView alloc] initWithFrame:r];
                    dbg.backgroundColor = [UIColor colorWithRed:1.0 green:0.1 blue:0.1 alpha:0.18];
                    dbg.layer.borderColor = [UIColor colorWithRed:1.0 green:0.1 blue:0.1 alpha:0.85].CGColor;
                    dbg.layer.borderWidth = 1.0;
                    dbg.userInteractionEnabled = NO;
                    [v.superview insertSubview:dbg aboveSubview:v];
                    n++;
                }
                [stack addObjectsFromArray:v.subviews];
            }
            CLOG("[icon-debug] tinted %d icon hit rects", n);
        });
    }
    if (KGRGetenv("KAGURA_DUMP_ICONVIEWS")) {
        // Diagnostic: list every SBIconView (frame in the home view + bundle id) so tap geometry can
        // be checked without a device tap.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            Class icvClass = NSClassFromString(@"SBIconView");
            NSMutableArray* stack = [NSMutableArray arrayWithObject:root.view];
            while (stack.count) {
                UIView* v = stack.lastObject; [stack removeLastObject];
                if (icvClass && [v isKindOfClass:icvClass]) {
                    id icon = sbh_icv_icon(v);
                    CGRect f = [v convertRect:v.bounds toView:root.view];
                    // Who actually receives a touch at the icon centre, and is the gesture view (hv)
                    // an ancestor of the icon?
                    CGPoint centre = CGPointMake(CGRectGetMidX(f), CGRectGetMidY(f));
                    UIView* hit = [root.view hitTest:centre withEvent:nil];
                    BOOL underHv = NO;
                    for (UIView* p = v; p; p = p.superview) { if (p == g_sbh_homeView) { underHv = YES; break; } }
                    CLOG("[iconviews] %s frame=%.0f,%.0f,%.0f,%.0f bundle=%s interaction=%d hit=%s underHv=%d",
                         class_getName([v class]), f.origin.x, f.origin.y, f.size.width, f.size.height,
                         (sbh_icon_bundle_id(icon) ?: @"-").UTF8String, (int)v.userInteractionEnabled,
                         hit ? class_getName([hit class]) : "nil", (int)underHv);
                }
                [stack addObjectsFromArray:v.subviews];
            }
        });
    }
    if (KGRGetenv("KAGURA_TAP_AT")) {
        // Diagnostic: run the tap path at a given point (e.g. "195,784") without a device tap.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString* spec = [NSString stringWithUTF8String:KGRGetenv("KAGURA_TAP_AT")];
            NSArray* parts = [spec componentsSeparatedByString:@","];
            if (parts.count == 2) {
                CGPoint pt = CGPointMake([parts[0] doubleValue], [parts[1] doubleValue]);
                UIView* hv2 = nil;
                for (UIView* sv in root.view.subviews) { if ([NSStringFromClass([sv class]) hasPrefix:@"SBRootFolderView"] || [sv isKindOfClass:[UIScrollView class]]) { hv2 = sv; break; } }
                UIView* icv = sbh_iconview_at(root.view, pt);
                CLOG("[tap-at] pt=%.0f,%.0f iconview=%s bundle=%s", pt.x, pt.y,
                     icv ? class_getName([icv class]) : "nil",
                     (sbh_icon_bundle_id(sbh_icv_icon(icv)) ?: @"-").UTF8String);
                if (icv && sbh_bundle_is_sileo(sbh_icon_bundle_id(sbh_icv_icon(icv)))) {
                    extern void KGGuestInProcLaunchOrResume(UIWindowScene* scene, UIWindow* homeWindow, UIView* iconView);
                    KGGuestInProcLaunchOrResume((UIWindowScene*)self.window.windowScene, self.window, icv);
                    CLOG("[tap-at] guest launch requested");
                }
                (void)hv2;
            }
        });
    }
    if (KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && !sbh_guest_backend_is_apex()) {
        extern void KGGuestInProcLaunchOrResume(UIWindowScene* scene, UIWindow* homeWindow, UIView* iconView);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            CLOG("[show] inproc guest autolaunch (window=%p)", w);
            sbh_set_guest_target_from_env();
            KGGuestInProcLaunchOrResume((UIWindowScene*)scene, w, nil);
            CLOG("[show] inproc guest autolaunch done");
        });
    }
    if (KGRGetenv("KAGURA_GUEST_AUTOLAUNCH") && sbh_guest_backend_is_apex()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            CLOG("[show] apex guest autolaunch (window=%p)", w);
            sbh_set_guest_target_from_env();
            NSString* error = nil;
            BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:(UIWindowScene*)scene error:&error];
            CLOG("[show] apex guest autolaunch ok=%d err=%s", ok, error.UTF8String ?: "(nil)");
        });
    }
    if (KGRGetenv("KAGURA_ICON_CAPTURE")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (g_sbh_homeView) capture_layer_to(g_sbh_homeView.layer, @"icon-api-home.png");
        });
    }
    const char *nativeTestBundle = KGRGetenv("KAGURA_NATIVE_ICON_TEST_BUNDLE");
    if (nativeTestBundle && nativeTestBundle[0]) {
        NSString *bundleID = @(nativeTestBundle);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!g_sbh_native_icon_input) { CLOG("[native-input-test] skipped: native route unavailable"); return; }
            NSMutableArray *views = [NSMutableArray arrayWithObject:g_sbh_homeView ?: root.view];
            while (views.count) {
                UIView *view = views.lastObject;
                [views removeLastObject];
                [views addObjectsFromArray:view.subviews];
                if (![view isKindOfClass:NSClassFromString(@"SBIconView")] ||
                    ![sbh_icon_bundle_id(sbh_icv_icon(view)) isEqualToString:bundleID]) continue;
                BOOL hostGesture = NO;
                for (UIGestureRecognizer *gesture in view.gestureRecognizers)
                    if ([gesture isKindOfClass:KGIconTapGesture.class]) hostGesture = YES;
                SEL selector = sel_registerName("performTap");
                Method method = class_getInstanceMethod(object_getClass(view), selector);
                if (!method || !KGMethodSignaturesMatch(method_getTypeEncoding(method), "v@:")) {
                    CLOG("[native-input-test] skipped: native activation API unavailable"); return;
                }
                CLOG("[native-input-test] performTap bundle=%s host-gesture=%d", bundleID.UTF8String, hostGesture);
                @try {
                    ((void(*)(id,SEL))objc_msgSend)(view, selector);
                } @catch (NSException *exception) {
                    CLOG("[native-input-test] exception: %s", exception.reason.UTF8String);
                }
                return;
            }
            CLOG("[native-input-test] icon not found: %s", bundleID.UTF8String);
        });
    }
    if (KGRGetenv("KAGURA_EDIT_TEST")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSMutableArray *views = [NSMutableArray arrayWithObject:g_sbh_homeView ?: root.view];
            while (views.count) {
                UIView *view = views.lastObject;
                [views removeLastObject];
                [views addObjectsFromArray:view.subviews];
                if (![view isKindOfClass:NSClassFromString(@"SBIconView")]) continue;
                SEL fire = sel_registerName("editingModeGestureRecognizerDidFire:");
                Method method = class_getInstanceMethod(object_getClass(view), fire);
                if (!method || !KGMethodSignaturesMatch(method_getTypeEncoding(method), "v@:@")) {
                    CLOG("[native-edit-test] skipped: editing gesture API unavailable");
                    return;
                }
                id recognizer = [[KGEditingDiagnosticGesture alloc] initWithTarget:nil action:NULL];
                CLOG("[native-edit-test] fire view=%p recognizer=%s bundle=%s", view,
                    recognizer ? class_getName(object_getClass(recognizer)) : "nil",
                    sbh_icon_bundle_id(sbh_icv_icon(view)).UTF8String ?: "-");
                @try { ((void(*)(id,SEL,id))objc_msgSend)(view, fire, recognizer); }
                @catch (NSException *exception) {
                    CLOG("[native-edit-test] exception: %s", exception.reason.UTF8String);
                }
                sbh_log_editing_state("test-immediate", view);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    sbh_log_editing_state("test-settled", view);
                    id managerRoot = sbh_home_object(g_sbh_icon_manager, "rootFolderController");
                    CLOG("[native-edit-test] roots manager=%p host=%p", managerRoot, g_sbh_rfc);
                    // Verify the reverse notification too, and leave the home
                    // out of editing after this explicit diagnostic launch.
                    SEL setEditing = sel_registerName("setEditing:");
                    Method editMethod = class_getInstanceMethod(object_getClass(g_sbh_icon_manager), setEditing);
                    if (editMethod && KGMethodSignaturesMatch(method_getTypeEncoding(editMethod), "v@:B")) {
                        @try { ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, setEditing, NO); }
                        @catch (NSException *exception) {
                            CLOG("[native-edit-test] exit exception: %s", exception.reason.UTF8String);
                        }
                        sbh_log_editing_state("test-exited", view);
                    }
                });
                return;
            }
            CLOG("[native-edit-test] no icon view");
        });
    }
    const char* tapBundle = KGRGetenv("KAGURA_TAP_BUNDLE");
    if (tapBundle && tapBundle[0]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            UIView* rootView = root.view;
            NSMutableArray* stack = [NSMutableArray arrayWithObject:rootView];
            while (stack.count) {
                UIView* v = stack.lastObject; [stack removeLastObject];
                if ([v isKindOfClass:NSClassFromString(@"SBIconView")]) {
                    NSString* bundle = sbh_icon_bundle_id(sbh_icv_icon(v));
                    if ([bundle isEqualToString:@(tapBundle)]) {
                        CLOG("[tap-bundle] found %s at %p", tapBundle, v);
                        sbh_set_guest_target_for_bundle(bundle);
                        if (sbh_guest_backend_is_apex()) {
                            NSString* error = nil;
                            BOOL ok = [[KGGuestHost shared] launchOrResumeSafeInWindowScene:v.window.windowScene error:&error];
                            CLOG("[tap-bundle] apex ok=%d err=%s", ok, error.UTF8String ?: "(nil)");
                        } else {
                            extern void KGGuestInProcLaunchOrResume(UIWindowScene*, UIWindow*, UIView*);
                            KGGuestInProcLaunchOrResume(v.window.windowScene, v.window, v);
                        }
                        return;
                    }
                }
                [stack addObjectsFromArray:v.subviews];
            }
            CLOG("[tap-bundle] bundle %s not found", tapBundle);
        });
    }
    if (KGRGetenv("KAGURA_PLACEHOLDER_PROBE")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            sbh_run_placeholder_probe();
        });
    }
    g_sbh_home_ready_for_import = YES;
    KGURLRouterStart();
    if (KGRGetenv("KAGURA_FS_PROBE")) {
        // Read-only filesystem/class probe: "path1|path2" -> exists? dir listing?
        // plus which Poster/Wallpaper images dyld already has, so feasibility of
        // hosting Apple's poster/wallpaper stack can be judged from one launch.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSArray *paths = [[NSString stringWithUTF8String:KGRGetenv("KAGURA_FS_PROBE")]
                componentsSeparatedByString:@"|"];
            NSFileManager *fm = NSFileManager.defaultManager;
            for (NSString *raw in paths) {
                NSString *path = [raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
                if (!path.length) continue;
                BOOL isDir = NO;
                BOOL exists = [fm fileExistsAtPath:path isDirectory:&isDir];
                CLOG("[fs-probe] %s exists=%d dir=%d", path.UTF8String, (int)exists, (int)isDir);
                if (exists && isDir) {
                    NSArray *entries = [fm contentsOfDirectoryAtPath:path error:nil];
                    CLOG("[fs-probe] %s entries=%lu", path.UTF8String, (unsigned long)entries.count);
                    for (NSUInteger i = 0; i < entries.count && i < 40; i++) {
                        NSString *entry = entries[i];
                        CLOG("[fs-probe]   %s", entry.UTF8String ?: "-");
                    }
                }
            }
            for (uint32_t i = 0; i < _dyld_image_count(); i++) {
                const char *name = _dyld_get_image_name(i);
                if (name && (strstr(name, "Poster") || strstr(name, "Wallpaper") || strstr(name, "wallpaper")))
                    CLOG("[fs-probe] loaded image %s", name);
            }
            for (NSString *cls in @[@"PBPosterEngine", @"PBConfigurationView", @"PosterBoardSystemService",
                                    @"WKWallpaperManager", @"PKPosterConfiguration", @"CSCoverSheetViewController"]) {
                CLOG("[fs-probe] class %s = %d", cls.UTF8String ?: "-", NSClassFromString(cls) != NULL);
            }
        });
    }
    if (KGRGetenv("KAGURA_TENDIES_PROBE")) {
        // Verify the poster store discovery and access from inside the app
        // sandbox before attempting a real .tendies import.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSURL *store = [KGTendiesImporter posterStoreDirectory];
            NSMutableString *report = [NSMutableString stringWithFormat:@"store=%@\n", store.path];
            NSArray *storeEntries = [NSFileManager.defaultManager contentsOfDirectoryAtPath:store.path error:nil];
            [report appendFormat:@"descriptors(%lu) = %@\n", (unsigned long)storeEntries.count,
                 storeEntries.count ? [[storeEntries subarrayWithRange:NSMakeRange(0, MIN(storeEntries.count, 12))]
                                       componentsJoinedByString:@", "] : @"(none imported yet)"];
            // The system's live poster data lives outside the app sandbox in a
            // fixed path; direct reads of known paths may still be allowed even
            // though directory listings of /var/mobile are denied.
            NSString *systemStore = @"/var/mobile/Library/PosterBoard";
            NSArray *systemEntries = [NSFileManager.defaultManager contentsOfDirectoryAtPath:systemStore error:nil];
            [report appendFormat:@"system store = %@\n",
                 systemEntries.count ? [systemEntries componentsJoinedByString:@", "] : @"(empty or denied)"];
            NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-tendies.txt"];
            [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
            CLOG("[tendies] probe %lu chars", (unsigned long)report.length);
        });
    }
    if (KGRGetenv("KAGURA_COPY_OUT")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *source = @(KGRGetenv("KAGURA_COPY_OUT"));
            if (!source.isAbsolutePath)
                source = [NSHomeDirectory() stringByAppendingPathComponent:source];
            NSString *destination = [NSTemporaryDirectory() stringByAppendingPathComponent:
                source.lastPathComponent];
            NSError *error = nil;
            NSFileManager *fm = NSFileManager.defaultManager;
            BOOL ok = YES;
            if (![source isEqualToString:destination]) {
                [fm removeItemAtPath:destination error:nil];
                ok = [fm copyItemAtPath:source toPath:destination error:&error];
            }
            CLOG("[copyout] %s -> %s ok=%d err=%s", source.UTF8String, destination.UTF8String,
                 ok, error.localizedDescription.UTF8String ?: "-");
        });
    }
    if (KGRGetenv("KAGURA_TAIL_OUT")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *source = @(KGRGetenv("KAGURA_TAIL_OUT"));
            if (!source.isAbsolutePath)
                source = [NSHomeDirectory() stringByAppendingPathComponent:source];
            NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:source];
            if (!handle) { CLOG("[tailout] missing %s", source.UTF8String); return; }
            unsigned long long size = [handle seekToEndOfFile];
            unsigned long long want = MIN(size, (unsigned long long)600 * 1024);
            [handle seekToFileOffset:size - want];
            NSData *data = [handle readDataToEndOfFile];
            [handle closeFile];
            NSString *destination = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-tail.txt"];
            [data writeToFile:destination atomically:YES];
            CLOG("[tailout] %s size=%llu wrote=%lu", source.UTF8String, size, (unsigned long)data.length);
        });
    }
    if (KGRGetenv("KAGURA_CEPHI_PROBE") || KGRGetenv("KAGURA_CEPHEI_PROBE")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSMutableString *report = [NSMutableString string];
            const char *probeHome = getenv("HOME");
            NSString *bridge = [NSString stringWithFormat:
                @"%s/Documents/bindfs/var/jb/usr/lib/libCephei.dylib", probeHome ?: ""];
            NSString *framework = [NSString stringWithFormat:
                @"%s/Documents/bindfs/var/jb/Library/Frameworks/Cephei.framework/Cephei", probeHome ?: ""];
            void *handle = dlopen(framework.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
            [report appendFormat:@"framework=%@\nhandle=%p error=%s\n", framework, handle,
                handle ? "-" : (dlerror() ?: "unknown")];
            [report appendFormat:@"implementation=%@\n",
                NSClassFromString(@"HBPreferencesCore") ? @"upstream" : @"shim"];
            Class prefsClass = NSClassFromString(@"HBPreferences");
            [report appendFormat:@"HBPreferences=%@\n", prefsClass ? @"available" : @"missing"];
            if (prefsClass) {
                id prefs = ((id (*)(id, SEL, id))objc_msgSend)(prefsClass,
                    NSSelectorFromString(@"preferencesForIdentifier:"), @"jp.amania.kagura.cephei.test");
                BOOL flag = NO;
                ((void (*)(id, SEL, BOOL *, BOOL, id))objc_msgSend)(prefs,
                    NSSelectorFromString(@"registerBool:default:forKey:"), &flag, YES, @"Enabled");
                [report appendFormat:@"registerDefault=%d\n", flag];
                ((void (*)(id, SEL, id, id))objc_msgSend)(prefs,
                    NSSelectorFromString(@"setObject:forKey:"), @NO, @"Enabled");
                id stored = ((id (*)(id, SEL, id))objc_msgSend)(prefs,
                    NSSelectorFromString(@"objectForKey:"), @"Enabled");
                [report appendFormat:@"afterWrite pointer=%d stored=%@\n", flag, stored];
                ((void (*)(id, SEL, id, id))objc_msgSend)(prefs,
                    NSSelectorFromString(@"setObject:forKey:"), @YES, @"Enabled");
                [report appendFormat:@"restored pointer=%d\n", flag];
            }
            NSString *libraryBridge = [NSString stringWithFormat:
                @"%s/Documents/bindfs/var/jb/usr/lib/libCephei.dylib", probeHome ?: ""];
            NSString *linkTarget = [NSString stringWithContentsOfFile:libraryBridge
                encoding:NSUTF8StringEncoding error:nil];
            [report appendFormat:@"libBridge=%@ exists=%d target=%@\n", libraryBridge,
                [[NSFileManager defaultManager] fileExistsAtPath:libraryBridge], linkTarget ?: @"-"];
            [report appendFormat:@"bundleCompat=%@\ntweaksDirBridge=%d\n",
                [[NSBundle mainBundle] pathForResource:@"CompatLibraries" ofType:nil],
                [[NSFileManager defaultManager] fileExistsAtPath:[NSString stringWithFormat:
                    @"%s/Documents/tweaks/.KGEllekit", probeHome ?: ""]]];
            [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-cephei.txt"]
                     atomically:YES encoding:NSUTF8StringEncoding error:nil];
            CLOG("[cephei] probe written");
        });
    }
    if (KGRGetenv("KAGURA_COVERSHEET_PROBE")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSMutableString *report = [NSMutableString stringWithString:@"stage 1 begin\n"];
            NSString *probePath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-coversheet.txt"];
            void (^flush)(void) = ^{
                [report writeToFile:probePath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            };
            flush();
            // SpringBoard supplies a UIApplication subclass. UIKit can override
            // these legacy getters there, so replacing UIApplication's methods
            // alone does not intercept the actual receiver.
            Class applicationClass = object_getClass(UIApplication.sharedApplication);
            SEL statusSelector = NSSelectorFromString(@"statusBar");
            SEL windowSelector = NSSelectorFromString(@"statusBarWindow");
            Method inheritedStatus = class_getInstanceMethod(applicationClass, statusSelector);
            Method inheritedWindow = class_getInstanceMethod(applicationClass, windowSelector);
            if (inheritedStatus) class_addMethod(applicationClass, statusSelector,
                method_getImplementation(inheritedStatus), method_getTypeEncoding(inheritedStatus));
            if (inheritedWindow) class_addMethod(applicationClass, windowSelector,
                method_getImplementation(inheritedWindow), method_getTypeEncoding(inheritedWindow));
            Method legacyStatus = class_getInstanceMethod(applicationClass, statusSelector);
            Method legacyWindow = class_getInstanceMethod(applicationClass, windowSelector);
            UIView *statusStub = [[UIView alloc] initWithFrame:CGRectZero];
            statusStub.hidden = YES;
            statusStub.userInteractionEnabled = NO;
            UIWindow *windowStub = [[UIWindow alloc] initWithFrame:CGRectZero];
            windowStub.hidden = YES;
            windowStub.userInteractionEnabled = NO;
            IMP statusPlaceholder = imp_implementationWithBlock(^id(id application) { return statusStub; });
            IMP windowPlaceholder = imp_implementationWithBlock(^id(id application) { return windowStub; });
            IMP oldStatus = legacyStatus ? method_setImplementation(legacyStatus, statusPlaceholder) : NULL;
            IMP oldWindow = legacyWindow ? method_setImplementation(legacyWindow, windowPlaceholder) : NULL;
            [report appendFormat:@"applicationClass=%@ statusStub=%d windowStub=%d\n",
                NSStringFromClass(applicationClass), oldStatus != NULL, oldWindow != NULL];
            [report appendString:@"stage 2 stubs installed\n"];
            flush();
            @try {
                Class cls = NSClassFromString(@"CSCoverSheetViewController");
                SEL initializer = NSSelectorFromString(@"initWithPageViewControllers:mainPageContentViewController:context:");
                Method method = class_getInstanceMethod(cls, initializer);
                [report appendFormat:@"initializer=%s\n", method ? method_getTypeEncoding(method) : "missing"];
                {
                    int count = objc_getClassList(NULL, 0);
                    Class *classes = count > 0 ? (__unsafe_unretained Class *)calloc((size_t)count, sizeof(Class)) : NULL;
                    if (classes) {
                        count = objc_getClassList(classes, count);
                        for (int i = 0; i < count; i++) {
                            const char *name = class_getName(classes[i]);
                            if (strncmp(name, "CS", 2) != 0) continue;
                            [report appendFormat:@"class %s : %s\n", name, class_getName(class_getSuperclass(classes[i]))];
                            unsigned int mcount = 0;
                            Method *methods = class_copyMethodList(classes[i], &mcount);
                            for (unsigned int k = 0; k < mcount; k++) {
                                const char *sel = sel_getName(method_getName(methods[k]));
                                if (strncmp(sel, "init", 4) == 0 || strstr(sel, "pageView") ||
                                    strstr(sel, "context") || strstr(sel, "Pages"))
                                    [report appendFormat:@"  %s %s\n", sel, method_getTypeEncoding(methods[k])];
                            }
                            free(methods);
                        }
                        free(classes);
                    }
                    flush();
                }
                flush();
                if (method) {
                    id page = nil;
                    Class pageClass = NSClassFromString(@"CSMainPageContentViewController");
                    SEL pageInit = NSSelectorFromString(@"initWithAuthenticationProvider:");
                    if (pageClass && class_getInstanceMethod(pageClass, pageInit)) {
                        page = ((id(*)(id, SEL, id))objc_msgSend)([pageClass alloc], pageInit, nil);
                        [report appendFormat:@"page=%@\n", page ? NSStringFromClass([page class]) : @"nil"];
                        flush();
                    }
                    id controller = ((id(*)(id, SEL, id, id, id))objc_msgSend)([cls alloc], initializer,
                        page ? @[page] : @[], page, nil);
                    [report appendFormat:@"controller=%@\n", controller ? NSStringFromClass([controller class]) : @"nil"];
                    [report appendString:@"stage 3 controller allocated\n"];
                    flush();
                    if ([controller isKindOfClass:UIViewController.class]) {
                        UIView *view = [(UIViewController *)controller view];
                        [report appendFormat:@"view=%@ subviews=%lu\n", NSStringFromClass(view.class), (unsigned long)view.subviews.count];
                        [report appendString:@"stage 4 view loaded\n"];
                        flush();
                    }
                }
            } @catch (NSException *exception) {
                [report appendFormat:@"exception=%@: %@\n", exception.name, exception.reason];
                [report appendFormat:@"stack=%@\n", exception.callStackSymbols];
                flush();
            } @finally {
                if (oldStatus) method_setImplementation(legacyStatus, oldStatus);
                if (oldWindow) method_setImplementation(legacyWindow, oldWindow);
                imp_removeBlock(statusPlaceholder);
                imp_removeBlock(windowPlaceholder);
            }
            [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-coversheet.txt"]
                atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
    if (KGRGetenv("KAGURA_CAML_PROBE")) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSMutableString *report = [NSMutableString string];
            NSURL *store = [KGTendiesImporter posterStoreDirectory];
            NSDirectoryEnumerator *walker = [NSFileManager.defaultManager enumeratorAtURL:store
                includingPropertiesForKeys:nil options:0 errorHandler:nil];
            NSURL *caml = nil;
            for (NSURL *entry in walker) {
                if ([entry.lastPathComponent isEqualToString:@"main.caml"]) { caml = entry; break; }
            }
            [report appendFormat:@"caml=%@\n", caml ?: @"not found"];
            const char *layerKitPath = "/System/Library/PrivateFrameworks/LayerKit.framework/LayerKit";
            void *layerKit = dlopen(layerKitPath, RTLD_LAZY | RTLD_LOCAL);
            [report appendFormat:@"LayerKit=%@ LKState=%@\n", layerKit ? @"loaded" : @"unavailable",
                NSClassFromString(@"LKState") ? @"available" : @"unavailable"];
            NSArray *frameworks = [NSFileManager.defaultManager contentsOfDirectoryAtPath:
                @"/System/Library/PrivateFrameworks" error:nil];
            for (NSString *name in frameworks) {
                NSString *lower = name.lowercaseString;
                if ([lower containsString:@"mica"] || [lower containsString:@"layerkit"] ||
                    [lower containsString:@"wallpaper"] || [lower containsString:@"poster"]) {
                    [report appendFormat:@"framework=%@\n", name];
                }
            }
            for (uint32_t i = 0; i < _dyld_image_count(); i++) {
                const char *name = _dyld_get_image_name(i);
                if (name && (strstr(name, "LayerKit") || strstr(name, "Mica")))
                    [report appendFormat:@"image=%s\n", name];
            }
            Class cls = NSClassFromString(@"CAMLParser");
            [report appendFormat:@"parser=%@\n", cls ? @"available" : @"unavailable"];
            if (caml && cls) {
                @try {
                    id parser = [[cls alloc] init];
                    KGCAMLCompatibilityDelegate *compatibility = [KGCAMLCompatibilityDelegate new];
                    SEL setDelegate = NSSelectorFromString(@"setDelegate:");
                    if ([parser respondsToSelector:setDelegate])
                        ((void(*)(id, SEL, id))objc_msgSend)(parser, setDelegate, compatibility);
                    SEL base = NSSelectorFromString(@"setBaseURL:");
                    if ([parser respondsToSelector:base])
                        ((void(*)(id, SEL, id))objc_msgSend)(parser, base, [caml URLByDeletingLastPathComponent]);
                    SEL parse = NSSelectorFromString(@"parseContentsOfURL:");
                    BOOL ok = ((BOOL(*)(id, SEL, id))objc_msgSend)(parser, parse, caml);
                    id result = ((id(*)(id, SEL))objc_msgSend)(parser, NSSelectorFromString(@"result"));
                    id error = ((id(*)(id, SEL))objc_msgSend)(parser, NSSelectorFromString(@"error"));
                    [report appendFormat:@"parsed=%d resultClass=%@ error=%@\n", ok,
                        result ? NSStringFromClass([result class]) : @"nil", error ?: @"none"];
                    // Walk every sibling .ca bundle next to the parsed one so the
                    // foreground/floating layers are covered too, not just the
                    // first main.caml found.
                    if (ok && [result isKindOfClass:CALayer.class]) {
                        NSString *bundleDir = [caml URLByDeletingLastPathComponent].path;
                        NSArray *siblingNames = [NSFileManager.defaultManager
                            contentsOfDirectoryAtPath:[bundleDir stringByDeletingLastPathComponent]
                                                error:nil];
                        for (NSString *sibling in siblingNames) {
                            if (![sibling.pathExtension.lowercaseString isEqualToString:@"ca"]) continue;
                            NSURL *otherCaml = [[NSURL fileURLWithPath:
                                [[bundleDir stringByDeletingLastPathComponent]
                                 stringByAppendingPathComponent:sibling]]
                                URLByAppendingPathComponent:@"main.caml"];
                            if ([otherCaml.path isEqualToString:caml.path]) continue;
                            @try {
                                id otherParser = [[cls alloc] init];
                                if ([otherParser respondsToSelector:setDelegate])
                                    ((void(*)(id, SEL, id))objc_msgSend)(otherParser, setDelegate, compatibility);
                                if ([otherParser respondsToSelector:base])
                                    ((void(*)(id, SEL, id))objc_msgSend)(otherParser, base,
                                        [otherCaml URLByDeletingLastPathComponent]);
                                BOOL otherOK = ((BOOL(*)(id, SEL, id))objc_msgSend)(
                                    otherParser, parse, otherCaml);
                                id otherResult = ((id(*)(id, SEL))objc_msgSend)(
                                    otherParser, NSSelectorFromString(@"result"));
                                id otherError = ((id(*)(id, SEL))objc_msgSend)(
                                    otherParser, NSSelectorFromString(@"error"));
                                [report appendFormat:@"sibling %@ parsed=%d resultClass=%@ error=%@\n",
                                    sibling, otherOK,
                                    otherResult ? NSStringFromClass([otherResult class]) : @"nil",
                                    otherError ?: @"none"];
                                if (otherOK && [otherResult isKindOfClass:CALayer.class]) {
                                    CALayer *otherLayer = otherResult;
                                    NSMutableArray<CALayer *> *stack = [NSMutableArray
                                        arrayWithObject:otherLayer];
                                    NSUInteger layerCount = 0, withContents = 0, hiddenCount = 0;
                                    while (stack.count && layerCount < 500) {
                                        CALayer *layer = stack.lastObject;
                                        [stack removeLastObject];
                                        layerCount++;
                                        if (layer.contents) withContents++;
                                        if (layer.isHidden) hiddenCount++;
                                        [stack addObjectsFromArray:layer.sublayers ?: @[]];
                                    }
                                    [report appendFormat:@"sibling %@ layers=%lu withContents=%lu hidden=%lu size=%@\n",
                                        sibling, (unsigned long)layerCount,
                                        (unsigned long)withContents, (unsigned long)hiddenCount,
                                        NSStringFromCGSize(otherLayer.bounds.size)];
                                }
                            } @catch (NSException *exception) {
                                [report appendFormat:@"sibling %@ exception=%@: %@\n", sibling,
                                     exception.name, exception.reason];
                            }
                        }
                    }
                    if (ok && [result isKindOfClass:CALayer.class]) {
                        NSMutableArray<CALayer *> *layers = [NSMutableArray arrayWithObject:result];
                        NSUInteger count = 0, populated = 0;
                        while (layers.count && count < 1000) {
                            CALayer *layer = layers.lastObject;
                            [layers removeLastObject];
                            count++;
                            if (layer.contents) populated++;
                            [layers addObjectsFromArray:layer.sublayers ?: @[]];
                        }
                        SEL statesSelector = NSSelectorFromString(@"states");
                        SEL transitionsSelector = NSSelectorFromString(@"stateTransitions");
                        id states = [result respondsToSelector:statesSelector]
                            ? ((id(*)(id, SEL))objc_msgSend)(result, statesSelector) : nil;
                        id transitions = [result respondsToSelector:transitionsSelector]
                            ? ((id(*)(id, SEL))objc_msgSend)(result, transitionsSelector) : nil;
                        [report appendFormat:@"layers=%lu populated=%lu states=%@ transitions=%@\n",
                            (unsigned long)count, (unsigned long)populated,
                            states ?: @"unavailable", transitions ?: @"unavailable"];
                        CALayer *rootLayer = result;
                        CGSize size = rootLayer.bounds.size;
                        if (size.width > 0 && size.height > 0 && size.width <= 4096 && size.height <= 4096) {
                            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size];
                            UIImage *preview = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                                [rootLayer renderInContext:context.CGContext];
                            }];
                            NSData *png = UIImagePNGRepresentation(preview);
                            NSError *saveError = nil;
                            BOOL saved = [png writeToFile:[NSTemporaryDirectory()
                                stringByAppendingPathComponent:@"kagura-caml-preview.png"]
                                                   options:NSDataWritingAtomic error:&saveError];
                            [report appendFormat:@"previewSaved=%d bytes=%lu error=%@\n", saved,
                                (unsigned long)png.length, saveError ?: @"none"];
                        }
                    }
                } @catch (NSException *exception) {
                    [report appendFormat:@"exception=%@: %@\n", exception.name, exception.reason];
                }
            }
            [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-caml-probe.txt"]
                     atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
    if (KGRGetenv("KAGURA_TENDIES_RENDER")) {
        // Render the first stored descriptor with the in-house CAML renderer and
        // save it as the wallpaper image. Runs immediately on a background
        // queue: launches into a locked device get suspended within seconds, so
        // a delayed main-queue probe never fires.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSMutableString *report = [NSMutableString string];
            NSURL *store = [KGTendiesImporter posterStoreDirectory];
            NSArray *entries = KGTendiesValidDescriptorNames(store);
            [report appendFormat:@"descriptors=%lu\n", (unsigned long)entries.count];
            if (entries.count) {
                NSString *newest = [store.path stringByAppendingPathComponent:
                    [entries sortedArrayUsingSelector:@selector(compare:)].firstObject];
                CGSize canvas = UIScreen.mainScreen.bounds.size;
                // Dump what the app actually sees inside the descriptor (bounded).
                [report appendFormat:@"tree of %@:\n", newest];
                NSDirectoryEnumerator *walker = [NSFileManager.defaultManager
                    enumeratorAtURL:[NSURL fileURLWithPath:newest]
                    includingPropertiesForKeys:nil options:0 errorHandler:nil];
                NSUInteger seen = 0;
                for (NSURL *entry in walker) {
                    if (seen++ >= 60) { [report appendString:@"  ...(truncated)\n"]; break; }
                    [report appendFormat:@"  %@\n", entry.path];
                }
                NSError *error = nil;
                UIImage *poster = [KGPosterRenderer renderPosterInDescriptorAtURL:
                    [NSURL fileURLWithPath:newest] canvas:canvas outFloating:nil error:&error];
                [report appendFormat:@"render=%@ size=%@\nerror=%@\n",
                     poster ? @"YES" : @"NO",
                     poster ? NSStringFromCGSize(poster.size) : @"-", error];
                if (poster) {
                    NSString *png = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-poster-preview.png"];
                    NSData *data = UIImagePNGRepresentation(poster);
                    [data writeToFile:png atomically:YES];
                    [report appendFormat:@"saved=%@ bytes=%lu\n", png, (unsigned long)data.length];
                }
            }
            NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-render.txt"];
            [report writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            CLOG("[tendies-render] report %lu chars", (unsigned long)report.length);
        });
    }
    if (KGRGetenv("KAGURA_METHOD_PROBE")) {
        // Dump classes' instance+class method selectors to a small file. Used to
        // design the native backdrop/poster wiring. Accepts a comma-separated
        // class list so one launch can survey a whole pipeline.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSMutableString *report = [NSMutableString string];
            NSArray *names = [[NSString stringWithUTF8String:KGRGetenv("KAGURA_METHOD_PROBE")]
                componentsSeparatedByString:@","];
            for (NSString *name in names) {
                Class cls = NSClassFromString([name stringByTrimmingCharactersInSet:
                    NSCharacterSet.whitespaceCharacterSet]);
                if (!cls) { [report appendFormat:@"class %@ NOT FOUND\n", name]; continue; }
                [report appendFormat:@"class %@ (isa %p)\n", NSStringFromClass(cls), object_getClass(cls)];
                unsigned int count = 0;
                Method *methods = class_copyMethodList(cls, &count);
                for (unsigned int i = 0; i < count; i++)
                    [report appendFormat:@"  - %@\n", NSStringFromSelector(method_getName(methods[i]))];
                free(methods);
                methods = class_copyMethodList(object_getClass(cls), &count);
                for (unsigned int i = 0; i < count; i++)
                    [report appendFormat:@"  + %@\n", NSStringFromSelector(method_getName(methods[i]))];
                free(methods);
            }
            CLOG("[method-probe] report %lu chars", (unsigned long)report.length);
            NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-methods.txt"];
            [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
    if (KGRGetenv("KAGURA_CLASS_PROBE")) {
        // Enumerate classes of one loaded image and log the likely editor entry
        // points (view controllers / configuration / storage APIs). Runs without
        // KAGURA_FS_PROBE so class dumps need only one env var. Results also go
        // to their own file: kagura.log floods and the SSH path must read small
        // bounded files only.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString *needle = [NSString stringWithUTF8String:KGRGetenv("KAGURA_CLASS_PROBE")];
            NSMutableString *report = [NSMutableString string];
            for (uint32_t i = 0; i < _dyld_image_count(); i++) {
                const char *name = _dyld_get_image_name(i);
                if (!name || ![[NSString stringWithUTF8String:name] containsString:needle]) continue;
                [report appendFormat:@"classes of %s\n", name];
                unsigned int count = 0;
                const char **classes = objc_copyClassNamesForImage(name, &count);
                for (unsigned int j = 0; j < count; j++) {
                    NSString *cls = @(classes[j]);
                    if ([cls containsString:@"ViewController"] || [cls containsString:@"Edit"] ||
                        [cls containsString:@"Configuration"] || [cls containsString:@"Storage"] ||
                        [cls containsString:@"SystemService"] || [cls containsString:@"Manager"] ||
                        [cls containsString:@"Backdrop"] || [cls containsString:@"Wallpaper"] ||
                        [cls containsString:@"Poster"] || [cls containsString:@"Material"])
                        [report appendFormat:@"  %s\n", classes[j]];
                }
                free(classes);
                [report appendFormat:@"  (total %u classes)\n", count];
                break;
            }
            CLOG("[fs-probe] class report %lu chars", (unsigned long)report.length);
            NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-classes.txt"];
            [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
    if (KGRGetenv("KAGURA_VIEW_PROBE")) {
        // Walk the live window tree and report native backdrop/wallpaper views,
        // plus which native backdrop classes exist. Bounded file output so the
        // SSH path can read it without scanning the flooded kagura.log.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSMutableString *report = [NSMutableString string];
            for (NSString *cls in @[@"SBHomeScreenBackdropView", @"SBWallpaperView", @"WKWallpaperView",
                                    @"SBBacklightBackdropView", @"WKPosterView", @"SBFLHomeScreenBackdropView"]) {
                [report appendFormat:@"class %@ = %d\n", cls, NSClassFromString(cls) != NULL];
            }
            __block NSUInteger scanned = 0;
            NSMutableArray<UIView *> *stack = [NSMutableArray array];
            for (UIWindow *w in UIApplication.sharedApplication.windows) {
                [report appendFormat:@"window %@ visible=%d frame=%@\n", NSStringFromClass(w.class),
                     (int)!w.hidden, NSStringFromCGRect(w.frame)];
                [stack addObject:w];
            }
            while (stack.count && scanned < 4000) {
                UIView *view = [stack lastObject];
                [stack removeLastObject];
                scanned++;
                NSString *name = NSStringFromClass(view.class);
                if ([name containsString:@"Backdrop"] || [name containsString:@"Wallpaper"] ||
                    [name containsString:@"Poster"] || [name containsString:@"Legibility"])
                    [report appendFormat:@"  view %@ frame=%@ hidden=%d\n", name,
                         NSStringFromCGRect(view.frame), (int)view.isHidden];
                [stack addObjectsFromArray:[view.subviews reverseObjectEnumerator].allObjects];
            }
            [report appendFormat:@"scanned %lu views\n", (unsigned long)scanned];
            CLOG("[view-probe] report %lu chars", (unsigned long)report.length);
            NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-views.txt"];
            [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
    const char *installProbe = KGRGetenv("KAGURA_INSTALL_IPA");
    if (installProbe && installProbe[0]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString *path = @(installProbe);
            if (!path.isAbsolutePath)
                path = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:path];
            CLOG("[ipa] probe install %s", path.UTF8String);
            sbh_install_local_ipa(path);
        });
    }
}
@end

@interface KGShowDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow* win;
@end
@implementation KGShowDelegate
- (BOOL)application:(UIApplication*)app willFinishLaunchingWithOptions:(NSDictionary*)o { CLOG("[show] willFinishLaunching"); return YES; }
- (BOOL)application:(UIApplication*)app openURL:(NSURL*)url options:(NSDictionary<UIApplicationOpenURLOptionsKey,id>*)options {
    return KGHandleIPAURL(url);
}
- (BOOL)application:(UIApplication*)app didFinishLaunchingWithOptions:(NSDictionary*)o {
    CLOG("[show] didFinishLaunching class=%@", NSStringFromClass([app class]));
    self.win = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[KGStatusBarHostVC alloc] init];
    self.win.rootViewController = root;
    [self.win makeKeyAndVisible];
    CLOG("[show] window shown %p bounds=%.0fx%.0f", self.win, self.win.bounds.size.width, self.win.bounds.size.height);
    NSURL *launchURL = o[UIApplicationLaunchOptionsURLKey];
    if (launchURL) KGHandleIPAURL(launchURL);
    return YES;
}
// Forward lifecycle events to an in-process guest delegate (Phase 3). No-op until a guest is up.
extern void KGGuestUIForwardLifecycle(const char* selectorName);
- (void)applicationDidBecomeActive:(UIApplication*)app { KGGuestUIForwardLifecycle("applicationDidBecomeActive:"); }
- (void)applicationWillResignActive:(UIApplication*)app { KGGuestUIForwardLifecycle("applicationWillResignActive:"); }
- (void)applicationDidEnterBackground:(UIApplication*)app { KGGuestUIForwardLifecycle("applicationDidEnterBackground:"); }
- (void)applicationWillEnterForeground:(UIApplication*)app { KGGuestUIForwardLifecycle("applicationWillEnterForeground:"); }
@end
static void sbh_show_run(void) {
    UIWindow* w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[UIViewController alloc] init];
    w.rootViewController = root;
    [w makeKeyAndVisible];
    CLOG("[show] (unused static path)");
}

static void sbh_uncaught(NSException* e) {
    CLOG("[show] UNCAUGHT %s: %s", e.name.UTF8String, e.reason.UTF8String);
    CLOG("[show] stack: %s", [[e.callStackSymbols componentsJoinedByString:@" | "] UTF8String]);
}
static void sbh_abort_bt(int sig) {
    void* bt[40]; int n = backtrace(bt, 40);
    char hdr[80]; int hn = snprintf(hdr, sizeof(hdr), "[show] signal %d backtrace n=%d\n", sig, n); write(2,hdr,hn); WW(hdr);
    char** sy = backtrace_symbols(bt, n);
    for (int i = 0; i < n && sy; i++) { CLOG("[show]  bt %s", sy[i]); }
    _exit(9);
}
static void* sbh_hb_thread(void* a) {
    for (int i = 0; i < 30; i++) {
        usleep(2000000);
        UIApplication* a = [UIApplication sharedApplication];
        CLOG("[hb] i=%d appState=%ld scenes=%lu windows=%lu windowsScene=%p", i, (long)a.applicationState,
             (unsigned long)a.connectedScenes.count, (unsigned long)a.windows.count, a.windows.firstObject.windowScene);
        sbh_log_main_pc();
    }
    return NULL;
}
static void sbh_start_hb(void) {
    // Diagnostic output goes to stderr; during the in-process PTY runner fd 2 is the
    // guest terminal. Keep heartbeat/thread samples opt-in so host tracing doesn't become
    // terminal content.
    if (!KGRGetenv("KAGURA_HEARTBEAT_DEBUG")) return;
    pthread_t t; pthread_create(&t, NULL, sbh_hb_thread, NULL); pthread_detach(t);
}

// Neutralise the FBS callout-queue wait that blocks UIKit's launch handshake.
static void h_fbs_callout(id self, SEL _cmd, id source, id block) {
    CLOG("[fbs] callout src=%s block=%s", source?class_getName([source class]):"-", block?[[block description] UTF8String]:"-");
    if (block) { @try { ((void(^)(void))block)(); } @catch (NSException* e) { CLOG("[fbs] block threw %s", e.reason.UTF8String); } }
}
static void sbh_hook_fbs_callout(void) {
    Class ws = NSClassFromString(@"FBSWorkspace");
    CLOG("[fbs] FBSWorkspace=%p", ws);
    if (!ws) return;
    IMP old = NULL;
    swizzleAny(ws, "_calloutQueue_executeCalloutFromSource:withBlock:", (IMP)h_fbs_callout, &old);
    CLOG("[fbs] hooked callout (old=%p)", old);
}


// Some FBS callouts insert a nil object (a scene/registration that could not be created in our
// sandbox) and throw. Ignore nil inserts so the launch can continue.
static IMP o_arr_insert, o_arr_add;
static void h_arr_insert(id s, SEL c, id obj, NSUInteger idx) {
    if (!obj) { CLOG("[fix] ignored nil insertObject:atIndex:%lu", (unsigned long)idx); return; }
    ((void(*)(id,SEL,id,NSUInteger))o_arr_insert)(s, c, obj, idx);
}
static void h_arr_add(id s, SEL c, id obj) {
    if (!obj) { CLOG("[fix] ignored nil addObject:"); return; }
    ((void(*)(id,SEL,id))o_arr_add)(s, c, obj);
}
static void sbh_guard_nil_arrays(void) {
    Class am = NSClassFromString(@"__NSArrayM");
    Class aq = NSClassFromString(@"__NSArrayM");
    CLOG("[fix] __NSArrayM=%p", am);
    if (am) {
        Method m = class_getInstanceMethod(am, sel_registerName("insertObject:atIndex:"));
        if (m) { o_arr_insert = method_getImplementation(m); method_setImplementation(m, (IMP)h_arr_insert); CLOG("[fix] hooked insertObject:atIndex:"); }
        Method m2 = class_getInstanceMethod(aq, sel_registerName("addObject:"));
        if (m2) { o_arr_add = method_getImplementation(m2); method_setImplementation(m2, (IMP)h_arr_add); CLOG("[fix] hooked addObject:"); }
    }
}

static void sbh_show2_run(void) {
    WW("[show2] creating window without UIApplicationMain\n");
    CLOG("[show2] mainBundle ident=%s path=%s", [NSBundle mainBundle].bundleIdentifier.UTF8String, [NSBundle mainBundle].bundlePath.UTF8String);
    CLOG("[show2] processInfo name=%s", NSProcessInfo.processInfo.processName.UTF8String);
    CLOG("[show2] currentBundle ident=%s", [NSBundle bundleForClass:[UIWindow class]].bundleIdentifier.UTF8String);
    UIWindow* w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 402, 874)];
    UIViewController* root = [[UIViewController alloc] init];
    w.rootViewController = root;
    [w makeKeyAndVisible];
    CLOG("[show2] window=%p madeKeyAndVisible", w);
    CFRunLoopRun();
}
static IMP o_bundleid, o_infodict;
static NSString* h_bundleid(id s, SEL c) {
    NSString* r = nil;
    if (o_bundleid) r = ((id(*)(id,SEL))o_bundleid)(s, c);
    if (!r) r = @"jp.amania.kagura";
    return r;
}
static NSDictionary* h_infodict(id s, SEL c) {
    NSDictionary* d = nil;
    if (o_infodict) d = ((id(*)(id,SEL))o_infodict)(s, c);
    if (d && d[@"CFBundleIdentifier"]) return d;
    NSMutableDictionary* m = d ? [d mutableCopy] : [NSMutableDictionary dictionary];
    m[@"CFBundleIdentifier"] = @"jp.amania.kagura";
    m[@"CFBundleExecutable"]   = @"KAGURA";
    m[@"CFBundlePackageType"]  = @"APPL";
    m[@"CFBundleName"]         = @"KAGURA";
    return m;
}
static void sbh_fix_bundle(void) {
    static int done = 0; if (done) return; done = 1;
    Class nsc = [NSBundle class];
    Method m1 = class_getInstanceMethod(nsc, sel_registerName("bundleIdentifier"));
    if (m1) { o_bundleid = method_getImplementation(m1); method_setImplementation(m1, (IMP)h_bundleid); CLOG("[fx] swizzled bundleIdentifier"); }
    Method m2 = class_getInstanceMethod(nsc, sel_registerName("infoDictionary"));
    if (m2) { o_infodict = method_getImplementation(m2); method_setImplementation(m2, (IMP)h_infodict); CLOG("[fx] swizzled infoDictionary"); }
}
// ---------- LiveProcess extension spawn test (Phase 2 bring-up) ----------
// Verifies that the separate-process guest extension can be discovered and spawned, and reports its
// pid, before any scene hosting is wired in.
static int KGExtensionSpawnTest(void) {
    @autoreleasepool {
        CLOG("[ext-test] resolving extension %s", kKGLiveProcessExtensionIdentifier.UTF8String);
        NSError *error = nil;
        id extension = [NSClassFromString(@"NSExtension") extensionWithIdentifier:kKGLiveProcessExtensionIdentifier error:&error];
        CLOG("[ext-test] extension=%p error=%s", extension, error.localizedDescription.UTF8String ?: "(nil)");
        if (!extension) {
            return 2;
        }
        NSExtensionItem *item = [NSExtensionItem new];
        item.userInfo = @{
            @"selected": @"Sileo.app",
            @"selectedContainer": @"SileoData",
            @"hostUrlScheme": @"sbhost",
        };
        __block int childPid = -1;
        [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
            childPid = [extension pidForRequestIdentifier:identifier];
            CLOG("[ext-test] request uuid=%s pid=%d", identifier.UUIDString.UTF8String, childPid);
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            CLOG("[ext-test] final pid=%d", childPid);
        });
        CFRunLoopRun();
    }
    return 0;
}

// Probe mains for the ExecBridge engine test. Registered as fake guests so the whole
// spawn->runner->file-actions->waitpid path is verified without any real tool dylibs yet.
static int KGProbeMain(int argc, char **argv, char **envp) {
    for (int i = 0; i < argc; i++) printf("probe: argv[%d]=%s\n", i, argv[i] ?: "?");
    const char *ad = getenv("DPKG_ADMINDIR");
    const char *pa = getenv("PATH");
    printf("probe: DPKG_ADMINDIR=%s\n", ad ? ad : "(null)");
    printf("probe: PATH=%s\n", pa ? pa : "(null)");
    fflush(stdout);
    return 7;
}
static int KGProbeExitMain(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    printf("probe-exit: before exit\n"); fflush(stdout);
    exit(11);   // must unwind to the runner, not kill the host
}
static int KGProbeExecMain(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    printf("probe-exec: exec-ing dpkg\n"); fflush(stdout);
    char *nargv[] = { "dpkg", "--probe-exec", NULL };
    execve("/var/jb/usr/bin/dpkg", nargv, envp);   // must re-enter as the dpkg probe main
    printf("probe-exec: execve returned!\n"); fflush(stdout);
    return 99;
}
static void KGRunBridgeProbe(const char *path, char *const argv[], const char *tag) {
    int fds[2]; if (pipe(fds) != 0) { PLOG("pipe failed"); return; }
    posix_spawn_file_actions_t fa; KGExecBridgeFaInit(&fa);
    KGExecBridgeFaAddDup2(&fa, fds[1], 1);
    KGExecBridgeFaAddDup2(&fa, fds[1], 2);   // stderr: capture guest diagnostics too
    KGExecBridgeFaAddClose(&fa, fds[0]);
    KGExecBridgeFaAddClose(&fa, fds[1]);
    pid_t pid = -1;
    // Calls from within our own binary are not intercepted by litehook (it skips the source
    // image by design), so guest dylibs must route through the bridge API directly here.
    int r = KGExecBridgePosixSpawn(&pid, path, &fa, NULL, argv, environ);
    KGExecBridgeFaDestroy(&fa);
    close(fds[1]);
    char buf[4096] = {0};
    size_t got = 0;
    for (;;) {                      // read to EOF: guests write in bursts while running
        ssize_t n = read(fds[0], buf + got, sizeof(buf) - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
        if (got >= sizeof(buf) - 1) break;
    }
    buf[got] = 0;
    close(fds[0]);
    int st = 0; KGExecBridgeWaitPid(pid, &st, 0);
    PLOG("bridge %s: spawn=%d pid=%d st=%#x code=%d out=[%s]", tag, r, (int)pid, st,
         WEXITSTATUS(st), buf);
}

// Host-side snapshots (defined in LCBootstrap.m), filled at constructor time BEFORE any LC
// hook can rewrite HOME or NSBundle.mainBundle. iOS 27.0.1 runs the LC initializers
// earlier than 27.0 did, so the guest loader must not trust live getenv("HOME")/mainBundle.
extern char g_sbhHostHome[1024];
extern char g_sbhHostAppBundle[1024];


// Early-exit breadcrumbs: raw write() to a dedicated file so they survive even
// when kagura.log, stderr and progress.txt have not been reached yet. A silent
// exit(0) before main leaves no other trace (no crash report, no console).
static void KGEarlyMark(const char* tag) {
    const char* t = getenv("TMPDIR"); if (!t) t = "/tmp";
    char p[512]; snprintf(p, sizeof(p), "%s/kagura-early.log", t);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, tag, strlen(tag)); write(fd, "\n", 1);
    close(fd);
}
__attribute__((constructor(101))) static void sbh_ctor_early(void) { KGEarlyMark("ctor main.m begin"); }
__attribute__((constructor(65535))) static void sbh_ctor_late(void) { KGEarlyMark("ctor main.m end"); }

int main(int argc, char** argv, char** envp) {
    KGEarlyMark("main enter");
    // Touch routing diagnostics must span the WHOLE app lifetime (home screen AND guest UI),
    // so install before anything else runs.
    { extern void KGInstallTouchDebugHook(void); KGInstallTouchDebugHook(); }
    if (KGRGetenv("KAGURA_MT_WATCHDOG")) { extern void KGInstallMainThreadStallWatchdog(void); KGInstallMainThreadStallWatchdog(); }
    if (KGRGetenv("KAGURA_MAP_PROBE")) {
        @autoreleasepool {
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *src = [bp stringByAppendingPathComponent:@"Frameworks/KGProbeTool.framework/KGProbeTool"];
            NSData *bytes = [NSData dataWithContentsOfFile:src];
            NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"mapprobe.bin"];
            [bytes writeToFile:tmp atomically:YES];
            size_t len = bytes.length;
            int protRX = PROT_READ | PROT_EXEC, protRW = PROT_READ | PROT_WRITE;
            for (int round = 0; round < 6; round++) {
                NSString *path; int prot; const char *tag;
                switch (round) {
                  case 0: path = src; prot = protRX; tag = "bundle/team+RX"; break;
                  case 1: path = src; prot = protRW; tag = "bundle/team+RW"; break;
                  case 2: path = tmp; prot = protRX; tag = "tmp/team-copy+RX"; break;
                  case 3: path = tmp; prot = protRW; tag = "tmp/team-copy+RW"; break;
                  case 4: path = [bp stringByAppendingPathComponent:@"Resources-AdHoc/AdHocProbe"]; prot = protRX; tag = "bundle/adhoc+RX"; break;
                  case 5: path = [bp stringByAppendingPathComponent:@"LinuxBinaries/busybox"]; prot = protRX; tag = "bundle/ELF-unsigned+RX"; break;
                }
                int fd = open(path.fileSystemRepresentation, O_RDONLY);
                if (fd < 0) { PLOG("mapprobe %-22s open failed errno=%d", tag, errno); continue; }
                void *m = mmap(NULL, len, prot, MAP_PRIVATE, fd, 0);
                PLOG("mapprobe %-22s prot=%#x mmap=%p %s", tag, prot, m,
                     m == MAP_FAILED ? strerror(errno) : "OK");
                if (m != MAP_FAILED) munmap(m, len);
                close(fd);
            }
            // byte-identical check between bundle and tmp copy: size + cs-blob magic at LC_CODE_SIGNATURE offset
            for (NSString *path in @[src, tmp]) {
                NSData *f = [NSData dataWithContentsOfFile:path];
                struct mach_header_64 mh; memcpy(&mh, f.bytes, sizeof(mh));
                uint32_t coff = 0; { uint8_t *ptr = (uint8_t*)f.bytes + sizeof(mh);
                    for (uint32_t i = 0; i < mh.ncmds; i++) {
                        struct linkedit_data_command *led = (struct linkedit_data_command*)ptr;
                        if (led->cmd == LC_CODE_SIGNATURE) coff = led->dataoff;
                        ptr += led->cmdsize; } }
                uint32_t magicAt = 0; memcpy(&magicAt, (uint8_t*)f.bytes + coff, 4);
                unsigned char sha[32]; CC_SHA256(f.bytes, (CC_LONG)f.length, sha);
                PLOG("bytescan len=%llu coff=%u magicAt=%#x sha=%02x%02x%02x%02x path=%@",
                     (unsigned long long)f.length, coff, magicAt,
                     sha[0], sha[1], sha[2], path.lastPathComponent);
            }
            // MAP_FIXED probing on a Documents team-signed file (into a fresh reservation)
            {
                NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
                NSString *dm = [docs stringByAppendingPathComponent:@"dl_probe.dylib"];
                int fd2 = open(dm.fileSystemRepresentation, O_RDONLY);
                if (fd2 >= 0) {
                    struct stat st; fstat(fd2, &st);
                    // fresh reservation (16K aligned), then MAP_FIXED over both halves
                    for (int v = 0; v < 2; v++) {
                        void *rsv = mmap(NULL, (size_t)st.st_blocks * 512 + 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                        if (rsv == MAP_FAILED) { PLOG("mapprobe reservation failed"); break; }
                        uint64_t addr = (uint64_t)rsv;
                        if (v == 1) addr = (addr + 0x3FFF) & ~0x3FFFULL;
                        void *m = mmap((void*)addr, (size_t)st.st_size, PROT_READ | PROT_EXEC,
                                       MAP_FIXED | MAP_PRIVATE, fd2, 0);
                        PLOG("mapprobe MAP_FIXED Documents addr=%p mmap=%p %s", (void*)addr, m,
                             m == MAP_FAILED ? strerror(errno) : "OK");
                        if (m != MAP_FAILED) munmap((void*)addr, (size_t)st.st_size);
                    }
                    close(fd2);
                }
            }
            // dlopen attempt (data container): tmp & Documents
            { NSString *d1 = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dl_probe.dylib"];
              NSData *c1 = [NSData dataWithContentsOfFile:src]; [c1 writeToFile:d1 atomically:NO];
              chmod(d1.fileSystemRepresentation, 0755);
              void *h = dlopen(d1.fileSystemRepresentation, RTLD_NOW);
              PLOG("dlopen tmp/%s: %p %s", d1.lastPathComponent.UTF8String, h, h ? "" : dlerror());
            }
            { NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
              NSString *d2 = [docs stringByAppendingPathComponent:@"dl_probe.dylib"];
              NSData *c2 = [NSData dataWithContentsOfFile:src]; [c2 writeToFile:d2 atomically:NO];
              chmod(d2.fileSystemRepresentation, 0755);
              void *h = dlopen(d2.fileSystemRepresentation, RTLD_NOW);
              PLOG("dlopen Documents/%@: %p %s", d2.lastPathComponent, h, h ? "" : dlerror());
            }
            // statfs of both mounts (sandbox mount-level verdict shown)
            struct statfs s1, s2;
            statfs(src.fileSystemRepresentation, &s1);
            statfs(tmp.fileSystemRepresentation, &s2);
            PLOG("statfs bundle flags=%#x; tmp flags=%#x (MP_NOEXEC=%d)",
                 s1.f_flags, s2.f_flags, (int)(s2.f_flags & MNT_NOEXEC));
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_SIG_PROBE")) {
        @autoreleasepool {
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *teamPath = [bp stringByAppendingPathComponent:@"Frameworks/KGProbeTool.framework/KGProbeTool"];
            void *t = dlopen(teamPath.fileSystemRepresentation, RTLD_NOW);
            PLOG("sigprobe team-signed dlopen=%p err=%s", t, dlerror() ?: "-");
            NSString *adPath = [bp stringByAppendingPathComponent:@"Resources-AdHoc/AdHocProbe"];
            void *a = dlopen(adPath.fileSystemRepresentation, RTLD_NOW);
            PLOG("sigprobe adhoc dlopen=%p err=%s", a, dlerror() ?: "-");
            if (a) {
                void *fn = dlsym(a, "probe_main");
                PLOG("sigprobe adhoc dlsym probe_main=%p", fn);
            }
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_RESIGN")) {
        @autoreleasepool {
            // differential: take a KNOWN-DLOPENABLE file (dl_probe / real ld-linked dylib),
            // strip nothing, re-sign it with OUR OWN KGCSigner over the existing reserved
            // blob, and dlopen. If this passes, our CMS/CD encoding is fine and the wrapper
            // Mach-O shape (not the signer) is what iOS 27 rejects.
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *src = [bp stringByAppendingPathComponent:@"LinuxBinaries/ResignTarget.dylib"];
            NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *workPath = [docs stringByAppendingPathComponent:@"ResignTarget.dylib"];
            NSError *cerr = nil;
            [[NSFileManager defaultManager] removeItemAtPath:workPath error:nil];
            if (![[NSFileManager defaultManager] copyItemAtPath:src toPath:workPath error:&cerr]) {
                PLOG("resign copy failed: %@", cerr.localizedDescription); return 1;
            }
            NSData *p12 = [NSData dataWithContentsOfFile:[bp stringByAppendingPathComponent:@"P12/devidentity.p12"]];
            NSError *serr = nil;
            NSDictionary *log = [KGCSigner signFileAt:workPath p12:p12 pass:@"7216" error:&serr];
            if (!log) { PLOG("resign sign failed: %@", serr.localizedDescription); return 2; }
            PLOG("resign sign ok: %@", log);
            void *h = dlopen(workPath.UTF8String, RTLD_NOW);
            PLOG("resign dlopen=%p err=%s", h, dlerror() ?: "-");
            // REAL validation diagnostics (SecStaticCode engine = the same validation
            // the loader performs): also validate a PRISTINE Apple-signed control copy
            // so failures are attributable to our re-sign.
            {
                NSString *ctrl = [docs stringByAppendingPathComponent:@"ControlGood.dylib"];
                [[NSFileManager defaultManager] removeItemAtPath:ctrl error:nil];
                [[NSFileManager defaultManager] copyItemAtPath:src toPath:ctrl error:nil];
                KGVerifyFileOnDevice(ctrl, @"ctrl");
                KGVerifyFileOnDevice(workPath, @"ours");
            }
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_BBTEST")) {
        @autoreleasepool {
            // bindfs must be up before the applet runs (the default init below is skipped
            // by this early-return branch).
            setenv("KAGURA_BINDFS", "/var/mobile/Library,/Applications,/var/jb,/Library", 1);
            sbh_bindfs_init(); sbh_bindfs_objc_init(); sbh_link_bundled_bootstrap();
            // busybox via the in-process bridge; route the applet's stdout to a Documents
            // file so we can verify the actual output on the mac side.
            NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *outPath = [docs stringByAppendingPathComponent:@"bbout.txt"];
            [NSFileManager.defaultManager removeItemAtPath:outPath error:nil];
            (void)outPath;
            // script via KAGURA_BBCMD (configurable for quick experiments)
            const char *cmd = KGRGetenv("KAGURA_BBCMD");
            if (!cmd) cmd = "echo hi";
            char cmdBuf[512]; snprintf(cmdBuf, sizeof(cmdBuf), "%s", cmd);
            char *argv[] = { (char*)"sh", (char*)"-c", cmdBuf, NULL };
            char *envp[] = { (char*)"PATH=/bin:/usr/bin:/var/jb/bin:/var/jb/usr/bin", NULL };
            pid_t pid = -1;
            int r = KGExecBridgePosixSpawn(&pid, "/bin/sh", NULL, NULL, argv, envp);
            if (r != 0) { PLOG("bbtest: spawn failed r=%d", r); return 0; }
            int st = 0;
            KGExecBridgeWaitPid(pid, &st, 0);
            PLOG("bbtest: busybox ls -la /var/jb pid=%d status=%#x", pid, st);
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_PREBUILT")) {
        @autoreleasepool {
            // differential test: the SAME wrapper Mach-O, but signed on macOS by zsign
            // (known-good signer). If this dlopens while our own signer's output does not,
            // the bug is in our CMS/CD encoding, not in the wrapper shape.
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *src = [bp stringByAppendingPathComponent:@"LinuxBinaries/BBoxSigned.dylib"];
            NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *workPath = [docs stringByAppendingPathComponent:@"BBoxSigned.dylib"];
            NSError *cerr = nil;
            [[NSFileManager defaultManager] removeItemAtPath:workPath error:nil];
            if (![[NSFileManager defaultManager] copyItemAtPath:src toPath:workPath error:&cerr]) {
                PLOG("prebuilt copy failed: %@", cerr.localizedDescription); return 1;
            }
            void *h = dlopen(workPath.UTF8String, RTLD_NOW);
            PLOG("prebuilt dlopen=%p err=%s", h, dlerror() ?: "-");
            if (!h) return 2;
            [KGLinuxRuntime setRootPath:[NSString stringWithFormat:@"%s/Documents/bindfs", NSHomeDirectory()]];
            [KGLinuxRuntime launch:workPath
                                argv:@[@"busybox", @"ls", @"/"]
                               envp:@{@"PATH": @"/usr/bin:/bin"}
                             onOutput:nil];
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_SIGN_PROBE")) {
        @autoreleasepool {
            // on-device end-to-end: ELF → Mach-O wrapper (packager) → team-sign (own signer)
            // → jump via KGLinuxRuntime's kernel-validated file-backed pages.
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *elfPath = [bp stringByAppendingPathComponent:@"LinuxBinaries/busybox"];
            // NB:さんの NSTemporaryDirectory() was rejected by AMFI's tmpDir restrictions; use Documents.
            NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *workPath = [docs stringByAppendingPathComponent:@"BBoxWrap.dylib"];
            NSError *err = nil;
            NSNumber *elfOff = [KGElfPackager packElf:elfPath to:workPath error:&err];
            if (!elfOff) { PLOG("pack failed: %@", err.localizedDescription); return 1; }
            NSData *p12 = [NSData dataWithContentsOfFile:[bp stringByAppendingPathComponent:@"P12/devidentity.p12"]];
            if (!p12) { PLOG("no P12 resource"); return 1; }
            NSDictionary *signLog = [KGCSigner signFileAt:workPath p12:p12 pass:@"7216" error:&err];
            if (!signLog) { PLOG("sign failed: %@", err.localizedDescription); return 2; }
            PLOG("sign ok: %@ elfOff=%@", signLog, elfOff);
            // exec via the guest-side stack (no dlopen needed: file-backed exec pages are
            // directly accessed by KGLinuxRuntime through the wrapper's TeamSign).
            [KGLinuxRuntime setRootPath:[NSString stringWithFormat:@"%s/Documents/bindfs", NSHomeDirectory()]];
            [KGLinuxRuntime launch:workPath
                                argv:@[@"busybox", @"ls", @"/"]
                               envp:@{@"PATH": @"/usr/bin:/bin"}
                             onOutput:nil];
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_LOG_RESET")) {
        const char* t = getenv("TMPDIR"); if (!t) t = "/tmp";
        char p[512]; snprintf(p, sizeof(p), "%s/kagura.log", t);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { const char* hdr = "[log] truncated by KAGURA_LOG_RESET\n"; ssize_t w = write(fd, hdr, strlen(hdr)); (void)w; close(fd); }
    }
    // Plain launch (no KAGURA mode env): default to the SpringBoard-replica home, from which the
    // Sileo icon launches the in-process guest. KAGURA_SBMAIN=1 keeps the older
    // "run SpringBoard's own main in-process" experiment.
    {
        const char* modes[] = { "KAGURA_SHOW", "KAGURA_SHOW2", "KAGURA_GUEST", "KAGURA_EXT_TEST",
                                "KAGURA_MINIMAL", "KAGURA_SBMAIN", "KAGURA_JIT26", NULL };
        bool any = false;
        for (int i = 0; modes[i]; i++) { if (getenv(modes[i])) { any = true; break; } }
        if (!any) {
            setenv("KAGURA_SHOW", "1", 0);
            setenv("KAGURA_FIXBUNDLE", "1", 0);
            setenv("KAGURA_BINDFS", "/var/mobile/Library,/Applications,/var/jb,/Library", 0);
            setenv("KAGURA_HOME", "1", 0);
            setenv("KAGURA_NATIVE_ICON_CONTROLLER", "1", 0);
            setenv("KAGURA_SBHOME", "1", 0);
        }
    }
    // The bindfs constructor ran before this point, so it may have seen no KAGURA_BINDFS. Re-init
    // now that the env is final (also resolves the real symbols, which fail very early).
    if (KGRGetenv("KAGURA_BINDFS")) {
        sbh_bindfs_init();
        sbh_bindfs_objc_init();
        if (!KGRGetenv("KAGURA_SHOW")) sbh_link_bundled_bootstrap();
    }
    // LiveContainer guest mode: run a guest app (e.g. Sileo) instead of the SpringBoard host UI.
    if (KGRGetenv("KAGURA_GUEST")) {
        extern int KGRunGuestApp(const char *appName, const char *containerUUID, int argc, char *argv[]);
        return KGRunGuestApp(KGRGetenv("KAGURA_GUEST_APP"), KGRGetenv("KAGURA_GUEST_CONTAINER"), argc, argv);
    }
    if (KGRGetenv("KAGURA_EXT_TEST")) return KGExtensionSpawnTest();
    if (KGRGetenv("KAGURA_LINUX_TEST")) {
        @autoreleasepool {
            // ---- Process-model probes (decide the ExecBridge design) ----
            // 1) fork(): if allowed, we get real child processes + real waitpid, and "exec"
            //    becomes an in-child dylib dispatch. If denied, fall back to pure in-process
            //    virtual pids (ios_system-style).
            {
                PLOG("fork() test...");
                pid_t c = fork();
                if (c == 0) { _exit(0x2A); }              // child: exit immediately with marker 42
                if (c < 0) { PLOG("fork FAILED errno=%d (%s)", errno, strerror(errno)); }
                else {
                    int st = -1; pid_t w = waitpid(c, &st, 0);
                    PLOG("fork OK pid=%d waitpid=%d st=%#x code=%d", (int)c, (int)w, st,
                         st > 0 ? (int)WEXITSTATUS(st) : -1);
                }
            }
            // 2) posix_spawn of our own SIGNED binary (a copy in Documents). If spawning a
            //    validly-signed Mach-O is allowed, native helper processes are an option.
            {
                NSString *self2 = [[NSBundle mainBundle] executablePath];
                NSString *dst = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/probe-self"];
                [[NSFileManager defaultManager] removeItemAtPath:dst error:nil];
                NSError *e = nil;
                BOOL ok = [[NSFileManager defaultManager] copyItemAtPath:self2 toPath:dst error:&e];
                PLOG("self copy ok=%d err=%@", (int)ok, e.localizedDescription);
                if (ok) {
                    posix_spawnattr_t attr; posix_spawnattr_init(&attr);
                    char *cargv[] = { "probe-self", "--exit-early", NULL };
                    extern char **environ;
                    pid_t sp = -1;
                    int r = posix_spawn(&sp, dst.UTF8String, NULL, &attr, cargv, environ);
                    PLOG("posix_spawn(self) r=%d errno=%d pid=%d (%s)", r, errno, (int)sp,
                         r == 0 ? "" : strerror(r ? errno : 0));
                    if (r == 0) { int st = -1; waitpid(sp, &st, 0); PLOG("spawn child st=%#x", st); }
                    [[NSFileManager defaultManager] removeItemAtPath:dst error:nil];
                }
            }
            // 3) vfork(): if allowed, exec-style subprocess emulation becomes possible (the child
            //    suspends the parent until it exits/execs, which matches `$(cmd)` semantics).
            {
                PLOG("vfork() test...");
                pid_t c = vfork();
                if (c == 0) { _exit(0x2A); }              // child: must only _exit/exec
                if (c < 0) { PLOG("vfork FAILED errno=%d (%s)", errno, strerror(errno)); }
                else {
                    int st = -1; pid_t w = waitpid(c, &st, 0);
                    PLOG("vfork OK pid=%d w=%d st=%#x code=%d", (int)c, (int)w, st,
                         st > 0 ? (int)WEXITSTATUS(st) : -1);
                }
            }
            // ---- ExecBridge engine test: probe mains live in the KGProbeTool framework
            // (a separate image, so litehook rebinds their exit/exec calls — exactly like the
            // future dpkg/dash tool dylibs). NOTE: probe paths set apart from the real tool
            // paths (the bridge loader registers the real dpkg/dash entries).
            KGExecBridgeStart();
            {
                NSString *fw = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/KGProbeTool.framework/KGProbeTool"];
                void *h = dlopen(fw.fileSystemRepresentation, RTLD_NOW);
                PLOG("probe tool dlopen=%p path=%s err=%s", h, fw.fileSystemRepresentation, dlerror() ?: "-");
                void *mProbe = dlsym(h, "probe_main");
                void *mExit  = dlsym(h, "probe_exit_main");
                void *mExec  = dlsym(h, "probe_exec_main");
                void *mWrite = dlsym(h, "probe_write_main");
                KGExecBridgeRegister("/var/jb/usr/bin/probe-dpkg", mProbe);
                KGExecBridgeRegister("/var/jb/usr/bin/probe-exit", mExit);
                KGExecBridgeRegister("/var/jb/usr/bin/probe-exec", mExec);
                KGExecBridgeRegister("/var/jb/usr/bin/probwr",  mWrite);
                char *a1[] = { "probe-dpkg", "--probe-simple", NULL };
                KGRunBridgeProbe("/var/jb/usr/bin/probe-dpkg", a1, "simple");
                char *a2[] = { "probe-exit", NULL };
                KGRunBridgeProbe("/var/jb/usr/bin/probe-exit", a2, "exit-hook");
                char *a3[] = { "probe-exec", NULL };
                KGRunBridgeProbe("/var/jb/usr/bin/probe-exec", a3, "exec-hook");
                char *a4[] = { "probwr", NULL };
                KGRunBridgeProbe("/var/jb/usr/bin/probwr", a4, "write-hook");
                // REAL sh: /var/jb/bin/sh is now the converted dash dylib. Fork-free scripts
                // (dash's pipelines need fork(), which the sandbox denies - documented limit).
                {
                    char *shcmd[] = { "sh", "-c", "echo dash-real: $HOME; x=hello; y=${x}world; echo vars: $y; printf 'pct=%d %s\n' 42 Bye; test -f /var/jb/usr/bin/dpkg && echo dpkg-present; exit 21", NULL };
                    KGRunBridgeProbe("/var/jb/bin/sh", shcmd, "dash-sh");
                }
                // REAL dpkg: converted 1.22.6 in the same dylib. Reading the bundled db
                // (DPKG_ADMINDIR points at <bindfs>/var/jb/Library/dpkg).
                {
                    char *dpkgVersion[] = { "dpkg", "--version", NULL };
                    KGRunBridgeProbe("/var/jb/usr/bin/dpkg", dpkgVersion, "dpkg-version");
                    char *dpkgQuery[] = { "dpkg-query", "-W", "-f", "pkg=${Package} ver=${Version} arch=${Architecture}\n", NULL };
                    KGRunBridgeProbe("/var/jb/usr/bin/dpkg-query", dpkgQuery, "dpkg-query-w");
                    char *dpkgL[] = { "dpkg", "-l", NULL };
                    KGRunBridgeProbe("/var/jb/usr/bin/dpkg", dpkgL, "dpkg-list");
                }
                PLOG("bridge probes done, active=%d", KGExecBridgeActiveCount());
            }
            NSString *busybox = [[NSBundle mainBundle] pathForResource:@"busybox" ofType:nil inDirectory:@"LinuxBinaries"];
            if (busybox && KGRGetenv("KAGURA_LINUX_ELF")) {
                // Foreign-ELF route (dev-only: requires CS_DEBUGGED under a debugger; a normal
                // launch dies with CODESIGNING/Invalid Page at the guest entry).
                CLOG("[linux] busybox at %s", busybox.UTF8String);
                [KGLinuxRuntime setRootPath:[NSString stringWithFormat:@"%s/Documents/bindfs", NSHomeDirectory()]];
                [KGLinuxRuntime launch:busybox argv:@[@"busybox", @"ls", @"/"] envp:@{@"PATH": @"/usr/bin:/bin"} onOutput:nil];
            } else if (!busybox) {
                CLOG("[linux] no bundled busybox");
            }
        }
        return 0;
    }
    if (KGRGetenv("KAGURA_FIXBUNDLE")) sbh_fix_bundle();
    // Start the exec bridge before guests: (1) [NSBundle mainBundle] is still the real KAGURA.app
    // here, so the KGTools dylib loads from the right Frameworks/ (in-process guests
    // distort the bundle state and the late bridge start picked a staging dir, leaving
    // the registry empty); (2) guest code that spawns (NewTerm's shell session inside its
    // scene-delegate callbacks) runs before the guest driver's late install — with the
    // bridge in place those spawns map to in-process tools instead of a sandbox-denied
    // real posix_spawn (the "Operation not permitted" alert). The SHOW path starts it
    // in startHomeInScene: instead, after the Bootloader gate has resolved.
    if (KGRGetenv("KAGURA_BINDFS") && !KGRGetenv("KAGURA_SHOW")) {
        KGExecBridgeStart();
        CLOG("[bridge] early start done");
    }
    // apt probe: load the shipped apt-get/apt dylibs and run one command in-process. Kept out of
    // the guest path so a broken apt payload cannot regress Sileo/NewTerm launches.
    if (KGRGetenv("KAGURA_APT_PROBE")) {
        if (!KGRGetenv("KAGURA_BINDFS") && !KGRGetenv("KAGURA_SHOW")) KGExecBridgeStart();
        KGAPTPayloadInstall();
        // Run the probe off the main thread and let the app start normally: a blocked main
        // thread with no UI gets the process suspended, which freezes the diagnostics too.
        KGAPTPayloadProbe();
        return 0;
    }
    if (KGRGetenv("KAGURA_SHOW2")) { sbh_fix_bundle(); sbh_install_exc_port(); sbh_start_hb(); sbh_show2_run(); return 0; }
    if (KGRGetenv("KAGURA_SHOW")) { CLOG("[show] entering UIApplicationMain"); sbh_install_exc_port(); sbh_start_hb(); sbh_install_bs_trace(); _dyld_register_func_for_add_image(sbh_patch_springboard_image); if (KGRGetenv("KAGURA_FBSHACK")) { sbh_hook_fbs_callout(); sbh_guard_nil_arrays(); } UIApplicationMain(argc, argv, nil, @"KGShowDelegate"); return 0; }
    if (KGRGetenv("KAGURA_SHOW2")) { sbh_install_exc_port(); sbh_show2_run(); return 0; }
    if (KGRGetenv("KAGURA_SHOW")) {            // plain foreground app, no KAGURA machinery
        CLOG("[show] entering UIApplicationMain"); WW("[show] entering UIApplicationMain\n");
        sbh_install_exc_port();              // let the brk-skip handler absorb framework asserts
        NSSetUncaughtExceptionHandler(&sbh_uncaught);
        sbh_start_hb();

        signal(SIGABRT, sbh_abort_bt);
        signal(SIGSEGV, sbh_abort_bt);
        signal(SIGTRAP, sbh_abort_bt);
        UIApplicationMain(argc, argv, nil, @"KGShowDelegate");
        return 0;
    }
    if (KGRGetenv("KAGURA_JIT26")) {
        // must run before any of our exception ports are installed, so the debugger owns the brk
        { char b[96]; int n=snprintf(b,sizeof(b),"[jit26] pid=%d\n", (int)getpid()); write(2,b,n); WW(b); }
        int r = sbh_jit26_test();
        { char b[96]; int n=snprintf(b,sizeof(b),"[jit26] result=%d\n", r); write(2,b,n); WW(b); }
        for (;;) sleep(1);
    }
    @autoreleasepool {
        
        if (KGRGetenv("KAGURA_FETCH")) {
            const char* srcs[] = { "/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard",
                "/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
                "/System/Library/PrivateFrameworks/SpringBoardUI.framework/SpringBoardUI", NULL };
            const char* dsts[] = { "SpringBoard", "SpringBoardHome", "SpringBoardUI" };
            for (int i = 0; srcs[i]; i++) {
                NSString* s2 = [NSString stringWithUTF8String:srcs[i]];
                NSString* docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
                NSString* d2 = [docs stringByAppendingPathComponent:[NSString stringWithUTF8String:dsts[i]]];
                [[NSFileManager defaultManager] removeItemAtPath:d2 error:nil];
                NSError* e = nil;
                BOOL ok = [[NSFileManager defaultManager] copyItemAtPath:s2 toPath:d2 error:&e];
                unsigned long long sz = [[[NSFileManager defaultManager] attributesOfItemAtPath:d2 error:nil] fileSize];
                char b[256]; int n = snprintf(b, sizeof(b), "[fetch] %s ok=%d size=%llu\n", dsts[i], ok, sz);
                write(2, b, n);
            }
        }
CLOG("[boot] 1 main entered");
#ifndef KERN_PROC_PID
#define KERN_PROC_PID 1
#endif
#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif
        if (KGRGetenv("KAGURA_WAIT_DEBUG")) {
            /* give the host time to attach lldb so the process runs CS_DEBUGGED (JIT-ish) */
            for (int i = 0; i < 60; i++) {
                struct kinfo_proc kp; size_t sz = sizeof(kp);
                int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
                if (sysctl(mib, 4, &kp, &sz, NULL, 0) == 0 && (kp.kp_proc.p_flag & P_TRACED)) break;
                usleep(500000);
            }
            write(2, "[KAGURA] debugger attach window done\n", 36);
            CLOG("[boot] 1b debugger window done");
        }
        install_crash_handler();
        installIgnoredAssertions();
        CLOG("[boot] 2 assertions installed");
        install_bssec_fake();
        _dyld_register_func_for_add_image(sbh_patch_springboard_image);
        {
            struct rebinding rb[] = {
                { "SecTaskCopyValueForEntitlement", (void*)sbh_SecTaskCopyValueForEntitlement, (void**)&g_orig_SecTaskCopyValueForEntitlement },
                { "SecTaskGetPlatformBinary",       (void*)sbh_SecTaskGetPlatformBinary,       NULL },
                { "BSSelfTaskHasEntitlement",       (void*)sbh_BSSelfTaskHasEntitlement, (void**)&g_orig_BSSelfTaskHasEntitlement },
                { "BSSelfTaskHasEntitlementValue",  (void*)sbh_BSSelfTaskHasEntitlementValue, (void**)&g_orig_BSSelfTaskHasEntitlementValue },
                { "csops",                          (void*)sbh_csops,                          (void**)&g_orig_csops },
                { "csops_audittoken",               (void*)sbh_csops_audittoken,               (void**)&g_orig_csops_audittoken },
            };
            int rr = rebind_symbols(rb, 6);
            CLOG("[fh] rebind_symbols=%d origSecTask=%p", rr, g_orig_SecTaskCopyValueForEntitlement);
        }
        if (KGRGetenv("KAGURA_PRELOAD")) {
            sbh_prog("[prog] PRELOAD start\n");
            void* hh = dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome", RTLD_GLOBAL|RTLD_NOW);
            sbh_prog("[prog] PRELOAD KG=%p err=%s\n", hh, hh?"":dlerror());
            void* hs = dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard", RTLD_GLOBAL|RTLD_NOW);
            sbh_prog("[prog] PRELOAD SB=%p err=%s\n", hs, hs?"":dlerror());
        }
        install_uncaught_handler();
        CLOG("[boot] 3 uncaught handler installed");
        install_springboardts_parity();
        if (KGRGetenv("KAGURA_SBDEFAULTS")) set_springboard_defaults();
        CLOG("[boot] 4 (defaults gated by KAGURA_SBDEFAULTS)");
        CLOG("[boot] 4 parity + defaults done");
        if (KGRGetenv("KAGURA_MINIMAL")) {
            CLOG("[min] === minimal control run: no SpringBoard ===");
            int r = UIApplicationMain(argc, argv, nil, @"KGAppDelegate");
            CLOG("[min] UIApplicationMain returned %d", r);
            return r;
        }
        swizzle(NSClassFromString(@"UIApplication"), "_connectUISceneFromFBSScene:transitionContext:", (IMP)h_connectScene, &o_connectScene);
        swizzle(NSClassFromString(@"UIApplication"), "sceneDidDisconnect:", (IMP)h_sceneDisconnect, &o_sceneDisconnect);
        swizzle(NSClassFromString(@"UIScene"), "_invalidate", (IMP)h_sceneInvalidate, &o_sceneInvalidate);
        swizzle(NSClassFromString(@"UIScene"), "_setActivationState:", (IMP)h_setAct, &o_setAct);
        swizzle(NSClassFromString(@"UIApplication"), "_sceneDidActivate:", (IMP)h_sceneDidAct, &o_sceneDidAct);
        swizzle(NSClassFromString(@"UIWindow"), "makeKeyAndVisible", (IMP)h_winKey, &o_winKey);
        swizzle(NSClassFromString(@"UIWindow"), "setHidden:", (IMP)h_winSetHidden, &o_winSetHidden);
        start_state_watcher();
        swizzle(NSClassFromString(@"__NSSetM"), "addObject:", (IMP)h_setm_add, &o_setm_add);
        swizzle(NSClassFromString(@"__NSCFSet"), "addObject:", (IMP)h_cfset_add, &o_cfset_add);
        swizzle(NSClassFromString(@"__NSPlaceholderSet"), "addObject:", (IMP)h_setm_add, NULL);
        swizzle(NSClassFromString(@"UIView"), "setFrame:", (IMP)h_uv_setFrame, &o_uv_setFrame);
        swizzle(NSClassFromString(@"UIView"), "setCenter:", (IMP)h_uv_setCenter, &o_uv_setCenter);
        swizzle(NSClassFromString(@"CALayer"), "setPosition:", (IMP)h_cl_setPosition, &o_cl_setPosition);
        swizzle(NSClassFromString(@"CALayer"), "setFrame:", (IMP)h_cl_setFrame, &o_cl_setFrame);
        swizzle(NSClassFromString(@"UIView"), "setBounds:", (IMP)h_uv_setBounds, &o_uv_setBounds);
        swizzle(NSClassFromString(@"CALayer"), "setBounds:", (IMP)h_cl_setBounds, &o_cl_setBounds);
        CLOG("=== KAGURA main: launching real SpringBoard ===");
        if (KGRGetenv("KAGURA_DUMPENT")) { NSLog(@"[KAGURA] mark: before dump_entitlements"); dump_entitlements(); NSLog(@"[KAGURA] mark: after dump_entitlements"); }

        /* prefer our own pre-patched + self-signed copy (no runtime code patching needed) */
        void* hsb = dlopen("@executable_path/Frameworks/SpringBoard.framework/SpringBoard", RTLD_GLOBAL|RTLD_NOW);
        if (hsb) { write(2, "[KAGURA] using BUNDLED SpringBoard\n", 34); }
        else {
            const char* e = dlerror();
            char eb[320]; int en = snprintf(eb, sizeof(eb), "[KAGURA] bundled failed: %s\n", e ? e : "(nil)");
            write(2, eb, en);
            hsb = dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard", RTLD_GLOBAL|RTLD_NOW);
        void* hhome = dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome", RTLD_GLOBAL|RTLD_NOW);
        CLOG("[dl] SpringBoardHome=%p", hhome);
        sbh_prog("[prog] before dlopen SpringBoard\n");
        { char wf[512]; snprintf(wf,sizeof(wf),"%s/watchdog.txt",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp"); int wfd=open(wf,O_WRONLY|O_CREAT|O_TRUNC,0644); if(wfd>=0){write(wfd,"before\n",7);close(wfd);} }
        }
        sbh_prog("[prog] after dlopen SpringBoard hsb=%p err=%s\n", hsb, hsb?"":dlerror());
        { char wf[512]; snprintf(wf,sizeof(wf),"%s/watchdog.txt",getenv("TMPDIR")?getenv("TMPDIR"):"/tmp"); int wfd=open(wf,O_WRONLY|O_CREAT|O_APPEND,0644); if(wfd>=0){write(wfd,"after\n",6);close(wfd);} }
        CLOG("[dl] SpringBoard=%p err=%s", hsb, hsb?"":dlerror());
        if (!hsb) return 1;

        // stubs
        swizzle(NSClassFromString(@"BKSSystemShellService"), "initWithConfigurator:", (IMP)h_shell_init, &o_shell_init);
        swizzle(NSClassFromString(@"SpringBoard"), "_startBulletinBoardServer", (IMP)h_sb_bulletin, &o_sb_bulletin);
        swizzle(NSClassFromString(@"SpringBoard"), "_prepareBacklightServices", (IMP)h_sb_backlight, &o_sb_backlight);
        swizzle(NSClassFromString(@"TLAlert"), "_stopAllAlerts", (IMP)h_alert_stop, &o_alert_stop);
        swizzle(NSClassFromString(@"SWSystemSleepMonitorProvider"), "registerForSystemPowerOnQueue:withDelegate:", (IMP)h_sleep_reg, &o_sleep_reg);
        swizzle(NSClassFromString(@"_UIEventDeferringManager"), "setSystemShellBehaviorDelegate:", (IMP)h_defer_set, &o_defer_set);
        swizzle(NSClassFromString(@"PBUIPosterViewController"), "fetchWallpaperProminentColor:", (IMP)h_poster_fetch, &o_poster_fetch);
        // PosterBoardUI's wallpaper image caches assert (PUIMappedImageCacheManager ... .cold) in a
        // hosted app because the poster services/paths do not exist; skip the configuration steps.
        swizzle(NSClassFromString(@"PBUIPosterViewController"), "updateConfiguration:", (IMP)h_poster_updateCfg, &o_poster_updateCfg);
        swizzle(NSClassFromString(@"PBUIPosterWallpaperViewController"), "updateConfiguration:withAnimationSettings:", (IMP)h_poster_wallCfg, &o_poster_wallCfg);
        swizzle(NSClassFromString(@"PBUIPosterWallpaperRemoteViewController"), "setConfiguration:withAnimationSettings:", (IMP)h_poster_wallCfg, &o_poster_wallCfg2);
        swizzle(NSClassFromString(@"BKSTouchDeliveryObservationService"), "_connectToTouchDeliveryService", (IMP)h_touch_connect, &o_touch_connect);
        swizzle(NSClassFromString(@"SpringBoard"), "application:configurationForConnectingSceneSession:options:", (IMP)h_sb_sceneconfig, &o_sb_sceneconfig);
        swizzle(NSClassFromString(@"SpringBoard"), "_createAssistantIslandWorkspace", (IMP)h_ai_ws, &o_ai_ws);
        swizzle(NSClassFromString(@"SpringBoard"), "applicationDidFinishLaunching:", (IMP)h_sb_dfl, &o_sb_dfl);
        swizzle(NSClassFromString(@"SBVoiceControlController"), "initWithConferenceManager:policyAggregator:telephonyManager:transientOverlayPresentationManager:workspace:", (IMP)h_voice_ctl, &o_voice_ctl);
        swizzle(NSClassFromString(@"SBApplicationShortcutService"), "initWithApplicationController:applicationPlaceholderController:iconController:recentAppLayouts:windowSceneManager:", (IMP)h_shortcut_svc, &o_shortcut_svc);
        swizzle(NSClassFromString(@"SBAlertItemsController"), "_presentAlertItem:withPresenter:animated:", (IMP)h_present_alert, &o_present_alert);
        swizzle(NSClassFromString(@"SpringBoard"), "handleKeyHIDEvent:", (IMP)h_keyhid, &o_keyhid);
        if (KGRGetenv("KAGURA_COLDPATCH")) patch_cold_blocks();
        swizzle(NSClassFromString(@"_UIFocusSystemSceneComponent"), "_updateDeviceCapabilityObserver", (IMP)h_focus_devcap, &o_focus_devcap);
        swizzle(NSClassFromString(@"_UIFocusGameControllerObserver"), "init", (IMP)h_focus_gc_init, &o_focus_gc);
        swizzle(NSClassFromString(@"UIApplication"), "_callInitializationDelegatesWithActions:forScene:payload:fromOriginatingProcess:", (IMP)h_ui_init_delegates, &o_ui_main_run);
        swizzle(NSClassFromString(@"SBDisplayLinkController"), "initWithCADisplay:backlight:", (IMP)h_displink_init, NULL);
        swizzle(NSClassFromString(@"SBLiftToWakeController"), "initWithBacklightController:", (IMP)h_lifttowake_init, NULL);
        dlopen("/System/Library/PrivateFrameworks/BacklightServicesHost.framework/BacklightServicesHost", RTLD_GLOBAL|RTLD_NOW);
        swizzleCls(NSClassFromString(@"BLSHService"), "sharedService", (IMP)h_blsh_shared, NULL);
        swizzle(NSClassFromString(@"SBManagedDisplayWindowSceneDelegate"), "_configureForConnectingWindowScene:windowSceneContext:", (IMP)h_display_configure, &o_display_configure);
        swizzle(NSClassFromString(@"SBCoverSheetPresentationManager"), "loadViewsIfNeeded", (IMP)h_cs_loadviews, NULL);
        // ---- iOS 27 presentation-binder discovery ----
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("rootWindow"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("rootWindowScene"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("presentationBinder"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("UIRootWindowScenePresentationBinder"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("SBPresentationBinderIndirectAccess"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("SBPresentationBinderIndirectAccessManager"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("SBPresentationBinderIndirectAccessWindowSceneDelegate"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("SBRootWindowingModifier"); }
        swizzle(NSClassFromString(@"SBManagedDisplayWindowSceneDelegate"), "completeStartupAfterAllEmbeddedScenesConnect", (IMP)h_gate, &o_gate);
        swizzle(NSClassFromString(@"FBSScene"), "updateSettings:", (IMP)h_fbs_updateSettings, &o_fbs_updateSettings);
        swizzle(NSClassFromString(@"FBSScene"), "updater:didUpdateSettings:withDiff:transitionContext:completion:", (IMP)h_fbs_updaterDidUpdate, &o_fbs_updaterDidUpdate);
        swizzle(NSClassFromString(@"UIApplication"), "_handleDaemonApplicationActivationWithScene:completion:", (IMP)h_daemonAct, &o_daemonAct);
        swizzle(NSClassFromString(@"UIApplication"), "_initiateLaunchActionsBackgrounded:firstActivation:", (IMP)h_initLaunch, &o_initLaunch);
        swizzle(NSClassFromString(@"UIApplication"), "applicationDidBecomeActive", (IMP)h_appDidBecomeActive, NULL);
        swizzle(NSClassFromString(@"UIApplication"), "applicationWillEnterForeground", (IMP)h_appWillEnterFg, NULL);
        swizzleCls(NSClassFromString(@"UIScene"), "_activationStateFromSceneSettings:", (IMP)h_actFromSettings, &o_actFromSettings);
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("FBSSceneSettings"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("UIApplicationSceneSettings"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_classes_like("SceneSettings"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_classes_like("FBSMutableSceneSettings"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("UIScene"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_sel_like("FBSSceneSettings", "oreground"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_sel_like("FBSSceneSettings", "evel"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_sel_like("FBSSceneSettings", "ttach"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_sel_like("FBSScene", "ettings"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_sel_like("UIScene", "ttach"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("UIScenePresentationBinder"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_class("UIRootSceneWindow"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("initWithIdentifier:priority:appearanceStyle:rootWindow:"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("initWithPriority:displayConfiguration:"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("addSceneToPresentationBinder:traitsRole:presentingBlock:"); }
        if (KGRGetenv("KAGURA_DUMP")) { dump_who_has("setWindowScene:"); }
        swizzle(NSClassFromString(@"SBPresentationBinderIndirectAccessManager"), "windowSceneDidConnect:", (IMP)h_mgr_didconnect, &o_mgr_didconnect);
        swizzle(NSClassFromString(@"SBPresentationBinderIndirectAccessManager"), "currentPresentationBinderForScene:", (IMP)h_mgr_binderForScene, &o_mgr_binderForScene);
        swizzle(NSClassFromString(@"SBPresentationBinderIndirectAccess"), "_createPresentationBinderWindowSceneForScene:traitsRole:", (IMP)h_pb_create, &o_pb_create);
        swizzle(NSClassFromString(@"SBPresentationBinderIndirectAccess"), "presentationBinderWindowSceneForScene:", (IMP)h_pb_wsForScene, &o_pb_wsForScene);
        WW("[mark] A\n"); dump_class("SBUIPresentationBinderIndirectAccessHostingSceneSpecification"); WW("[mark] B\n");
        WW("[mark] C\n"); dump_who_has("windowSceneDidConnect:"); WW("[mark] D\n");
        WW("[mark] E\n"); dump_who_has("_createPresentationBinderWindowSceneForScene:traitsRole:"); WW("[mark] F\n");
        {
            WW("[mark] G\n");
            Class sc = NSClassFromString(@"SBUIPresentationBinderIndirectAccessHostingSceneSpecification");
            if (sc) {
                WW("[mark] H\n");
                id inst = [[sc alloc] init];
                WW("[mark] I\n");
                CLOG("[spec] inst=%p", inst);
                NSArray* sels = @[@"uiSceneSessionRole", @"delegateClass", @"sceneClass", @"defaultSceneClass",
                                  @"configurationName", @"allowsConfigurationByAppDelegate", @"allowsHostedSoftwareKeyboard"];
                for (NSString* k in sels) {
                    SEL sl = NSSelectorFromString(k);
                    WW("[mark] J\n");
                    if ([inst respondsToSelector:sl]) {
                        WW("[mark] K\n");
                        id v = ((id(*)(id,SEL))objc_msgSend)(inst, sl);
                        WW("[mark] L\n");
                        CLOG("[spec] %p = %p", k, v);
                    } else CLOG("[spec] %p : NO", k);
                }
            }
            Class mgr = NSClassFromString(@"SBPresentationBinderIndirectAccessManager");
            CLOG("[spec] manager=%p", mgr);
        }

        // neutralize the "I own frontboard system services" step entirely (inline patch).
        // ENTRY of -[FBWorkspaceDomain injectEndpointToFBSWorkspace] (runtime-resolved via lldb).
        // It is void, so `ret` at entry is safe; patching the tail (+120) corrupts SP/registers.
        WW("[mark] M (before FB patch)\n");
        void* fbBase = imageBaseNamed("FrontBoard.framework/FrontBoard");
        CLOG("[patch] FrontBoard base = %p", fbBase);
        WW("[mark] N\n");
        if (KGRGetenv("KAGURA_PAGEPATCH")) patchRetAt(fbBase, 0x159ac, "FBWorkspaceDomain injectEndpointToFBSWorkspace (entry)");
        WW("[mark] O\n");
        struct sigaction sa; memset(&sa,0,sizeof(sa)); sa.sa_sigaction = trap_handler; sa.sa_flags = SA_SIGINFO; sigaction(SIGTRAP, &sa, NULL);
        WW("[mark] P (before dlsym)\n");
        SBSystemAppMain_t SBSystemAppMain = (SBSystemAppMain_t)dlsym(hsb, "SBSystemAppMain");
        { char b[96]; int n2=snprintf(b,sizeof(b),"[mark] Q dlsym=%p\n",(void*)SBSystemAppMain); write(2,b,n2); }
        WW("[mark] R (before hookDomain)\n");
        hookDomainForIdentifier();
        WW("[mark] S (after hookDomain)\n");
        start_arm_loop();
        WW("[mark] before SBSystemAppMain\n");
        CLOG("[*] SBSystemAppMain=%p -> calling", SBSystemAppMain);
        for (int i = 1; i <= 10; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(i * 1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ dump_windows(); });
        }
        int r = 0;
        g_in_sb = 1;
        { char b[96]; int n=snprintf(b,sizeof(b),"[time] setup took %.2fs\n", CFAbsoluteTimeGetCurrent()-g_t0); write(2,b,n); }
        if (KGRGetenv("KAGURA_PROBESB")) sbh_jitless_hook((void*)SBSystemAppMain, (void*)sbh_probe_sbmain);
        sbh_bindfs_objc_init();
        if (KGRGetenv("KAGURA_BINDFS") && KGRGetenv("KAGURA_BINDFS_TEST")) sbh_bindfs_selftest();
        if (KGRGetenv("KAGURA_JIT26")) { sbh_jit26_test(); }
        if (KGRGetenv("KAGURA_JITTEST")) { sbh_jit_test(); }
        if (KGRGetenv("KAGURA_A1")) { sbh_a1_run(argc, argv); return 0; }
        if (KGRGetenv("KAGURA_A2")) { sbh_a2_run(); for(;;) sleep(1); }
        if (KGRGetenv("KAGURA_A3")) { sbh_a3_run(); for(;;) sleep(1); }
        if (KGRGetenv("KAGURA_BINDFS")) sbh_make_fake_tree();
        if (KGRGetenv("KAGURA_A3B")) { sbh_a3b_run(); for(;;) sleep(1); }
        WW("[mark] calling SBSystemAppMain now\n");
        r = SBSystemAppMain(argc, argv, envp);
        WW("[mark] SBSystemAppMain returned\n");
        CLOG("[*] SBSystemAppMain returned %d", r);
        return r;
    }
}
