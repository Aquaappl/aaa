// Escapist — LiveProcess.appex: one guest process.
//
// The host starts this extension with an NSExtension request carrying an XPC endpoint and a
// one-time token. NSExtensionMain runs as usual until the request arrives (the extension context
// is set up), then — instead of running an extension — the process checks in with the kernel,
// becomes the guest process it was started for (pid, credentials, descriptors, environment,
// working directory), installs the runtime and runs the program's main(). Apps get their bundle
// made the main bundle first and run their own UIApplicationMain.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include "EKGuest.h"
#include <crt_externs.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>
#include <xpc/xpc.h>
#import "utils.h"
#import "Tweaks/Tweaks.h"
#import "LCBootstrapHelpers.h"

extern int ek_log_fd;
extern void bypass_os_variant_has_internal_content(void (^block)(void));   // LiveContainer, Tweaks/Dyld.m
extern bool LCSpoofProgramSDKVersion(uint32_t sdkVersion);                  // LiveContainer, Tweaks/Dyld.m

/// The SDK a Mach-O was built with (xxxx.yy.zz nibbles, as dyld reports it), 0 if it does not say.
static uint32_t ek_image_sdk(const struct mach_header_64 *mh)
{
    const struct load_command *lc = (const void *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_BUILD_VERSION) return ((const struct build_version_command *)lc)->sdk;
        if (lc->cmd == LC_VERSION_MIN_IPHONEOS) return ((const struct version_min_command *)lc)->sdk;
    }
    return 0;
}

/// An app built against an older SDK gets the UIKit behaviour of that SDK, as it would on its own: the
/// SDK dyld reports is the extension's (iOS 27), so UIKit gave Sileo and Zebra iOS 26's tab bar, whose
/// buttons have no _badge for them to read (NSUnknownKeyException, build 66985f23a146).
static void ek_match_guest_sdk(const struct mach_header_64 *guest)
{
    uint32_t mine = ek_image_sdk((const struct mach_header_64 *)_dyld_get_image_header(0));
    uint32_t theirs = guest ? ek_image_sdk(guest) : 0;
    if (theirs == 0 || mine == 0 || theirs >= mine) return;
    if (theirs < 0xb0000) theirs = 0xb0000;   // as LiveContainer: older than iOS 11 breaks UIKit's compatibility paths
    bool ok = LCSpoofProgramSDKVersion(theirs);
    ek_log("sdk: the app was built for iOS %u.%u, reporting that instead of %u.%u%s", theirs >> 16, (theirs >> 8) & 0xff,
           mine >> 16, (mine >> 8) & 0xff, ok ? "" : " (failed)");
}
extern mach_port_t xpc_dictionary_copy_mach_send(xpc_object_t dict, const char *key);
extern int64_t sandbox_extension_consume(const char *token);

@interface NSXPCListenerEndpoint (EKPrivate)
- (xpc_endpoint_t)_endpoint;
@end

// ---- the extension's request ----

@interface LiveProcessHandler : NSObject <NSExtensionRequestHandling>
@end

static NSDictionary *gUserInfo;
static char **gApple;

@implementation LiveProcessHandler
- (void)beginRequestWithExtensionContext:(NSExtensionContext *)context
{
    gUserInfo = [context.inputItems.firstObject userInfo];
    CFRunLoopStop(CFRunLoopGetMain());
}
@end

// ---- LiveContainer glue: the vendored hooks ask these ----

static NSUserDefaults *gHostDefaults;
static NSBundle *gHostBundle;
static NSString *gGuestBundleID;

@implementation NSUserDefaults (LiveContainer)
+ (instancetype)lcUserDefaults { return gHostDefaults; }
+ (instancetype)lcSharedDefaults { return gHostDefaults; }
+ (NSString *)lcAppGroupPath { return nil; }
+ (NSString *)lcAppUrlScheme { return @"escapist"; }
+ (NSBundle *)lcMainBundle { return gHostBundle; }
+ (NSDictionary *)guestAppInfo { return @{}; }
+ (NSDictionary *)guestContainerInfo { return @{}; }
+ (bool)isLiveProcess { return true; }
+ (bool)isSharedApp { return false; }
+ (NSString *)lcGuestAppId { return gGuestBundleID; }
+ (bool)isSideStore { return false; }
+ (bool)sideStoreExist { return false; }
+ (NSString *)lcLaunchURL { return nil; }
@end

@interface LCSharedUtils : NSObject
@end
@implementation LCSharedUtils
+ (NSString *)appGroupID { return nil; }
+ (NSString *)teamIdentifier { return nil; }
+ (NSString *)certificatePassword { return @""; }
@end

// ---- early descriptor hygiene ----
// Frameworks open descriptors while the extension starts (dispatch's kqueue and others). A guest
// expects its own descriptors at the numbers its parent gave them, so low numbers are held with
// placeholders until the guest's table is installed; frameworks get high numbers meanwhile.

#define EK_RESERVED_FDS 64
static bool gPlaceholder[EK_RESERVED_FDS];

static void ek_reserve_fds(void)
{
    int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nul < 0) return;
    for (int fd = 3; fd < EK_RESERVED_FDS; fd++) {
        if (fcntl(fd, F_GETFD) >= 0) continue;   // already open: not ours to take
        if (dup2(nul, fd) == fd) { fcntl(fd, F_SETFD, FD_CLOEXEC); gPlaceholder[fd] = true; }
    }
    if (nul < EK_RESERVED_FDS && !gPlaceholder[nul]) close(nul);
    else if (nul >= EK_RESERVED_FDS) close(nul);
}

static void ek_release_placeholders(const bool *used)
{
    for (int fd = 3; fd < EK_RESERVED_FDS; fd++) {
        if (gPlaceholder[fd] && !used[fd]) close(fd);
        gPlaceholder[fd] = false;
    }
}

// ---- dlsym: RTLD_MAIN_ONLY means the guest, and lookups see the runtime's replacements ----

static void *gGuestHandle;
static const struct mach_header_64 *gGuestHeader;

static void *ek_dlsym(void *handle, const char *symbol)
{
    if (ek_libroot_is_handle(handle)) return ek_libroot_sym(symbol);
    if (handle == RTLD_NEXT || handle == RTLD_SELF) {
        __attribute__((musttail)) return dlsym(handle, symbol);
    }
    if (handle == RTLD_MAIN_ONLY) {
        if (symbol && strcmp(symbol, "_mh_execute_header") == 0 && gGuestHeader) return (void *)gGuestHeader;
        if (gGuestHandle) handle = gGuestHandle;
    }
    return ek_rebind_map(dlsym(handle, symbol));
}

// ---- check-in ----

// what the sandbox allowed, reported in guest.log (the log only opens after the check-in)
static int gSandboxTokens, gSandboxFailed, gSandboxErrno;
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);

static void ek_log_sandbox(const char *exe)
{
    int sandboxed = sandbox_check(getpid(), NULL, 0);
    int mapExec = exe ? sandbox_check(getpid(), "file-map-executable", 1 /* SANDBOX_FILTER_PATH */, exe) : -1;
    ek_log("sandbox: %s; %d extension(s), %d not consumed%s%s; file-map-executable of the program: %s",
           sandboxed ? "sandboxed" : "not sandboxed", gSandboxTokens, gSandboxFailed,
           gSandboxFailed ? " — " : "", gSandboxFailed ? strerror(gSandboxErrno) : "",
           mapExec == 0 ? "allowed" : mapExec > 0 ? "denied" : "unknown");
}

static void ek_fatal(const char *what) __attribute__((noreturn));
static void ek_fatal(const char *what)
{
    ek_log("fatal: %s", what);
    dprintf(2, "escapist: %s\n", what);
    _exit(126);
}

static bool gCheckInTimeout;
static NSDictionary *ek_check_in(void)
{
    NSXPCListenerEndpoint *ep = gUserInfo[@EK_USERINFO_ENDPOINT];
    NSString *token = gUserInfo[@EK_USERINFO_TOKEN];
    if (![ep isKindOfClass:NSXPCListenerEndpoint.class] || token.length == 0) ek_fatal("started without a kernel request");
    xpc_connection_t c = xpc_connection_create_from_endpoint([ep _endpoint]);
    dispatch_semaphore_t invalidated = dispatch_semaphore_create(0);
    xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
        if (e == XPC_ERROR_CONNECTION_INVALID) dispatch_semaphore_signal(invalidated);
    });
    xpc_connection_resume(c);
    xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(msg, EK_XPC_KEY_OP, EK_XPC_OP_CHECKIN);
    xpc_dictionary_set_string(msg, EK_XPC_KEY_TOKEN, token.UTF8String);
    xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, msg);
    if (xpc_get_type(reply) != XPC_TYPE_DICTIONARY) ek_fatal("the kernel did not answer the check-in");
    const char *err = xpc_dictionary_get_string(reply, EK_XPC_KEY_ERROR);
    if (err) ek_fatal(err);

    // sandbox extensions for Escapist's folders (the jbroot, rootfs, logs)
    xpc_object_t tokens = xpc_dictionary_get_value(reply, EK_XPC_KEY_SANDBOX);
    if (tokens && xpc_get_type(tokens) == XPC_TYPE_ARRAY) {
        for (size_t i = 0; i < xpc_array_get_count(tokens); i++) {
            const char *t = xpc_array_get_string(tokens, i);
            if (t == NULL) continue;
            int64_t h = sandbox_extension_consume(t);
            gSandboxTokens++;
            if (h < 0) { gSandboxFailed++; gSandboxErrno = errno; }
        }
    }
    size_t len = 0;
    const void *bytes = xpc_dictionary_get_data(reply, EK_XPC_KEY_INFO, &len);
    NSDictionary *info = bytes ? [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:bytes length:len] options:0 format:NULL error:nil] : nil;
    if (![info isKindOfClass:NSDictionary.class]) ek_fatal("the kernel sent no spawn information");

    ek_proc.kport = xpc_dictionary_copy_mach_send(reply, EK_XPC_KEY_PORT);

    // descriptors, at the numbers the parent gave them
    bool used[EK_RESERVED_FDS] = { false };
    xpc_object_t fds = xpc_dictionary_get_value(reply, EK_XPC_KEY_FDS);
    NSArray *targets = info[@EK_INFO_FD_TARGETS];
    bool have[3] = { false, false, false };
    if (fds && xpc_get_type(fds) == XPC_TYPE_ARRAY) {
        for (size_t i = 0; i < xpc_array_get_count(fds) && i < targets.count; i++) {
            int target = [targets[i] intValue];
            int fd = xpc_fd_dup(xpc_array_get_value(fds, i));
            if (fd < 0 || target < 0) continue;
            if (fd != target) {
                dup2(fd, target);
                close(fd);
            }
            fcntl(target, F_SETFD, 0);
            if (target < EK_RESERVED_FDS) used[target] = true;
            if (target < 3) have[target] = true;
        }
    }
    for (int t = 0; t < 3; t++) {
        if (have[t]) continue;
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0 && nul != t) { dup2(nul, t); close(nul); }
    }
    // The connection is only for check-in. Avoid asynchronous teardown on a workqueue
    // during the first simulated fork, where memory rolls back but Mach rights do not.
    xpc_connection_cancel(c);
    gCheckInTimeout = dispatch_semaphore_wait(invalidated, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) != 0;
    ek_release_placeholders(used);
    return info;
}

static void ek_setup_identity(NSDictionary *info)
{
    ek_proc.basePid = [info[@EK_INFO_PID] intValue];
    ek_proc.realPid = getpid();
    ek_id.pid = ek_proc.basePid;
    ek_id.ppid = [info[@EK_INFO_PPID] intValue];
    ek_id.pgid = [info[@EK_INFO_PGID] intValue];
    ek_id.sid = [info[@EK_INFO_SID] intValue];
    ek_id.uid = [info[@EK_INFO_UID] unsignedIntValue];
    ek_id.euid = [info[@EK_INFO_EUID] unsignedIntValue];
    ek_id.suid = [info[@EK_INFO_SUID] unsignedIntValue];
    ek_id.gid = [info[@EK_INFO_GID] unsignedIntValue];
    ek_id.egid = [info[@EK_INFO_EGID] unsignedIntValue];
    ek_id.sgid = [info[@EK_INFO_SGID] unsignedIntValue];
    ek_id.umask = (mode_t)[info[@EK_INFO_UMASK] unsignedIntValue];
    strlcpy(ek_proc.path, [info[@EK_INFO_PATH] fileSystemRepresentation] ?: "", sizeof(ek_proc.path));
    NSString *jb = info[@EK_INFO_JBROOT];
    if (jb.length) {
        strlcpy(ek_proc.jbroot, jb.fileSystemRepresentation, sizeof(ek_proc.jbroot));
        ek_proc.jbrootLen = strlen(ek_proc.jbroot);
    }
    NSString *rootfs = info[@EK_INFO_ROOTFS];
    if (rootfs.length) {
        strlcpy(ek_proc.rootfs, rootfs.fileSystemRepresentation, sizeof(ek_proc.rootfs));
        ek_proc.rootfsLen = strlen(ek_proc.rootfs);
    }
    strlcpy(ek_proc.logdir, [info[@EK_INFO_LOGDIR] fileSystemRepresentation] ?: "", sizeof(ek_proc.logdir));
    ek_proc.isApp = [info[@EK_INFO_KIND] isEqual:@"app"];
    ek_proc.tweaks = [info[@EK_INFO_TWEAKS] boolValue];
    if (info[@EK_INFO_BUNDLE_ID]) strlcpy(ek_proc.bundleID, [info[@EK_INFO_BUNDLE_ID] UTF8String], sizeof(ek_proc.bundleID));
    if (info[@EK_INFO_BUNDLE_PATH]) strlcpy(ek_proc.bundlePath, [info[@EK_INFO_BUNDLE_PATH] fileSystemRepresentation], sizeof(ek_proc.bundlePath));
    if (info[@EK_INFO_HOME]) strlcpy(ek_proc.home, [info[@EK_INFO_HOME] fileSystemRepresentation], sizeof(ek_proc.home));

    if (ek_proc.logdir[0]) {
        char log[PATH_MAX];
        snprintf(log, sizeof(log), "%s/guest.log", ek_proc.logdir);
        ek_log_fd = open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (ek_log_fd >= 0 && ek_log_fd < EK_RESERVED_FDS) {
            int high = fcntl(ek_log_fd, F_DUPFD_CLOEXEC, 200);
            if (high >= 0) { close(ek_log_fd); ek_log_fd = high; }
        }
    }
}

// The guest's environment replaces the extension's; a few variables frameworks rely on stay.
static char **ek_build_environ(NSArray<NSString *> *env, bool isApp)
{
    NSMutableArray *list = [NSMutableArray array];
    NSMutableSet *keys = [NSMutableSet set];
    for (NSString *e in env) {
        if (![e isKindOfClass:NSString.class]) continue;
        NSRange eq = [e rangeOfString:@"="];
        if (eq.location == NSNotFound) continue;
        [keys addObject:[e substringToIndex:eq.location]];
        [list addObject:e];
    }
    const char *keep[] = { "CFFIXED_USER_HOME", "__CF_USER_TEXT_ENCODING", "XPC_SERVICE_NAME", "XPC_FLAGS" };
    for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
        NSString *k = @(keep[i]);
        if ([keys containsObject:k]) continue;
        const char *v = getenv(keep[i]);
        if (v == NULL) continue;
        [list addObject:[NSString stringWithFormat:@"%@=%s", k, v]];
    }
    // LiveContainer code reads these
    [list addObject:[NSString stringWithFormat:@"LP_HOME_PATH=%s", getenv("HOME") ?: ""]];
    char **out = calloc(list.count + 1, sizeof(char *));
    for (NSUInteger i = 0; i < list.count; i++) out[i] = strdup([list[i] UTF8String]);
    return out;
}

// ---- the program ----

static const struct mach_header_64 *ek_find_image(const char *path, uint32_t from)
{
    char want[PATH_MAX];
    if (realpath(path, want) == NULL) strlcpy(want, path, sizeof(want));
    for (uint32_t i = from; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        char real[PATH_MAX];
        if (name && (strcmp(name, want) == 0 || (realpath(name, real) && strcmp(real, want) == 0)))
            return (const struct mach_header_64 *)_dyld_get_image_header(i);
    }
    return NULL;
}

typedef int (*ek_main_t)(int, char **, char **, char **);

static ek_main_t ek_entry_point(const struct mach_header_64 *mh)
{
    const struct load_command *lc = (const void *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_MAIN) return (ek_main_t)((const uint8_t *)mh + ((const struct entry_point_command *)lc)->entryoff);
    }
    return NULL;
}

extern void ek_main_returned(int status) __attribute__((noreturn));

/// One line on how much address space an app can reserve, and whether the extension has the
/// entitlement that raises it. Chrome's PartitionAlloc reserves its pools at start and stops
/// (SIGTRAP) when it cannot; this says which of the two is short.
static void ek_log_address_space(void)
{
    size_t best = 0;
    for (size_t gib = 64; gib >= 1; gib /= 2) {
        void *p = mmap(NULL, gib << 30, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p != MAP_FAILED) { munmap(p, gib << 30); best = gib; break; }
    }
    BOOL ent = NO;
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *(*create)(CFAllocatorRef) = sec ? dlsym(sec, "SecTaskCreateFromSelf") : NULL;
    CFTypeRef (*copy)(void *, CFStringRef, CFErrorRef *) = sec ? dlsym(sec, "SecTaskCopyValueForEntitlement") : NULL;
    if (create && copy) {
        void *task = create(NULL);
        CFTypeRef v = task ? copy(task, CFSTR("com.apple.developer.kernel.extended-virtual-addressing"), NULL) : NULL;
        ent = v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue(v);
        if (v) CFRelease(v);
        if (task) CFRelease(task);
    }
    ek_log("address space: largest reservation %zu GiB; extended-virtual-addressing %s", best, ent ? "granted" : "not granted (the certificate or SideStore left it out)");
}

// Where a launch spends its time, in the start line (a short command costs about 0.15 s; patch.sh
// runs a couple of hundred): ms since the process began, at each step.
static double gTimeRequest, gTimeCheckIn, gTimeHooks, gTimeLoaded, gTimeTweaks;
static double ek_ms_since_start(void)
{
    static double start;
    if (start == 0) {
        struct kinfo_proc kp;
        size_t len = sizeof(kp);
        int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
        if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0 && len > 0)
            start = kp.kp_proc.p_starttime.tv_sec * 1000.0 + kp.kp_proc.p_starttime.tv_usec / 1000.0;
        if (start == 0) return 0;
    }
    return clock_gettime_nsec_np(CLOCK_REALTIME) / 1e6 - start;
}

static int ek_guest_main(void)
{
    CFRunLoopRun();   // until LiveProcessHandler has the request
    gTimeRequest = ek_ms_since_start();
    gHostDefaults = NSUserDefaults.standardUserDefaults;
    gHostBundle = NSBundle.mainBundle;

    NSDictionary *info = ek_check_in();
    gTimeCheckIn = ek_ms_since_start();
    ek_setup_identity(info);
    if (gCheckInTimeout) ek_log("check-in: XPC invalidation still pending after 1s");
    // before the guest's environment replaces HOME: the extension's own container is the only
    // place iOS lets it map code from (see EKDyldMap.c)
    ek_dyld_map_install(NSHomeDirectory().fileSystemRepresentation);
    ek_dyld_prune_clones([info[@EK_INFO_BOOT] doubleValue]);

    NSArray<NSString *> *argvList = info[@EK_INFO_ARGV];
    if (argvList.count == 0) argvList = @[ @(ek_proc.path) ];
    int argc = (int)argvList.count;
    char **argv = calloc((size_t)argc + 1, sizeof(char *));
    for (int i = 0; i < argc; i++) argv[i] = strdup([argvList[i] UTF8String] ?: "");
    *_NSGetArgc() = argc;
    *_NSGetArgv() = argv;
    // Foundation took the extension's own arguments when it started (NSExtensionMain uses it), so
    // -[NSProcessInfo arguments] gave programs that read their command line there (plutil: "No file
    // names specified", exit 1, which broke roothide's Patcher) nothing. LiveContainer does the same.
    if ([NSProcessInfo.processInfo respondsToSelector:@selector(setArguments:)])
        [NSProcessInfo.processInfo performSelector:@selector(setArguments:) withObject:argvList];
    // iOS 27's Foundation can keep answering the extension's arguments after setArguments: (plutil
    // still said "No file names specified"): then -arguments of the real process-info class answers ours.
    if (![NSProcessInfo.processInfo.arguments isEqualToArray:argvList]) {
        NSArray *mine = [argvList copy];
        Class cls = object_getClass(NSProcessInfo.processInfo);
        IMP imp = imp_implementationWithBlock(^NSArray *(id me) { return mine; });
        Method m = class_getInstanceMethod(cls, @selector(arguments));
        if (m && !class_addMethod(cls, @selector(arguments), imp, method_getTypeEncoding(m)))
            method_setImplementation(class_getInstanceMethod(cls, @selector(arguments)), imp);
        if (![NSProcessInfo.processInfo.arguments isEqualToArray:argvList])
            ek_log("arguments: -[%s arguments] still is not the guest's argv (%s)", class_getName(cls),
                   [[NSProcessInfo.processInfo.arguments componentsJoinedByString:@" "] UTF8String]);
    }
    // NSUserDefaults' argument domain ("-key value" on the command line) was also built from the
    // extension's arguments: plutil reads -convert's value there ("You must supply an argument to -").
    // Build it from the guest's argv the way Foundation does (a value that parses as a plist is that plist).
    {
        NSMutableDictionary *argDomain = [NSMutableDictionary dictionary];
        for (NSUInteger i = 1; i + 1 < argvList.count; i++) {
            NSString *a = argvList[i];
            if (a.length < 2 || [a characterAtIndex:0] != '-') continue;
            NSString *v = argvList[i + 1];
            id value = v;
            NSData *d = [v dataUsingEncoding:NSUTF8StringEncoding];
            id parsed = d ? [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:nil] : nil;
            if (parsed && ![parsed isKindOfClass:[NSString class]]) value = parsed;
            argDomain[[a substringFromIndex:1]] = value;
            i++;
        }
        if (argDomain.count) {
            NSUserDefaults *ud = NSUserDefaults.standardUserDefaults;
            [ud setVolatileDomain:argDomain forName:NSArgumentDomain];
            NSString *k = argDomain.allKeys.firstObject;
            if (![[ud objectForKey:k] isEqual:argDomain[k]]) {
                [ud registerDefaults:argDomain];
                if (![[ud objectForKey:k] isEqual:argDomain[k]])
                    ek_log("arguments: NSUserDefaults still does not see -%s", k.UTF8String);
            }
        }
    }
    char **env = ek_build_environ(info[@EK_INFO_ENV], ek_proc.isApp);
    *_NSGetEnviron() = env;
    const char *slash = strrchr(argv[0], '/');
    setprogname(slash ? slash + 1 : argv[0]);
    umask(ek_id.umask);
    NSString *cwd = info[@EK_INFO_CWD];
    if (cwd.length && chdir(cwd.fileSystemRepresentation) != 0) chdir(ek_proc.jbrootLen ? ek_proc.jbroot : "/");
    signal(SIGPIPE, SIG_DFL);

    // the runtime
    ek_proc.deckWorker = argc == 5 && !strcmp(argv[1], "--deck-samples") &&
                         !strcmp(strrchr(ek_proc.path, '/') ? strrchr(ek_proc.path, '/') + 1 : ek_proc.path, "EscapistWidgetHost");
    ek_crash_install();
    ek_proc_install();
    ek_fork_install();
    ek_spawn_install();
    ek_files_install();
    ek_services_install();
    ek_task_install();
    ek_rebind((void *)dlsym, (void *)ek_dlsym);
    if (ek_proc.isApp) ek_app_install();
    if (ek_proc.isApp) ek_log_address_space();
    ek_rebind_commit();
    gTimeHooks = ek_ms_since_start();
    ek_rootless_install();
    ek_tweaks_prepare();

    // the program
    NSBundle *bundle = nil;
    if (ek_proc.isApp && ek_proc.bundlePath[0]) {
        bundle = [NSBundle bundleWithPath:@(ek_proc.bundlePath)];
        gGuestBundleID = bundle.bundleIdentifier ?: @(ek_proc.bundleID);
        if (ek_proc.home[0]) {
            setenv("HOME", ek_proc.home, 1);
            setenv("CFFIXED_USER_HOME", ek_proc.home, 1);
        }
        overwriteMainNSBundle(bundle);
        overwriteMainCFBundle();
        // tweaks' settings: written by their settings app, read by SpringBoard (EKRootless / §4.3)
        char shared[PATH_MAX];
        snprintf(shared, sizeof(shared), "%s/var/mobile", ek_proc.rootfs);
        lcSharedPreferencesHome = @(shared);
        [NSFileManager.defaultManager createDirectoryAtPath:[lcSharedPreferencesHome stringByAppendingPathComponent:@"Library/Preferences"]
                                withIntermediateDirectories:YES attributes:nil error:nil];
        NUDGuestHooksInit();
    }
    const char *exe = strdup(ek_proc.path);
    *_CFGetProcessPath() = exe;
    overwriteExecPath(exe);

    appMainImageIndex = _dyld_image_count();
    __block void *handle = NULL;
    void (^load)(void) = ^{ handle = dlopen_nolock(exe, RTLD_LAZY | RTLD_GLOBAL | RTLD_FIRST); };
    if (strcmp(ek_proc.bundleID, "com.apple.springboard") == 0) {
        // SpringBoard links SpringBoardHome, which brings in SpringBoardUI: its +load aborts unless the
        // process is the system's SpringBoard or an internal/test build. Load it as a test build would
        // (LiveContainer's bypass), so the framework is there before tweaks for SpringBoard load.
        void (^plain)(void) = load;
        load = ^{ bypass_os_variant_has_internal_content(plain); };
    }
    if ([info[@EK_INFO_LINKEDIT] boolValue]) {
        if (@available(iOS 27.0, *)) bypass_linkedit_checks(load);
        else load();
    } else {
        load();
    }
    if (handle == NULL) {
        const char *e = dlerror();
        char msg[PATH_MAX + 512];
        snprintf(msg, sizeof(msg), "cannot load %s: %s", exe, e ? e : "unknown error");
        ek_log_sandbox(exe);
        int failed = 0, mapped = ek_dyld_map_stats(&failed);
        ek_log("dyld: %d segment(s) mapped from clones, %d failure(s)", mapped, failed);
        ek_fatal(msg);
    }
    gTimeLoaded = ek_ms_since_start();
    gGuestHandle = handle;
    appExecutableHandle = handle;
    gGuestHeader = ek_find_image(exe, appMainImageIndex);
    if (gGuestHeader == NULL) gGuestHeader = ek_find_image(exe, 0);
    ek_main_t entry = gGuestHeader ? ek_entry_point(gGuestHeader) : NULL;
    if (entry == NULL) ek_fatal("the program has no main entry point");
    if (ek_proc.isApp) ek_match_guest_sdk(gGuestHeader);

    if (bundle) {
        [NSUserDefaults performSelector:@selector(initialize)];
        [bundle loadAndReturnError:nil];
    }
    ek_tweaks_load((__bridge CFArrayRef)info[@"excludedTweaks"]);
    gTimeTweaks = ek_ms_since_start();

    char *apple[] = { NULL, NULL };
    char ep[PATH_MAX + 32];
    snprintf(ep, sizeof(ep), "executable_path=%s", exe);
    apple[0] = ep;
    if (ek_proc.isApp || !ek_log_quiet()) {
        const char *inj = ek_tweaks_injector ? strrchr(ek_tweaks_injector, '/') : NULL;
        int mapFailed = 0, mapped = ek_dyld_map_stats(&mapFailed);
        ek_log("start: %s (pid %d, real %d, uid %d/%d%s%s; ms: request %.0f, check-in %.0f, hooks %.0f, loaded %.0f, tweaks %.0f, main %.0f; "
               "%u images, %d segments from clones)", argv[0], ek_id.pid,
               getpid(), ek_id.uid, ek_id.euid, inj ? ", tweaks " : "", inj ? inj + 1 : "",
               gTimeRequest, gTimeCheckIn, gTimeHooks, gTimeLoaded, gTimeTweaks, ek_ms_since_start(), _dyld_image_count(), mapped);
    }
    int ret = entry(argc, argv, *_NSGetEnviron(), apple);
    ek_main_returned(ret);
}

// NSExtensionMain loads UIKit and calls UIApplicationMain: the dlopen of UIKit is answered with the
// main executable so that this file's UIApplicationMain is the one called.
static void *(*orig_dyld_dlopen)(void *, const char *, int);
static void *hook_dyld_dlopen(void *dyldApi, const char *path, int mode)
{
    const char *uikit = "/System/Library/Frameworks/UIKit.framework/UIKit";
    if (path && strncmp(path, uikit, strlen(uikit)) == 0) {
        performHookDyldApi("dlopen", 2, (void **)&orig_dyld_dlopen, orig_dyld_dlopen);
        return RTLD_MAIN_ONLY;
    }
    __attribute__((musttail)) return orig_dyld_dlopen(dyldApi, path, mode);
}

__attribute__((visibility("default")))
int UIApplicationMain(int argc, char *argv[], NSString *principal, NSString *delegate)
{
    (void)argc; (void)argv; (void)principal; (void)delegate;
    return ek_guest_main();
}

static void ek_nothing(void) {}

int NSExtensionMain(int argc, char *argv[], char *envp[], char *apple[])
{
    ek_reserve_fds();
    gApple = apple;
    (void)envp;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundeclared-selector"
    Method m = class_getInstanceMethod(NSClassFromString(@"NSXPCDecoder"), @selector(_validateAllowedClass:forKey:allowingInvocations:));
    if (m) method_setImplementation(m, (IMP)ek_nothing);
#pragma clang diagnostic pop
    performHookDyldApi("dlopen", 2, (void **)&orig_dyld_dlopen, hook_dyld_dlopen);
    int (*orig)(int, char **) = dlsym(RTLD_NEXT, "NSExtensionMain");
    return orig(argc, argv);
}
