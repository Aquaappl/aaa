// Escapist — Mach services and peer identity for guests.
//
// Services: a guest that listens on a name registers an anonymous listener's port with the
// kernel's launchd; a guest that connects to a name asks the kernel first and falls back to iOS's
// own launchd (system services). This covers the XPC C API, NSXPCConnection / NSXPCListener and
// bootstrap_look_up / bootstrap_check_in.
//
// Identity: a daemon that checks who is calling (Irisin's irisind does: the audit token's pid and
// euid, the caller's entitlements and its executable) must see the kernel's view: virtual pids,
// the credentials the caller runs with, and the entitlements its program was built with (kept by
// the signer before it re-signed the file).
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "EKGuest.h"
#include <dlfcn.h>
#include <pthread.h>
#include <mach/mach.h>
#include <xpc/xpc.h>

// <servers/bootstrap.h> is not in the iOS SDK
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *sp);
extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *name, mach_port_t *sp);
extern kern_return_t bootstrap_register(mach_port_t bp, const char *name, mach_port_t sp);
extern mach_port_t xpc_endpoint_copy_listener_port_4sim(xpc_endpoint_t endpoint);
extern xpc_endpoint_t xpc_endpoint_create_mach_port_4sim(mach_port_t port);
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);
extern xpc_object_t xpc_copy_entitlement_for_token(const char *key, audit_token_t *token);
extern xpc_object_t xpc_connection_copy_entitlement_value(xpc_connection_t connection, const char *entitlement);

@interface NSXPCListenerEndpoint (EKPrivate)
- (xpc_endpoint_t)_endpoint;
- (void)_setEndpoint:(xpc_endpoint_t)endpoint;
@end

// xpc_connection_create_mach_service and the peer getters exist on iOS but the SDK marks them
// unavailable: reached through pointers.
// These stand in for functions that return a +1 object (XPC_RETURNS_RETAINED). Under ARC a plain
// function returns +0, so callers released the connection once too often and Fila crashed retaining
// a freed one (build 666dcb31ea41).
static xpc_connection_t (*pCreateMachService)(const char *, dispatch_queue_t, uint64_t) __attribute__((ns_returns_retained));
static pid_t (*pGetPid)(xpc_connection_t);
static uid_t (*pGetEuid)(xpc_connection_t);
static gid_t (*pGetEgid)(xpc_connection_t);

// ---- the kernel's launchd ----

static int ek_svc_register(const char *name, mach_port_t sendRight)
{
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "name", name);
    int err = ek_call(EK_OP_SVC_REGISTER, d, NULL, &sendRight, 1, MACH_MSG_TYPE_MOVE_SEND, NULL, NULL);
    CFRelease(d);
    if (err) ek_log("cannot register %s: %d", name, err);
    else ek_log("listening on %s", name);
    return err;
}

/// A send right for a service the kernel knows, or MACH_PORT_NULL.
static mach_port_t ek_svc_lookup(const char *name)
{
    // Deck math has no service dependencies. Never resolve an external name.
    if (ek_proc.deckWorker) return MACH_PORT_NULL;
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "name", name);
    mach_port_t *ports = NULL;
    uint32_t n = 0;
    int err = ek_call(EK_OP_SVC_LOOKUP, d, NULL, NULL, 0, 0, &ports, &n);
    CFRelease(d);
    mach_port_t p = MACH_PORT_NULL;
    if (err == 0 && n > 0) {
        p = ports[0];
        for (uint32_t i = 1; i < n; i++) mach_port_deallocate(mach_task_self(), ports[i]);
        vm_deallocate(mach_task_self(), (vm_address_t)ports, n * sizeof(mach_port_t));
    } else if (ports) {
        ek_free_ports(ports, n, true);
    }
    if (err) {
        // once per name: an unknown service (ESRCH) goes on to iOS's own launchd, which matters when an
        // app waits on a helper that never answers (Fila, build 03008187960e)
        static uint64_t seen[64];
        static int nseen;
        uint64_t h = 1469598103934665603ULL;
        for (const char *c = name; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ULL;
        bool logged = false;
        for (int i = 0; i < nseen; i++) if (seen[i] == h) logged = true;
        if (!logged) {
            if (nseen < 64) seen[nseen++] = h;
            ek_log("lookup %s: %s", name, err == ESRCH ? "not ours, asking iOS" : strerror(err));
        }
    }
    return p;
}

/// Services of iOS's own SpringBoard and chronod are never asked from Escapist's SpringBoard: it is
/// the home screen here, and asking iOS's would read or change iOS's own home screen (its icon style
/// through the Customize picker, its widgets). Such a lookup fails as for a service that does not exist.
static bool ek_svc_kept_from_ios(const char *name)
{
    if (ek_proc.deckWorker) return true;
    if (name == NULL || strcmp(ek_proc.bundleID, EK_SPRINGBOARD_ID) != 0) return false;
    bool kept = strncmp(name, "com.apple.springboard", 21) == 0 || strncmp(name, "com.apple.chrono", 16) == 0;
    if (kept) {
        static uint64_t seen[32];
        static int nseen;
        uint64_t h = 1469598103934665603ULL;
        for (const char *c = name; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ULL;
        bool logged = false;
        for (int i = 0; i < nseen; i++) if (seen[i] == h) logged = true;
        if (!logged && nseen < 32) { seen[nseen++] = h; ek_log("lookup %s: iOS's own, not asked", name); }
    }
    return kept;
}

#define EK_NO_SUCH_SERVICE "org.aquaappl.escapist.no-such-service"

static __attribute__((ns_returns_retained)) xpc_connection_t ek_xpc_create_mach_service(const char *name, dispatch_queue_t q, uint64_t flags)
{
    if (name == NULL) return pCreateMachService(name, q, flags);
    if (ek_proc.deckWorker && (flags & XPC_CONNECTION_MACH_SERVICE_LISTENER))
        return xpc_connection_create(NULL, q);
    if (flags & XPC_CONNECTION_MACH_SERVICE_LISTENER) {
        xpc_connection_t listener = xpc_connection_create(NULL, q);
        xpc_endpoint_t ep = xpc_endpoint_create(listener);
        mach_port_t port = ep ? xpc_endpoint_copy_listener_port_4sim(ep) : MACH_PORT_NULL;
        if (MACH_PORT_VALID(port) && ek_svc_register(name, port) == 0) return listener;
        ek_log("%s: falling back to iOS's launchd", name);
        return pCreateMachService(name, q, flags);
    }
    mach_port_t port = ek_svc_lookup(name);
    if (MACH_PORT_VALID(port)) {
        xpc_endpoint_t ep = xpc_endpoint_create_mach_port_4sim(port);
        xpc_connection_t c = ep ? xpc_connection_create_from_endpoint(ep) : NULL;
        if (c) {
            if (q) xpc_connection_set_target_queue(c, q);
            return c;
        }
    }
    if (!(flags & XPC_CONNECTION_MACH_SERVICE_LISTENER) && ek_svc_kept_from_ios(name)) return pCreateMachService(EK_NO_SUCH_SERVICE, q, flags);
    return pCreateMachService(name, q, flags);
}

static kern_return_t ek_bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *sp)
{
    mach_port_t p = ek_svc_lookup(name);
    if (MACH_PORT_VALID(p)) { *sp = p; return KERN_SUCCESS; }
    if (ek_svc_kept_from_ios(name)) return 1102;   // BOOTSTRAP_UNKNOWN_SERVICE
    return bootstrap_look_up(bp, name, sp);
}

static kern_return_t ek_bootstrap_check_in(mach_port_t bp, const char *name, mach_port_t *sp)
{
    if (ek_proc.deckWorker) return 1102;
    mach_port_t recv = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &recv) != KERN_SUCCESS) return bootstrap_check_in(bp, name, sp);
    mach_port_insert_right(mach_task_self(), recv, recv, MACH_MSG_TYPE_MAKE_SEND);
    if (ek_svc_register(name, recv) != 0) {
        mach_port_mod_refs(mach_task_self(), recv, MACH_PORT_RIGHT_RECEIVE, -1);
        return bootstrap_check_in(bp, name, sp);
    }
    *sp = recv;
    return KERN_SUCCESS;
}

static kern_return_t ek_bootstrap_register(mach_port_t bp, const char *name, mach_port_t sp)
{
    if (ek_proc.deckWorker) return 1102;
    mach_port_mod_refs(mach_task_self(), sp, MACH_PORT_RIGHT_SEND, 1);
    if (ek_svc_register(name, sp) == 0) return KERN_SUCCESS;
    return bootstrap_register(bp, name, sp);
}

@implementation NSXPCListener (EKServices)
- (instancetype)ek_initWithMachServiceName:(NSString *)name
{
    NSXPCListener *anon = [NSXPCListener anonymousListener];
    if (ek_proc.deckWorker) return anon;
    xpc_endpoint_t ep = [anon.endpoint _endpoint];
    mach_port_t port = ep ? xpc_endpoint_copy_listener_port_4sim(ep) : MACH_PORT_NULL;
    if (MACH_PORT_VALID(port) && ek_svc_register(name.UTF8String, port) == 0) return anon;
    return [self ek_initWithMachServiceName:name];
}
@end

@implementation NSXPCConnection (EKServices)
- (instancetype)ek_initWithMachServiceName:(NSString *)name options:(NSXPCConnectionOptions)options
{
    if (!(options & NSXPCConnectionPrivileged)) {
        mach_port_t port = ek_svc_lookup(name.UTF8String);
        if (MACH_PORT_VALID(port)) {
            xpc_endpoint_t ep = xpc_endpoint_create_mach_port_4sim(port);
            if (ep) {
                NSXPCListenerEndpoint *e = [NSXPCListenerEndpoint new];
                [e _setEndpoint:ep];
                return [self initWithListenerEndpoint:e];
            }
        }
    }
    if (ek_svc_kept_from_ios(name.UTF8String)) return [self ek_initWithMachServiceName:@EK_NO_SUCH_SERVICE options:options];
    return [self ek_initWithMachServiceName:name options:options];
}
@end

// ---- identity ----

void ek_log_once(const char *what, const char *detail)
{
    static char seen[96][160];
    static int n;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    char key[160];
    snprintf(key, sizeof(key), "%s %s", what, detail ? detail : "");
    pthread_mutex_lock(&lock);
    for (int i = 0; i < n; i++) if (strcmp(seen[i], key) == 0) { pthread_mutex_unlock(&lock); return; }
    if (n < 96) strlcpy(seen[n++], key, sizeof(seen[0]));
    pthread_mutex_unlock(&lock);
    ek_log("identity: %s %s", what, detail ? detail : "");
}


static void ek_token_virtualize(audit_token_t *t)
{
    pid_t real = (pid_t)t->val[5];
    pid_t vpid = 0;
    uid_t euid = 0, ruid = 0;
    gid_t egid = 0, rgid = 0;
    if (real == getpid()) {
        t->val[1] = ek_id.euid; t->val[2] = ek_id.egid; t->val[3] = ek_id.uid; t->val[4] = ek_id.gid; t->val[5] = (unsigned)ek_id.pid;
        return;
    }
    if (!ek_proc_from_real(real, &vpid, &euid, &egid, &ruid, &rgid)) return;   // not a guest: as it is
    t->val[1] = euid; t->val[2] = egid; t->val[3] = ruid; t->val[4] = rgid; t->val[5] = (unsigned)vpid;
}

static void ek_xpc_get_audit_token(xpc_connection_t c, audit_token_t *t)
{
    xpc_connection_get_audit_token(c, t);
    ek_token_virtualize(t);
    char d[64];
    snprintf(d, sizeof(d), "pid %u euid %u", t->val[5], t->val[1]);
    ek_log_once("xpc_connection_get_audit_token", d);
}

static pid_t ek_xpc_get_pid(xpc_connection_t c)
{
    ek_log_once("xpc_connection_get_pid", NULL);
    pid_t real = pGetPid(c);
    pid_t vpid = 0;
    if (ek_proc_from_real(real, &vpid, NULL, NULL, NULL, NULL)) return vpid;
    return real;
}

static uid_t ek_xpc_get_euid(xpc_connection_t c)
{
    ek_log_once("xpc_connection_get_euid", NULL);
    pid_t real = pGetPid(c);
    uid_t euid = 0;
    if (ek_proc_from_real(real, NULL, &euid, NULL, NULL, NULL)) return euid;
    return pGetEuid(c);
}

static gid_t ek_xpc_get_egid(xpc_connection_t c)
{
    pid_t real = pGetPid(c);
    gid_t egid = 0;
    if (ek_proc_from_real(real, NULL, NULL, &egid, NULL, NULL)) return egid;
    return pGetEgid(c);
}

static xpc_object_t ek_cf_to_xpc(CFTypeRef v)
{
    if (v == NULL) return NULL;
    CFTypeID t = CFGetTypeID(v);
    if (t == CFBooleanGetTypeID()) return xpc_bool_create(CFBooleanGetValue(v));
    if (t == CFStringGetTypeID()) {
        char buf[4096];
        if (CFStringGetCString(v, buf, sizeof(buf), kCFStringEncodingUTF8)) return xpc_string_create(buf);
        return NULL;
    }
    if (t == CFNumberGetTypeID()) {
        if (CFNumberIsFloatType(v)) { double d = 0; CFNumberGetValue(v, kCFNumberDoubleType, &d); return xpc_double_create(d); }
        int64_t i = 0;
        CFNumberGetValue(v, kCFNumberSInt64Type, &i);
        return xpc_int64_create(i);
    }
    if (t == CFDataGetTypeID()) return xpc_data_create(CFDataGetBytePtr(v), (size_t)CFDataGetLength(v));
    if (t == CFArrayGetTypeID()) {
        xpc_object_t a = xpc_array_create(NULL, 0);
        for (CFIndex i = 0; i < CFArrayGetCount(v); i++) {
            xpc_object_t e = ek_cf_to_xpc(CFArrayGetValueAtIndex(v, i));
            if (e) xpc_array_append_value(a, e);
        }
        return a;
    }
    if (t == CFDictionaryGetTypeID()) {
        xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
        NSDictionary *nd = (__bridge NSDictionary *)v;
        for (NSString *k in nd) {
            xpc_object_t e = ek_cf_to_xpc((__bridge CFTypeRef)nd[k]);
            if (e && [k isKindOfClass:NSString.class]) xpc_dictionary_set_value(d, k.UTF8String, e);
        }
        return d;
    }
    return NULL;
}

/// The value of entitlement `key` (NULL: all of them) of process `pid` (virtual, or real), retained CF.
static CFTypeRef ek_entitlement(pid_t pid, const char *key)
{
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_int(d, "pid", pid);
    if (key) ek_dict_set_string(d, "key", key);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_ENTITLEMENT, d, &r);
    CFRelease(d);
    CFTypeRef v = NULL;
    if (err == 0 && r) {
        v = ek_dict_get(r, "value");
        if (v) CFRetain(v);
    }
    if (r) CFRelease(r);
    return v;
}

static __attribute__((ns_returns_retained)) xpc_object_t ek_xpc_copy_entitlement_for_token(const char *key, audit_token_t *t)
{
    pid_t pid = (pid_t)t->val[5];
    if (pid == getpid() || pid == ek_id.pid) pid = ek_proc.basePid;
    CFTypeRef v = ek_entitlement(pid, key);
    char d[200];
    snprintf(d, sizeof(d), "%s of pid %d: %s", key ? key : "(all)", pid, v ? "present" : "missing");
    ek_log_once("entitlement", d);
    if (v == NULL) return NULL;
    xpc_object_t x = ek_cf_to_xpc(v);
    CFRelease(v);
    return x;
}

static __attribute__((ns_returns_retained)) xpc_object_t ek_xpc_copy_entitlement_value(xpc_connection_t c, const char *key)
{
    audit_token_t t;
    ek_xpc_get_audit_token(c, &t);
    return ek_xpc_copy_entitlement_for_token(key, &t);
}

// SecTask: a task made from a guest's token stands for that guest
typedef struct __SecTask *SecTaskRef;
extern SecTaskRef SecTaskCreateWithAuditToken(CFAllocatorRef allocator, audit_token_t token);
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);
extern CFDictionaryRef SecTaskCopyValuesForEntitlements(SecTaskRef task, CFArrayRef entitlements, CFErrorRef *error);
extern CFStringRef SecTaskCopySigningIdentifier(SecTaskRef task, CFErrorRef *error);

static NSMapTable *gTasks;   // SecTaskRef (weak) → pid

static SecTaskRef ek_sectask_create(CFAllocatorRef alloc, audit_token_t token)
{
    pid_t pid = (pid_t)token.val[5];
    pid_t vpid = 0;
    if (ek_proc_from_real(pid, &vpid, NULL, NULL, NULL, NULL)) pid = vpid;
    else {
        CFMutableDictionaryRef d = ek_dict_new();
        ek_dict_set_int(d, "pid", pid);
        CFDictionaryRef r = NULL;
        int err = ek_call0(EK_OP_PROC_GET, d, &r);
        CFRelease(d);
        if (r) CFRelease(r);
        if (err) return SecTaskCreateWithAuditToken(alloc, token);   // not a guest
    }
    SecTaskRef task = SecTaskCreateFromSelf(alloc);
    if (task == NULL) return NULL;
    @synchronized (gTasks) { [gTasks setObject:@(pid) forKey:(__bridge id)task]; }
    return task;
}

static NSNumber *ek_task_pid(SecTaskRef task)
{
    if (task == NULL) return nil;
    @synchronized (gTasks) { return [gTasks objectForKey:(__bridge id)task]; }
}

static CFTypeRef ek_sectask_copy_value(SecTaskRef task, CFStringRef key, CFErrorRef *error)
{
    ek_log_once("SecTaskCopyValueForEntitlement", [(__bridge NSString *)key UTF8String]);
    NSNumber *pid = ek_task_pid(task);
    if (pid == nil) return SecTaskCopyValueForEntitlement(task, key, error);
    if (error) *error = NULL;
    return ek_entitlement(pid.intValue, ((__bridge NSString *)key).UTF8String);
}

static CFDictionaryRef ek_sectask_copy_values(SecTaskRef task, CFArrayRef keys, CFErrorRef *error)
{
    NSNumber *pid = ek_task_pid(task);
    if (pid == nil) return SecTaskCopyValuesForEntitlements(task, keys, error);
    if (error) *error = NULL;
    CFTypeRef all = ek_entitlement(pid.intValue, NULL);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    NSDictionary *ents = (__bridge NSDictionary *)all;
    for (NSString *k in (__bridge NSArray *)keys) if (ents[k]) out[k] = ents[k];
    if (all) CFRelease(all);
    return (__bridge_retained CFDictionaryRef)out;
}

static CFStringRef ek_sectask_copy_signing_id(SecTaskRef task, CFErrorRef *error)
{
    ek_log_once("SecTaskCopySigningIdentifier", NULL);
    NSNumber *pid = ek_task_pid(task);
    if (pid == nil) return SecTaskCopySigningIdentifier(task, error);
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_int(d, "pid", pid.intValue);
    CFDictionaryRef r = NULL;
    ek_call0(EK_OP_PROC_GET, d, &r);
    CFRelease(d);
    NSString *ident = nil;
    if (r) {
        NSDictionary *info = (__bridge NSDictionary *)r;
        ident = info[@"bundleId"] ?: [info[@"path"] lastPathComponent];
        CFRelease(r);
    }
    if (error) *error = NULL;
    return ident ? (__bridge_retained CFStringRef)[ident copy] : NULL;
}

// ---- the peer's code identity ----
// Daemons that check their clients (filad: "peer rejected", build 0ddf118fc8ee) look at the code
// signature of the process behind the connection. Every guest runs as Escapist's extension, signed
// with the user's certificate, so libxpc's own requirement checks can only fail, and checks that take
// a pid or audit token get the virtual one we hand out. What a program was signed with originally is
// kept by the kernel (its entitlements), so the requirements are decided here from that; calls that
// look at the running code get the real process behind a virtual pid. Each is logged once.


/// The real pid of guest `vpid` (0 if it is not one).
static pid_t ek_real_of(pid_t vpid)
{
    if (vpid <= 0) return 0;
    if (vpid == ek_id.pid) return getpid();
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_int(d, "pid", vpid);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_PROC_GET, d, &r);
    CFRelease(d);
    pid_t real = (err == 0 && r) ? (pid_t)ek_dict_int(r, "realpid", 0) : 0;
    if (r) CFRelease(r);
    return real;
}

/// A token we virtualized, made real again (pid and the uids every extension runs with).
static void ek_token_realize(audit_token_t *t)
{
    pid_t real = ek_real_of((pid_t)t->val[5]);
    if (real <= 0) return;
    t->val[5] = (unsigned)real;
    t->val[1] = t->val[3] = getuid();
    t->val[2] = t->val[4] = getgid();
}

/// Whether the guest behind a connection was signed with `key` (any value), as the kernel recorded.
static bool ek_peer_has_entitlement(xpc_connection_t c, const char *key, xpc_object_t want)
{
    pid_t vpid = ek_xpc_get_pid(c);
    if (vpid <= 0) return true;   // not known yet: the kernel's launchd only hands our ports to guests
    CFTypeRef v = ek_entitlement(vpid, key);
    if (v == NULL) return false;
    bool ok = true;
    if (want) {
        xpc_object_t have = ek_cf_to_xpc(v);
        ok = have && xpc_equal(have, want);
    }
    CFRelease(v);
    return ok;
}

static int (*pSetPeerEntExists)(xpc_connection_t, const char *);
static int (*pSetPeerEntMatches)(xpc_connection_t, const char *, xpc_object_t);

static int ek_set_peer_entitlement_exists(xpc_connection_t c, const char *key)
{
    bool ok = ek_peer_has_entitlement(c, key, NULL);
    ek_log_once("xpc_connection_set_peer_entitlement_exists_requirement", key);
    if (!ok) ek_log("identity: peer lacks %s", key);
    return ok ? 0 : (pSetPeerEntExists ? pSetPeerEntExists(c, key) : 0);
}

static int ek_set_peer_entitlement_matches(xpc_connection_t c, const char *key, xpc_object_t value)
{
    bool ok = ek_peer_has_entitlement(c, key, value);
    ek_log_once("xpc_connection_set_peer_entitlement_matches_value_requirement", key);
    if (!ok) ek_log("identity: peer's %s does not match", key);
    return ok ? 0 : (pSetPeerEntMatches ? pSetPeerEntMatches(c, key, value) : 0);
}

// Code requirements name a signature (identifier, team, anchor) that no guest has any more: the
// programs were re-signed with the user's certificate. A guest peer is taken as meeting them.
static int ek_set_peer_code_requirement(xpc_connection_t c, const char *req)
{
    ek_log_once("xpc_connection_set_peer_code_signing_requirement", req);
    return 0;
}

static int ek_set_peer_lightweight_requirement(xpc_connection_t c, xpc_object_t req)
{
    ek_log_once("xpc_connection_set_peer_lightweight_code_requirement", NULL);
    return 0;
}

static int ek_set_peer_platform_requirement(xpc_connection_t c, const char *signingID)
{
    ek_log_once("xpc_connection_set_peer_platform_identity_requirement", signingID);
    return 0;
}

static int ek_set_peer_team_requirement(xpc_connection_t c, const char *team)
{
    ek_log_once("xpc_connection_set_peer_team_identity_requirement", team);
    return 0;
}

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern int csops_audittoken(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, audit_token_t *token);

static int ek_csops(pid_t pid, unsigned int ops, void *buf, size_t size)
{
    pid_t real = ek_real_of(pid);
    char d[32];
    snprintf(d, sizeof(d), "op %u", ops);
    ek_log_once("csops", d);
    return csops(real > 0 ? real : pid, ops, buf, size);
}

static int ek_csops_audittoken(pid_t pid, unsigned int ops, void *buf, size_t size, audit_token_t *token)
{
    pid_t real = ek_real_of(pid);
    audit_token_t t;
    if (token) { t = *token; ek_token_realize(&t); }
    char d[32];
    snprintf(d, sizeof(d), "op %u", ops);
    ek_log_once("csops_audittoken", d);
    return csops_audittoken(real > 0 ? real : pid, ops, buf, size, token ? &t : NULL);
}

typedef struct __SecCode *SecCodeRef;
static OSStatus (*pSecCodeCopyGuest)(SecCodeRef, CFDictionaryRef, uint32_t, SecCodeRef *);

static OSStatus ek_sec_code_copy_guest(SecCodeRef host, CFDictionaryRef attrs, uint32_t flags, SecCodeRef *guest)
{
    ek_log_once("SecCodeCopyGuestWithAttributes", NULL);
    if (attrs == NULL || pSecCodeCopyGuest == NULL) return pSecCodeCopyGuest ? pSecCodeCopyGuest(host, attrs, flags, guest) : -1;
    NSMutableDictionary *a = [(__bridge NSDictionary *)attrs mutableCopy];
    NSData *tok = a[@"audit"];
    if ([tok isKindOfClass:NSData.class] && tok.length == sizeof(audit_token_t)) {
        audit_token_t t;
        memcpy(&t, tok.bytes, sizeof(t));
        ek_token_realize(&t);
        a[@"audit"] = [NSData dataWithBytes:&t length:sizeof(t)];
    }
    NSNumber *pid = a[@"pid"];
    if ([pid isKindOfClass:NSNumber.class]) {
        pid_t real = ek_real_of(pid.intValue);
        if (real > 0) a[@"pid"] = @(real);
    }
    return pSecCodeCopyGuest(host, (__bridge CFDictionaryRef)a, flags, guest);
}

void ek_services_install(void)
{
    gTasks = [NSMapTable weakToStrongObjectsMapTable];
    pCreateMachService = dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    pGetPid = dlsym(RTLD_DEFAULT, "xpc_connection_get_pid");
    pGetEuid = dlsym(RTLD_DEFAULT, "xpc_connection_get_euid");
    pGetEgid = dlsym(RTLD_DEFAULT, "xpc_connection_get_egid");
    ek_rebind_named("xpc_connection_create_mach_service", (void *)ek_xpc_create_mach_service);
    ek_rebind((void *)bootstrap_look_up, (void *)ek_bootstrap_look_up);
    ek_rebind((void *)bootstrap_check_in, (void *)ek_bootstrap_check_in);
    ek_rebind_named("bootstrap_register", (void *)ek_bootstrap_register);
    ek_rebind_named("xpc_connection_get_pid", (void *)ek_xpc_get_pid);
    ek_rebind_named("xpc_connection_get_euid", (void *)ek_xpc_get_euid);
    ek_rebind_named("xpc_connection_get_egid", (void *)ek_xpc_get_egid);
    ek_rebind_named("xpc_connection_get_audit_token", (void *)ek_xpc_get_audit_token);
    ek_rebind_named("xpc_copy_entitlement_for_token", (void *)ek_xpc_copy_entitlement_for_token);
    ek_rebind_named("xpc_connection_copy_entitlement_value", (void *)ek_xpc_copy_entitlement_value);
    pSetPeerEntExists = dlsym(RTLD_DEFAULT, "xpc_connection_set_peer_entitlement_exists_requirement");
    pSetPeerEntMatches = dlsym(RTLD_DEFAULT, "xpc_connection_set_peer_entitlement_matches_value_requirement");
    ek_rebind_named("xpc_connection_set_peer_entitlement_exists_requirement", (void *)ek_set_peer_entitlement_exists);
    ek_rebind_named("xpc_connection_set_peer_entitlement_matches_value_requirement", (void *)ek_set_peer_entitlement_matches);
    ek_rebind_named("xpc_connection_set_peer_code_signing_requirement", (void *)ek_set_peer_code_requirement);
    ek_rebind_named("xpc_connection_set_peer_lightweight_code_requirement", (void *)ek_set_peer_lightweight_requirement);
    ek_rebind_named("xpc_connection_set_peer_platform_identity_requirement", (void *)ek_set_peer_platform_requirement);
    ek_rebind_named("xpc_connection_set_peer_team_identity_requirement", (void *)ek_set_peer_team_requirement);
    ek_keychain_install();
    ek_rebind_named("csops", (void *)ek_csops);
    ek_rebind_named("csops_audittoken", (void *)ek_csops_audittoken);
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_GLOBAL);
    if (sec) {
        pSecCodeCopyGuest = dlsym(sec, "SecCodeCopyGuestWithAttributes");
        ek_rebind_named("SecCodeCopyGuestWithAttributes", (void *)ek_sec_code_copy_guest);
        ek_rebind_named("SecTaskCreateWithAuditToken", (void *)ek_sectask_create);
        ek_rebind_named("SecTaskCopyValueForEntitlement", (void *)ek_sectask_copy_value);
        ek_rebind_named("SecTaskCopyValuesForEntitlements", (void *)ek_sectask_copy_values);
        ek_rebind_named("SecTaskCopySigningIdentifier", (void *)ek_sectask_copy_signing_id);
    }
    // the NSXPC forms of the code requirements above
    for (NSArray *cs in @[ @[ NSXPCConnection.class, @"setCodeSigningRequirement:" ],
                           @[ NSXPCListener.class, @"setConnectionCodeSigningRequirement:" ] ]) {
        SEL sel = NSSelectorFromString(cs[1]);
        Method m = class_getInstanceMethod(cs[0], sel);
        if (m == NULL) continue;
        NSString *what = [NSString stringWithFormat:@"-[%@ %@]", cs[0], cs[1]];
        method_setImplementation(m, imp_implementationWithBlock(^(id self_, NSString *req) {
            ek_log_once(what.UTF8String, req.UTF8String);
        }));
    }
    Method m1 = class_getInstanceMethod(NSXPCListener.class, @selector(initWithMachServiceName:));
    Method m2 = class_getInstanceMethod(NSXPCListener.class, @selector(ek_initWithMachServiceName:));
    if (m1 && m2) method_exchangeImplementations(m1, m2);
    Method c1 = class_getInstanceMethod(NSXPCConnection.class, @selector(initWithMachServiceName:options:));
    Method c2 = class_getInstanceMethod(NSXPCConnection.class, @selector(ek_initWithMachServiceName:options:));
    if (c1 && c2) method_exchangeImplementations(c1, c2);
}
