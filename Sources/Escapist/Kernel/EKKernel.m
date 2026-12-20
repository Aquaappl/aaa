// Escapist — the kernel (see EKKernel.h).
#import "../../Shared/EKRootlessIndex.h"
#import "EKKernelInternal.h"
#import "../../Shared/EKStatusData.h"
#import "EKPrivate.h"
#import "EKPaths.h"
#import "EKLog.h"
#import "EKSigner.h"
#import "EKApps.h"
#import "FoundationPrivate.h"
#import "UIKitPrivate+MultitaskSupport.h"
#include "../../Shared/EKProtocol.h"
#include "../../Shared/EKMeta.h"
#include <objc/message.h>
#include <spawn.h>

// When this kernel started: guests drop the code clones older than that (EKDyldMap.c).
static double gKernelBoot;
double EKKernelBootTime(void)
{
    if (gKernelBoot == 0) gKernelBoot = floor(NSDate.date.timeIntervalSince1970);
    return gKernelBoot;
}

// Files nothing needs after an install: packages apt downloaded, .debs the loader imported or
// rootless packages converted for dpkg (they stayed forever), and what a stopped Patcher run left.
static void EKCleanCaches(void)
{
    NSString *jb = EKPaths.jbroot;
    if (jb == nil) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    __block unsigned long long bytes = 0;
    __block int files = 0;
    void (^drop)(NSString *) = ^(NSString *path) {
        NSDirectoryEnumerator *e = [fm enumeratorAtPath:path];
        unsigned long long size = [[fm attributesOfItemAtPath:path error:nil] fileSize];
        for (NSString *rel in e) size += e.fileAttributes.fileSize;
        if ([fm removeItemAtPath:path error:nil]) { bytes += size; files++; }
    };
    for (NSString *dir in @[ @"var/cache/apt/archives", @"var/cache/escapist", @"var/cache/escapist/rootless" ]) {
        NSString *full = [jb stringByAppendingPathComponent:dir];
        for (NSString *n in [fm contentsOfDirectoryAtPath:full error:nil])
            if ([n.pathExtension isEqualToString:@"deb"]) drop([full stringByAppendingPathComponent:n]);
    }
    NSString *patcher = [jb stringByAppendingPathComponent:@"var/mobile/RootHidePatcher"];
    for (NSString *n in [fm contentsOfDirectoryAtPath:patcher error:nil])
        if ([n containsString:@".deb.old."] || [n containsString:@".deb.new."]) drop([patcher stringByAppendingPathComponent:n]);
    // the installer's downloads (the bootstrap archive, unpacked .ipa folders) once the install is done
    if ([fm fileExistsAtPath:[EKPaths.state stringByAppendingPathComponent:@"install.plist"]]) {
        NSString *downloads = [EKPaths.base stringByAppendingPathComponent:@"Downloads"];
        for (NSString *n in [fm contentsOfDirectoryAtPath:downloads error:nil]) drop([downloads stringByAppendingPathComponent:n]);
    }
    if (files) EKLog(@"kernel: removed %d leftover package file(s) (%.1f MB)", files, bytes / 1048576.0);
}
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <notify.h>

#pragma mark - EKProcess

@implementation EKProcess

- (NSString *)name
{
    if (self.argv.count) return [self.argv.firstObject lastPathComponent];
    return self.path.lastPathComponent ?: @"?";
}

- (NSDictionary *)infoDictionary
{
    NSMutableDictionary *d = [@{
        @EK_INFO_PID: @(self.pid), @EK_INFO_PPID: @(self.ppid), @EK_INFO_PGID: @(self.pgid), @EK_INFO_SID: @(self.sid),
        @EK_INFO_UID: @(self.uid), @EK_INFO_EUID: @(self.euid), @EK_INFO_SUID: @(self.suid),
        @EK_INFO_GID: @(self.gid), @EK_INFO_EGID: @(self.egid), @EK_INFO_SGID: @(self.sgid),
        @EK_INFO_PATH: self.path ?: @"", @EK_INFO_ARGV: self.argv ?: @[], @EK_INFO_ENV: self.env ?: @[],
        @EK_INFO_CWD: self.cwd ?: @"/", @EK_INFO_FD_TARGETS: self.fdTargets ?: @[],
        @EK_INFO_KIND: self.isApp ? @"app" : @"cli",
        @EK_INFO_ROOTFS: EKPaths.rootfs, @EK_INFO_LOGDIR: EKPaths.logs,
        @EK_INFO_TWEAKS: @(self.tweaks), @EK_INFO_UMASK: @(self.umask), @EK_INFO_LINKEDIT: @(self.linkeditBypass),
    } mutableCopy];
    if (EKPaths.jbroot) d[@EK_INFO_JBROOT] = EKPaths.jbroot;
    d[@EK_INFO_BOOT] = @(EKKernelBootTime());
    if (self.bundleID) d[@EK_INFO_BUNDLE_ID] = self.bundleID;
    if (self.isApp && self.bundleID && self.tweaks) {
        NSArray *excluded = [NSUserDefaults.standardUserDefaults dictionaryForKey:@"EKExcludedTweaks"][self.bundleID];
        if ([excluded containsObject:@"*"]) d[@EK_INFO_TWEAKS] = @NO;
        else if (excluded.count) d[@"excludedTweaks"] = excluded;
    }
    if (self.bundlePath) d[@EK_INFO_BUNDLE_PATH] = self.bundlePath;
    if (self.home) d[@EK_INFO_HOME] = self.home;
    return d;
}

@end

@implementation EKSpawnRequest
- (instancetype)init { if ((self = [super init])) { _pgroup = -1; } return self; }
@end

#pragma mark - EKRequest

@implementation EKRequest

- (void)reply:(NSDictionary *)body { [self reply:body ports:nil disposition:0]; }

- (void)reply:(NSDictionary *)body ports:(NSArray<NSNumber *> *)ports disposition:(mach_msg_type_name_t)disposition
{
    if (self.answered) return;
    self.answered = YES;
    NSMutableDictionary *b = body ? [body mutableCopy] : [NSMutableDictionary dictionary];
    if (b[@"errno"] == nil) b[@"errno"] = @0;
    mach_port_t buf[64];
    uint32_t n = 0;
    for (NSNumber *p in ports) if (n < 64) buf[n++] = p.unsignedIntValue;
    ek_rpc_reply(self.replyPort, self.op, (__bridge CFDictionaryRef)b, n ? buf : NULL, n, disposition ?: MACH_MSG_TYPE_COPY_SEND);
    self.replyPort = MACH_PORT_NULL;
}

- (void)fail:(int)err { [self reply:@{ @"errno": @(err) }]; }

- (void)dropPorts
{
    for (NSNumber *p in self.ports) mach_port_deallocate(mach_task_self(), p.unsignedIntValue);
    self.ports = nil;
}

- (void)dealloc
{
    if (!self.answered && MACH_PORT_VALID(self.replyPort)) {
        // a request nobody answered: let the guest go instead of blocking it forever
        NSDictionary *b = @{ @"errno": @(EIO) };
        ek_rpc_reply(self.replyPort, self.op, (__bridge CFDictionaryRef)b, NULL, 0, 0);
    }
    [self dropPorts];
}

@end

#pragma mark - Launch slots

// One extension process. A slot belongs to one incarnation of a process (owner + its generation);
// a spare's slot is handed to the next process that needs one (see -adoptSpareFor:).
@interface EKLaunchSlot : NSObject
@property (weak) EKProcess *owner;
@property NSInteger generation;
@property (strong) id extension;
@property (strong) NSUUID *requestID;
@property (strong) id fbProcess;
@property pid_t realPid;
@property (strong) xpc_object_t checkInMessage;   // a spare's check-in, answered when it is adopted
@property (strong) xpc_connection_t checkInPeer;
@property double startedAt;
@end
@implementation EKLaunchSlot
@end

@interface EKKernel ()
- (void)spareDied:(EKProcess *)spare;
@end

#pragma mark - FrontBoard exit observer

@interface EKExitObserver : NSObject
@property (strong) EKLaunchSlot *slot;
@property (weak) EKKernel *kernel;
@end

@implementation EKExitObserver
- (void)processDidExit:(id)fbProcess
{
    int code = 0;
    @try {
        id ctx = [fbProcess valueForKey:@"exitContext"];
        id under = [ctx valueForKey:@"underlyingContext"];
        code = [[under valueForKey:@"legacyCode"] intValue];
    } @catch (__unused NSException *e) {
        code = W_EXITCODE(0, SIGKILL);
    }
    EKLaunchSlot *slot = self.slot;
    EKKernel *k = self.kernel;
    if (slot == nil || k == nil) return;
    dispatch_async(k.queue, ^{
        EKProcess *p = slot.owner;
        if (p == nil) return;
        if (p.spare) { [k spareDied:p]; return; }
        if (p.generation != slot.generation) return;   // an exec() replaced this incarnation
        [k process:p exitedWithStatus:code];
    });
}
@end

#pragma mark - Kernel


@interface EKWait : NSObject
@property (strong) EKRequest *request;
@property pid_t pid;
@property int options;
@end
@implementation EKWait
@end

static char kEKKernelQueueKey;

@implementation EKKernel {
    dispatch_queue_t _queue;
    dispatch_queue_t _work;
    dispatch_source_t _source;
    mach_port_t _port;
    xpc_connection_t _listener;
    NSXPCListenerEndpoint *_endpoint;
    NSMutableDictionary<NSNumber *, EKProcess *> *_procs;
    NSMutableSet<NSString *> *_openingApps;
    NSMutableDictionary<NSNumber *, EKProcess *> *_byReal;
    NSMutableDictionary<NSString *, EKProcess *> *_byToken;
    NSMutableDictionary<NSNumber *, NSMutableArray<EKWait *> *> *_waits;     // parent pid → waits
    NSMutableDictionary<NSNumber *, NSMutableArray *> *_exitBlocks;          // pid → blocks
    NSMutableArray *_observers;
    pid_t _nextPid;
    EKProcess *_init;
    NSString *_liveProcessID;
    BOOL _booted;
    NSMutableDictionary<NSUUID *, EKLaunchSlot *> *_slotsByRequest;   // whose request an NSExtension callback is about
    NSMutableArray<EKProcess *> *_spares;     // started (or starting) extension processes, waiting for a process
    double _lastSpawnAt;
    NSUInteger _launches, _fromSpares;
    double _coldCheckIn, _spareStart;         // sums for the periodic timing line
}

+ (EKKernel *)shared
{
    static EKKernel *k;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ k = [EKKernel new]; });
    return k;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _queue = dispatch_queue_create("escapist.kernel", DISPATCH_QUEUE_SERIAL);
        _work = dispatch_queue_create("escapist.kernel.work", DISPATCH_QUEUE_CONCURRENT);
        _procs = [NSMutableDictionary dictionary];
        _openingApps = [NSMutableSet set];
        _byReal = [NSMutableDictionary dictionary];
        _byToken = [NSMutableDictionary dictionary];
        _waits = [NSMutableDictionary dictionary];
        _exitBlocks = [NSMutableDictionary dictionary];
        _observers = [NSMutableArray array];
        _spares = [NSMutableArray array];
        _slotsByRequest = [NSMutableDictionary dictionary];
        _nextPid = 100;
        _init = [EKProcess new];
        _init.pid = 1; _init.ppid = 0; _init.pgid = 1; _init.sid = 1;
        _init.realPid = getpid();
        _init.path = @"/sbin/launchd";
        _init.argv = @[ @"launchd" ];
        _init.cwd = @"/";
        _init.state = EKProcRunning;
        _init.umask = 022;
        _procs[@1] = _init;
        dispatch_queue_set_specific(_queue, &kEKKernelQueueKey, (void *)1, NULL);
    }
    return self;
}

- (dispatch_queue_t)queue { return _queue; }
- (NSMutableDictionary *)procs { return _procs; }
- (EKProcess *)launchdProcess { return _init; }
- (NSString *)jbroot { return EKPaths.jbroot; }
- (mach_port_t)port { return _port; }
- (BOOL)booted { return _booted; }

#pragma mark Boot

- (NSString *)liveProcessID
{
    if (_liveProcessID == nil) {
        NSURL *appex = [NSBundle.mainBundle.builtInPlugInsURL URLByAppendingPathComponent:@"LiveProcess.appex"];
        _liveProcessID = [NSBundle bundleWithURL:appex].bundleIdentifier ?:
            [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@EK_LIVEPROCESS_BUNDLE_SUFFIX];
    }
    return _liveProcessID;
}

- (void)boot
{
    if (_booted) return;
    _booted = YES;
    EKLog(@"kernel: boot (host pid %d, extension %@)", getpid(), self.liveProcessID);
    // before any program runs: links with the old data container's path break after an update
    // (roothide Patcher's "Please install awk": /usr/bin/awk → alternatives → the old container)
    NSUInteger moved = [EKPaths repairMovedContainerLinks];
    if (moved) EKLog(@"kernel: %lu links in the jbroot pointed into the previous data container; repointed", (unsigned long)moved);
    EKKernelBootTime();
    EKCleanCaches();
    // the loader's "Rootless packages" switch: indexes converted by an older rule get the rest
    NSString *jb = EKPaths.jbroot;
    if (jb && access([jb stringByAppendingString:@EK_ROOTLESS_MODE_FLAG].fileSystemRepresentation, F_OK) == 0) {
        int files = 0;
        int n = ek_rootless_index_rewrite_all(jb.fileSystemRepresentation, true, &files);
        if (n < 0) EKLog(@"rootless packages: index rewrite failed (%d updated)", files);
        else if (n) EKLog(@"rootless packages: %d more package(s) in %d index(es) offered as roothide ones", n, files);
    }

    // RPC port
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &_port);
    mach_port_insert_right(mach_task_self(), _port, _port, MACH_MSG_TYPE_MAKE_SEND);
    mach_port_limits_t limits = { .mpl_qlimit = MACH_PORT_QLIMIT_LARGE };
    mach_port_set_attributes(mach_task_self(), _port, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits, MACH_PORT_LIMITS_INFO_COUNT);
    dispatch_queue_t rq = dispatch_queue_create("escapist.kernel.rpc", DISPATCH_QUEUE_SERIAL);
    _source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, _port, 0, rq);
    __weak EKKernel *weakSelf = self;
    dispatch_source_set_event_handler(_source, ^{ [weakSelf drainPort]; });
    dispatch_resume(_source);

    // check-in listener
    dispatch_queue_t xq = dispatch_queue_create("escapist.kernel.checkin", DISPATCH_QUEUE_SERIAL);
    _listener = xpc_connection_create(NULL, xq);
    xpc_connection_set_event_handler(_listener, ^(xpc_object_t peer) {
        if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
        xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
            if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) return;
            [weakSelf checkIn:msg from:peer];
        });
        xpc_connection_resume(peer);
    });
    xpc_connection_resume(_listener);
    xpc_endpoint_t ep = xpc_endpoint_create(_listener);
    _endpoint = [NSXPCListenerEndpoint new];
    [_endpoint _setEndpoint:ep];

    dispatch_async(_queue, ^{
        [EKLaunchd.shared loadDaemons];
    });
}

#pragma mark RPC

- (void)drainPort
{
    for (;;) {
        ek_msg_rcv_t buf;
        memset(&buf, 0, sizeof(buf));
        kern_return_t kr = mach_msg(&buf.msg.head,
                                    MACH_RCV_MSG | MACH_RCV_TIMEOUT |
                                    MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
                                    0, sizeof(buf), _port, 0, MACH_PORT_NULL);
        if (kr != KERN_SUCCESS) return;
        ek_msg_t *m = &buf.msg;
        if (!(m->head.msgh_bits & MACH_MSGH_BITS_COMPLEX) || m->head.msgh_size < sizeof(ek_msg_t) || m->magic != EK_RPC_MAGIC) {
            mach_msg_destroy(&m->head);
            continue;
        }
        EKRequest *req = [EKRequest new];
        req.op = m->op;
        req.replyPort = m->head.msgh_remote_port;
        if (m->data.address && m->data.size) {
            req.body = (__bridge_transfer NSDictionary *)ek_decode(m->data.address, m->data.size);
            vm_deallocate(mach_task_self(), (vm_address_t)m->data.address, m->data.size);
        }
        if (m->ports.address && m->ports.count) {
            NSMutableArray *ports = [NSMutableArray arrayWithCapacity:m->ports.count];
            mach_port_t *pp = m->ports.address;
            for (uint32_t i = 0; i < m->ports.count; i++) [ports addObject:@(pp[i])];
            req.ports = ports;
            vm_deallocate(mach_task_self(), (vm_address_t)m->ports.address, m->ports.count * sizeof(mach_port_t));
        }
        mach_msg_audit_trailer_t *tr = (mach_msg_audit_trailer_t *)((uint8_t *)m + round_msg(m->head.msgh_size));
        req.realPid = tr->msgh_audit.val[5];
        dispatch_async(_queue, ^{ [self handleRequest:req]; });
    }
}

- (EKProcess *)callerFor:(EKRequest *)req
{
    return _byReal[@(req.realPid)];
}

- (void)handleRequest:(EKRequest *)req
{
    req.caller = [self actorFor:req];
    switch (req.op) {
        case EK_OP_FORK_RESERVE:  [self opForkReserve:req]; break;
        case EK_OP_SPAWN:         [self opSpawn:req]; break;
        case EK_OP_CHILD_EXIT:    [self opChildExit:req]; break;
        case EK_OP_WAIT:          [self opWait:req]; break;
        case EK_OP_KILL:          [self opKill:req]; break;
        case EK_OP_PROC_GET:      [self opProcGet:req]; break;
        case EK_OP_PROC_LIST:     [self opProcList:req]; break;
        case EK_OP_SETPGID:       [self opSetpgid:req]; break;
        case EK_OP_SETSID:        [self opSetsid:req]; break;
        case EK_OP_SETCRED:       [self opSetcred:req]; break;
        case EK_OP_ENTITLEMENT:   [self opEntitlement:req]; break;
        case EK_OP_PREPARE:       [self opPrepare:req]; break;
        case EK_OP_SVC_REGISTER:  [self opSvcRegister:req]; break;
        case EK_OP_SVC_LOOKUP:    [EKLaunchd.shared lookupService:[self stringArg:req key:"name"] request:req]; break;
        case EK_OP_OPENPTY:       [self opOpenpty:req]; break;
        case EK_OP_LOG:           [self opLog:req]; break;
        case EK_OP_APPS:          [self opApps:req]; break;
        case EK_OP_OPEN_APP:      [self opOpenApp:req]; break;
        case EK_OP_SHELL:         [self opShell:req]; break;
        case EK_OP_SB_INFO:       [self opSBInfo:req]; break;
        case EK_OP_EXEC_NOTE:     [req reply:nil]; break;
        case EK_OP_TTY:           [EKTTYs.shared handle:req]; break;
        case EK_OP_EXIT:          [self opExit:req]; break;
        case EK_OP_NOW_PLAYING:   [EKNowPlaying.shared handle:req]; break;
        case EK_OP_BADGE:         [self opBadge:req]; break;
        case EK_OP_UNINSTALL:     [self opUninstall:req]; break;
        default:                  [req fail:ENOSYS]; break;
    }
    [req dropPorts];
}

- (NSString *)stringArg:(EKRequest *)req key:(const char *)key
{
    CFTypeRef v = ek_dict_get((__bridge CFDictionaryRef)req.body, key);
    return (v && CFGetTypeID(v) == CFStringGetTypeID()) ? (__bridge NSString *)v : nil;
}


#pragma mark Process creation

- (pid_t)allocPid
{
    for (int i = 0; i < 100000; i++) {
        pid_t p = _nextPid++;
        if (_nextPid > 99999) _nextPid = 100;
        if (_procs[@(p)] == nil) return p;
    }
    return -1;
}

// A new process inheriting from `parent` (kernel queue).
- (EKProcess *)newChildOf:(EKProcess *)parent
{
    EKProcess *p = [EKProcess new];
    p.pid = [self allocPid];
    p.ppid = parent.pid;
    p.pgid = parent.pgid;
    p.sid = parent.sid;
    p.uid = parent.uid; p.euid = parent.euid; p.suid = parent.euid;
    p.gid = parent.gid; p.egid = parent.egid; p.sgid = parent.egid;
    p.umask = parent.umask;
    p.cwd = parent.cwd ?: @"/";
    p.env = parent.env;
    p.path = parent.path;
    p.argv = parent.argv;
    p.tweaks = YES;
    p.state = EKProcReserved;
    _procs[@(p.pid)] = p;
    return p;
}

#pragma mark Check-in

- (void)checkIn:(xpc_object_t)msg from:(xpc_connection_t)peer
{
    const char *op = xpc_dictionary_get_string(msg, EK_XPC_KEY_OP);
    const char *token = xpc_dictionary_get_string(msg, EK_XPC_KEY_TOKEN);
    xpc_object_t reply = xpc_dictionary_create_reply(msg);
    if (reply == NULL) return;
    if (op == NULL || strcmp(op, EK_XPC_OP_CHECKIN) != 0 || token == NULL) {
        xpc_dictionary_set_string(reply, EK_XPC_KEY_ERROR, "bad request");
        xpc_connection_send_message(peer, reply);
        return;
    }
    pid_t peerPid = EKXPCConnectionGetPID(peer);
    NSString *tok = @(token);
    __block EKProcess *p = nil;
    __block NSArray<NSNumber *> *fds = nil;
    __block BOOL parked = NO;
    dispatch_sync(_queue, ^{
        p = self->_byToken[tok];
        if (p == nil) return;
        [self->_byToken removeObjectForKey:tok];
        if (p.spare) {
            // a spare: it waits here (its check-in unanswered) until a process needs it
            EKLaunchSlot *slot = p.launchSlot;
            if (slot.realPid == 0) slot.realPid = peerPid;
            slot.checkInMessage = msg;
            slot.checkInPeer = peer;
            parked = YES;
            return;
        }
        if (p.realPid == 0) p.realPid = peerPid;
        if (p.realPid != peerPid) { p = nil; return; }
        self->_byReal[@(peerPid)] = p;
        fds = p.fds;
        p.fds = nil;
        p.state = EKProcRunning;
    });
    if (parked) return;
    if (p == nil) {
        xpc_dictionary_set_string(reply, EK_XPC_KEY_ERROR, "unknown token");
        xpc_connection_send_message(peer, reply);
        return;
    }
    [self answerCheckIn:reply peer:peer process:p fds:fds];
    double took = p.launchTime > 0 ? NSDate.date.timeIntervalSince1970 - p.launchTime : 0;
    dispatch_async(_queue, ^{ self->_coldCheckIn += took; });
    // Every process used to log its check-in: a third of kernel.log said only that. A slow one
    // still shows (the time from spawn to check-in is where a launch hangs).
    if (took > 1.5) EKLog(@"[%d %@] checked in after %.1f s (real pid %d)", p.pid, p.name, took, peerPid);
}

// The check-in answer: who the process is, its descriptors, sandbox extensions, the kernel port.
- (void)answerCheckIn:(xpc_object_t)reply peer:(xpc_connection_t)peer process:(EKProcess *)p fds:(NSArray<NSNumber *> *)fds
{
    NSData *info = [NSPropertyListSerialization dataWithPropertyList:[p infoDictionary] format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    xpc_dictionary_set_data(reply, EK_XPC_KEY_INFO, info.bytes, info.length);
    xpc_object_t fdArray = xpc_array_create(NULL, 0);
    for (NSNumber *fd in fds) {
        xpc_object_t x = xpc_fd_create(fd.intValue);
        if (x == NULL) x = xpc_fd_create(open("/dev/null", O_RDWR));
        xpc_array_append_value(fdArray, x);
        close(fd.intValue);
    }
    xpc_dictionary_set_value(reply, EK_XPC_KEY_FDS, fdArray);
    xpc_object_t tokens = xpc_array_create(NULL, 0);
    for (NSString *dir in @[ EKPaths.base ]) {
        char *t = sandbox_extension_issue_file("com.apple.app-sandbox.read-write", dir.fileSystemRepresentation, 0);
        if (t) { xpc_array_set_string(tokens, XPC_ARRAY_APPEND, t); free(t); }
    }
    if (p.bundlePath && ![p.bundlePath hasPrefix:EKPaths.base]) {
        char *t = sandbox_extension_issue_file("com.apple.app-sandbox.read", p.bundlePath.fileSystemRepresentation, 0);
        if (t) { xpc_array_set_string(tokens, XPC_ARRAY_APPEND, t); free(t); }
    }
    xpc_dictionary_set_value(reply, EK_XPC_KEY_SANDBOX, tokens);
    xpc_dictionary_set_mach_send(reply, EK_XPC_KEY_PORT, _port);
    xpc_connection_send_message(peer, reply);
}

#pragma mark Launching extension processes

// Starts the extension process for `p` (whose fields are filled). Completion on the kernel queue.
// Spares. Starting an extension process is most of what a short command costs (roothide's patch.sh
// runs a couple of hundred of them, at about 0.14 s each: build a7029b94e8c1). The kernel keeps a
// started one or two waiting at their check-in; a new process takes one and is told who it is at once.
// Off: on the device every spare died some 50 ms after the next extension request began (builds
// fb93f5aad9f5, 091036d0615d: "a spare process went away" at each spawn, 0-2 of 100 launches from a
// spare), so each spawn started two extra processes for nothing. And launch → check-in is only
// 15-30 ms; a short command's ~150 ms is mostly after the check-in (the start line's ms). Kept for
// when the cause is known.
- (NSUInteger)spareTarget
{
    return 0;
}

- (void)topUpSpares
{
    while (_spares.count < [self spareTarget]) {
        EKProcess *s = [EKProcess new];
        s.spare = YES;
        s.pid = -1;
        s.path = @"(spare)";
        s.argv = @[ @"(spare)" ];
        [_spares addObject:s];
        [self startExtensionFor:s completion:^(int error) {
            if (error) [self->_spares removeObject:s];
        }];
    }
}

- (void)spareDied:(EKProcess *)spare
{
    if (![_spares containsObject:spare]) return;
    [_spares removeObject:spare];
    if (spare.token) [_byToken removeObjectForKey:spare.token];
    EKLaunchSlot *slot = spare.launchSlot;
    EKLog(@"kernel: a spare process went away (real pid %d, %.0f ms after it started, %@)", slot.realPid,
          (NSDate.date.timeIntervalSince1970 - slot.startedAt) * 1000, slot.checkInMessage ? @"checked in" : @"not checked in");
}

/// A spare that has checked in becomes `p` (kernel queue). NO if none is ready.
- (BOOL)adoptSpareFor:(EKProcess *)p
{
    EKProcess *s = nil;
    for (EKProcess *c in _spares) {
        EKLaunchSlot *slot = c.launchSlot;
        if (slot.checkInMessage && slot.extension && slot.realPid > 0) { s = c; break; }
    }
    if (s == nil) return NO;
    [_spares removeObject:s];
    EKLaunchSlot *slot = s.launchSlot;
    p.generation += 1;
    slot.owner = p;
    slot.generation = p.generation;
    p.launchSlot = slot;
    p.extension = slot.extension;
    p.requestID = slot.requestID;
    p.fbProcess = slot.fbProcess;
    p.realPid = slot.realPid;
    p.token = nil;
    _byReal[@(slot.realPid)] = p;
    NSArray *fds = p.fds;
    p.fds = nil;
    p.state = EKProcRunning;
    xpc_object_t reply = xpc_dictionary_create_reply(slot.checkInMessage);
    xpc_connection_t peer = slot.checkInPeer;
    _spareStart += NSDate.date.timeIntervalSince1970 - slot.startedAt;
    slot.checkInMessage = nil;
    slot.checkInPeer = nil;
    if (reply) [self answerCheckIn:reply peer:peer process:p fds:fds];
    return YES;
}

- (void)noteLaunch:(BOOL)spare
{
    _launches += 1;
    if (spare) _fromSpares += 1;
    if (_launches % 100 == 0) {
        NSUInteger cold = 100 - _fromSpares;
        EKLog(@"kernel: last 100 launches: %lu from spares, %lu cold (check-in after %.0f ms on average)",
              (unsigned long)_fromSpares, (unsigned long)cold, cold ? _coldCheckIn * 1000 / cold : 0.0);
        _fromSpares = 0;
        _coldCheckIn = 0;
        _spareStart = 0;
    }
}

- (void)launch:(EKProcess *)p completion:(void (^)(int error))completion
{
    _lastSpawnAt = NSDate.date.timeIntervalSince1970;
    BOOL spare = [self adoptSpareFor:p];
    [self noteLaunch:spare];
    if (spare) {
        completion(0);
        [self topUpSpares];
        return;
    }
    [self startExtensionFor:p completion:^(int error) {
        completion(error);
        [self topUpSpares];
    }];
}

// Starts an extension process for `p` (a process, or a spare). Completion on the kernel queue.
- (void)requestGone:(NSUUID *)uuid
{
    if (uuid == nil) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), _queue, ^{
        EKLaunchSlot *slot = self->_slotsByRequest[uuid];
        if (slot == nil) return;
        [self->_slotsByRequest removeObjectForKey:uuid];
        EKProcess *owner = slot.owner;   // a spare's slot may have gone to another process since
        if (owner == nil) return;
        if (owner.spare) { [self spareDied:owner]; return; }
        if (owner.generation != slot.generation || owner.state == EKProcZombie) return;
        int sig = owner.lastSignal ?: SIGKILL;
        [self process:owner exitedWithStatus:W_EXITCODE(0, sig)];
    });
}

- (void)startExtensionFor:(EKProcess *)p completion:(void (^)(int error))completion
{
    p.generation += 1;
    NSInteger gen = p.generation;
    p.token = [NSUUID UUID].UUIDString;
    p.realPid = 0;
    p.state = EKProcStarting;
    EKLaunchSlot *slot = [EKLaunchSlot new];
    slot.owner = p;
    slot.generation = gen;
    slot.startedAt = NSDate.date.timeIntervalSince1970;
    p.launchSlot = slot;
    _byToken[p.token] = p;
    NSDictionary *userInfo = @{ @EK_USERINFO_ENDPOINT: _endpoint, @EK_USERINFO_TOKEN: p.token };
    NSString *extID = self.liveProcessID;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSError *error = nil;
        NSExtension *ext = [NSExtension extensionWithIdentifier:extID error:&error];
        if (ext == nil) {
            EKLog(@"kernel: no LiveProcess extension: %@", error);
            dispatch_async(self->_queue, ^{ [self->_byToken removeObjectForKey:p.token]; completion(ENOEXEC); });
            return;
        }
        ext.preferredLanguages = @[];
        NSExtensionItem *item = [NSExtensionItem new];
        item.userInfo = userInfo;
        // NSExtension hands out one object per extension identifier, so these blocks are the same
        // object's for every process: the last launch's block got every request's end, and each
        // command that ended took a spare with it (build fb93f5aad9f5: no spare was ever used). The
        // request's UUID says whose it is.
        __weak EKKernel *weakSelf = self;
        [ext setRequestInterruptionBlock:^(NSUUID *uuid) { [weakSelf requestGone:uuid]; }];
        [ext setRequestCancellationBlock:^(NSUUID *uuid, NSError *err) { [weakSelf requestGone:uuid]; }];
        [ext beginExtensionRequestWithInputItems:@[ item ] completion:^(NSUUID *rid) {
          dispatch_async(dispatch_get_main_queue(), ^{   // FrontBoard wants the main thread
            pid_t real = rid ? [ext pidForRequestIdentifier:rid] : 0;
            id fbProcess = nil;
            if (real > 0) fbProcess = [self registerFrontBoardProcess:real slot:slot];
            dispatch_async(self->_queue, ^{
                if (real <= 0) {
                    [self->_byToken removeObjectForKey:p.token];
                    completion(EAGAIN);
                    return;
                }
                slot.extension = ext;
                slot.requestID = rid;
                slot.fbProcess = fbProcess;
                self->_slotsByRequest[rid] = slot;
                if (slot.realPid == 0) slot.realPid = real;
                if (p.spare) { completion(0); return; }   // it joins the process table when adopted
                p.extension = ext;
                p.requestID = rid;
                p.fbProcess = fbProcess;
                if (p.realPid == 0) p.realPid = real;
                self->_byReal[@(real)] = p;
                completion(0);
            });
          });
        }];
    });
}

- (id)registerFrontBoardProcess:(pid_t)real slot:(EKLaunchSlot *)slot
{
    @try {
        id predicate = [NSClassFromString(@"RBSProcessPredicate") predicateMatchingIdentifier:@(real)];
        RBSProcessHandle *handle = [NSClassFromString(@"RBSProcessHandle") handleForPredicate:predicate error:nil];
        if (handle == nil) return nil;
        audit_token_t token = handle.auditToken;
        id manager = [NSClassFromString(@"FBProcessManager") sharedInstance];
        id fb = ((id (*)(id, SEL, audit_token_t))objc_msgSend)(manager, @selector(registerProcessForAuditToken:), token);
        if (fb && [fb respondsToSelector:@selector(addObserver:)]) {
            EKExitObserver *o = [EKExitObserver new];
            o.slot = slot;
            o.kernel = self;
            @synchronized (_observers) { [_observers addObject:o]; }
            ((void (*)(id, SEL, id))objc_msgSend)(fb, @selector(addObserver:), o);
        }
        return fb;
    } @catch (NSException *e) {
        EKLog(@"kernel: FrontBoard registration failed for %d: %@", real, e);
        return nil;
    }
}


#pragma mark Spawning

static void EKCloseFDs(NSDictionary<NSNumber *, NSNumber *> *fds)
{
    for (NSNumber *fd in fds.allValues) close(fd.intValue);
}

// "#!interpreter [arg]" of a script, or nil.
static NSArray<NSString *> *EKShebang(NSString *path)
{
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return nil;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 3 || buf[0] != '#' || buf[1] != '!') return nil;
    buf[n] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    NSString *line = [@(buf + 2) stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    if (line.length == 0) return nil;
    NSRange sp = [line rangeOfCharacterFromSet:NSCharacterSet.whitespaceCharacterSet];
    if (sp.location == NSNotFound) return @[ line ];
    NSString *interp = [line substringToIndex:sp.location];
    NSString *arg = [[line substringFromIndex:sp.location] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    return arg.length ? @[ interp, arg ] : @[ interp ];
}

// The app bundle `executable` is the main executable of, or nil.
static NSString *EKAppBundleOf(NSString *executable)
{
    NSString *dir = executable.stringByDeletingLastPathComponent;
    if (![dir.pathExtension isEqualToString:@"app"]) return nil;
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:@"Info.plist"]];
    if (![info[@"CFBundleExecutable"] isEqual:executable.lastPathComponent]) return nil;
    return dir;
}

static NSArray<NSString *> *EKEnvSet(NSArray<NSString *> *env, NSDictionary<NSString *, NSString *> *set)
{
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *e in env) {
        NSRange eq = [e rangeOfString:@"="];
        NSString *k = eq.location == NSNotFound ? e : [e substringToIndex:eq.location];
        if (set[k] == nil) [out addObject:e];
    }
    [set enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSString *v, BOOL *stop) {
        [out addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
    }];
    return out;
}

static BOOL EKEnvHas(NSArray<NSString *> *env, NSString *entry)
{
    return [env containsObject:entry];
}

- (void)spawn:(EKSpawnRequest *)r parent:(EKProcess *)parent completion:(void (^)(EKProcess *, int))completion
{
    // 1. what to run
    NSString *path = r.path;
    if (![path hasPrefix:@"/"]) {
        NSString *cwd = r.cwd ?: parent.cwd ?: @"/";
        path = [cwd stringByAppendingPathComponent:path];
    }
    NSString *resolved = [EKPaths resolveGuestPath:path];
    NSArray<NSString *> *argv = r.argv.count ? r.argv : @[ path ];

    // builtins: the kernel answers these itself (also when the package providing them is missing)
    if ([self looksBuiltin:resolved ?: path]) {
        NSString *what = resolved ?: path;
        NSArray *builtinArgv = argv;
        dispatch_async(_work, ^{
            NSMutableString *out = [NSMutableString string];
            int st = 0;
            BOOL handled = EKRunBuiltin(what, builtinArgv, out, &st);
            NSNumber *outFD = r.fds[@1];
            if (handled && outFD && out.length) {
                // written here, not on the kernel queue: the reader may wait for the process first
                NSData *d = [out dataUsingEncoding:NSUTF8StringEncoding];
                const uint8_t *b = d.bytes;
                size_t left = d.length;
                while (left) { ssize_t n = write(outFD.intValue, b, left); if (n <= 0) break; b += n; left -= (size_t)n; }
            }
            dispatch_async(self->_queue, ^{
                if (handled) {
                    [self finishBuiltin:r parent:parent path:what argv:builtinArgv output:out status:st completion:completion];
                } else {
                    [self spawnResolved:r parent:parent path:path resolved:resolved argv:builtinArgv completion:completion];
                }
            });
        });
        return;
    }
    [self spawnResolved:r parent:parent path:path resolved:resolved argv:argv completion:completion];
}

- (void)spawnResolved:(EKSpawnRequest *)r parent:(EKProcess *)parent path:(NSString *)path resolved:(NSString *)resolved
                 argv:(NSArray<NSString *> *)argv completion:(void (^)(EKProcess *, int))completion
{
    for (int depth = 0; resolved && depth < 4; depth++) {
        NSArray *bang = EKShebang(resolved);
        if (bang == nil) break;
        NSString *interp = [EKPaths resolveGuestPath:bang[0]];
        if (interp == nil) { resolved = nil; break; }
        NSMutableArray *a = [NSMutableArray arrayWithObject:bang[0]];
        if (bang.count > 1) [a addObject:bang[1]];
        // a jbroot interpreter is a roothide program: it adds the jbroot to absolute paths itself,
        // so the script goes to it in the jbroot's namespace ("/rootfs/…" for anything outside)
        NSString *scriptArg = path;
        NSString *jb = EKPaths.jbroot;
        if (jb && [interp hasPrefix:[jb stringByAppendingString:@"/"]]) {
            if ([resolved hasPrefix:[jb stringByAppendingString:@"/"]]) scriptArg = [resolved substringFromIndex:jb.length];
            else scriptArg = [@"/rootfs" stringByAppendingString:resolved];
        }
        [a addObject:scriptArg];
        if (argv.count > 1) [a addObjectsFromArray:[argv subarrayWithRange:NSMakeRange(1, argv.count - 1)]];
        argv = a;
        path = bang[0];
        resolved = interp;
    }
    BOOL isDir = NO;
    if (resolved == nil || ![NSFileManager.defaultManager fileExistsAtPath:resolved isDirectory:&isDir] || isDir) {
        EKCloseFDs(r.fds);
        completion(nil, resolved ? EACCES : ENOENT);
        return;
    }
    [self spawnPrepared:r parent:parent path:resolved argv:argv completion:completion];
}

- (BOOL)looksBuiltin:(NSString *)resolved
{
    static NSSet *names;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ names = [NSSet setWithArray:@[ @"launchctl", @"uicache", @"sbreload", @"ldrestart", @"killall", @"respring" ]]; });
    return [names containsObject:resolved.lastPathComponent];
}

- (void)finishBuiltin:(EKSpawnRequest *)r parent:(EKProcess *)parent path:(NSString *)resolved argv:(NSArray *)argv
               output:(NSString *)output status:(int)status completion:(void (^)(EKProcess *, int))completion
{
    EKCloseFDs(r.fds);
    EKProcess *p = r.isExec ? parent : (r.reserved ? _procs[@(r.reserved)] : [self newChildOf:parent]);
    if (p == nil) p = [self newChildOf:parent];
    p.path = resolved;
    p.argv = argv;
    if (!parent.quiet) EKLog(@"[%d %@] builtin: %@ → %d", p.pid, resolved.lastPathComponent, [argv componentsJoinedByString:@" "], status);
    p.quiet = YES;   // the line above has the status; no second "exit" line
    if (r.isExec) {
        // the caller exits after this; its status is the builtin's
        p.generation += 1;
        [self process:p exitedWithStatus:W_EXITCODE(status & 0xff, 0)];
    } else {
        p.state = EKProcRunning;
        [self process:p exitedWithStatus:W_EXITCODE(status & 0xff, 0)];
    }
    completion(p, 0);
}

- (void)spawnPrepared:(EKSpawnRequest *)r parent:(EKProcess *)parent path:(NSString *)resolved argv:(NSArray *)argv
           completion:(void (^)(EKProcess *, int))completion
{
    if (!EKSigner.shared.hasCertificate) {
        EKCloseFDs(r.fds);
        completion(nil, EPERM);
        return;
    }
    if (![EKSigner isMachO:resolved]) {
        EKCloseFDs(r.fds);
        completion(nil, ENOEXEC);
        return;
    }
    dispatch_async(_work, ^{
        BOOL bypass = NO;
        NSString *err = nil;
        NSString *bundle = EKAppBundleOf(resolved);
        if (bundle) {
            // an app: everything it may load (frameworks, plugins) is signed before it starts
            NSMutableArray *errors = [NSMutableArray array];
            NSUInteger n = [EKSigner.shared prepareTree:bundle errors:errors progress:nil];
            if (n || errors.count) EKLog(@"kernel: signed %lu files in %@%@", (unsigned long)n, bundle.lastPathComponent,
                                         errors.count ? [NSString stringWithFormat:@" (%lu failed: %@)", (unsigned long)errors.count, errors.firstObject] : @"");
        }
        BOOL ok = [EKSigner.shared prepareExecutable:resolved linkeditBypass:&bypass error:&err];
        dispatch_async(self->_queue, ^{
            if (!ok) {
                EKLog(@"kernel: cannot run %@: %@", resolved, err);
                EKCloseFDs(r.fds);
                completion(nil, ENOEXEC);
                return;
            }
            [self startProcess:r parent:parent path:resolved argv:argv bypass:bypass completion:completion];
        });
    });
}

- (void)startProcess:(EKSpawnRequest *)r parent:(EKProcess *)parent path:(NSString *)resolved argv:(NSArray *)argv
              bypass:(BOOL)bypass completion:(void (^)(EKProcess *, int))completion
{
    EKProcess *p = nil;
    pid_t oldReal = 0;
    if (r.isExec) {
        p = parent;
        oldReal = p.realPid;
    } else if (r.reserved) {
        p = _procs[@(r.reserved)];
        if (p == nil || p.state != EKProcReserved || p.ppid != parent.pid) p = nil;
    } else {
        p = [self newChildOf:parent];
    }
    if (p == nil) {
        EKCloseFDs(r.fds);
        completion(nil, ESRCH);
        return;
    }
    p.path = resolved;
    p.argv = argv;
    if (r.env) p.env = r.env;
    if (r.cwd) p.cwd = r.cwd;
    p.linkeditBypass = bypass;
    p.daemonLabel = r.daemonLabel;
    p.stdioLog = r.stdioLog;
    p.startTime = NSDate.date.timeIntervalSince1970;

    // credentials
    if (r.hasCreds) {
        p.uid = p.euid = p.suid = r.uid;
        p.gid = p.egid = p.sgid = r.gid;
    }
    if (r.resetIDs) { p.euid = p.uid; p.egid = p.gid; }
    ek_meta_t meta;
    ek_meta_read(resolved.fileSystemRepresentation, -1, false, EKPaths.jbroot.fileSystemRepresentation, &meta);
    if (meta.known && (meta.setid & S_ISUID)) { p.euid = meta.uid; p.suid = meta.uid; }
    if (meta.known && (meta.setid & S_ISGID)) { p.egid = meta.gid; p.sgid = meta.gid; }

    // process group / session
    if (r.setsid) { p.sid = p.pid; p.pgid = p.pid; }
    else if (r.pgroup == 0) p.pgid = p.pid;
    else if (r.pgroup > 0) p.pgid = r.pgroup;

    // descriptors
    NSMutableArray *targets = [NSMutableArray array], *fds = [NSMutableArray array];
    NSDictionary *given = r.fds ?: @{};
    for (NSNumber *t in [given.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        [targets addObject:t];
        [fds addObject:given[t]];
    }
    p.fdTargets = targets;
    p.fds = fds;

    // apps
    NSString *bundle = EKAppBundleOf(resolved);
    p.isApp = r.forceApp || bundle != nil;
    if (p.isApp && bundle) {
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[bundle stringByAppendingPathComponent:@"Info.plist"]];
        p.bundleID = info[@"CFBundleIdentifier"];
        p.bundlePath = bundle;
        p.home = [p.bundleID isEqualToString:@EK_SPRINGBOARD_ID] ? [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile"]
                                                                  : [EKPaths dataContainerForBundleID:p.bundleID ?: resolved];
        [NSFileManager.defaultManager createDirectoryAtPath:p.home withIntermediateDirectories:YES attributes:nil error:nil];
        if ([p.bundleID isEqual:@EK_SPRINGBOARD_ID]) {
            p.springBoardRun = NSUUID.UUID.UUIDString;
            p.env = EKEnvSet(p.env ?: @[], @{@"EK_SB_RUN":p.springBoardRun});
        }
        p.env = EKEnvSet(p.env ?: @[], @{
            @"HOME": p.home, @"CFFIXED_USER_HOME": p.home,
            @"TMPDIR": [[p.home stringByAppendingPathComponent:@"tmp"] stringByAppendingString:@"/"],
        });
    }
    p.tweaks = !EKEnvHas(p.env, @"DISABLE_TWEAKS=1") && !EKEnvHas(p.env, @"_SafeMode=1") && ![NSUserDefaults.standardUserDefaults boolForKey:@"EKTweaksDisabled"];

    p.quiet = EKEnvHas(p.env ?: @[], @"EK_LOG_QUIET=1");
    p.launchTime = NSDate.date.timeIntervalSince1970;
    // the user is written when it is not mobile, so a script that checks for root (roothide's patch.sh) can be followed
    if (!p.quiet) EKLog(@"[%d %@] %@ ← %d%@: %@", p.pid, p.name, r.isExec ? @"exec" : @"spawn", parent.pid,
                        p.euid != 501 ? [NSString stringWithFormat:@" as uid %u", p.euid] : @"", [argv componentsJoinedByString:@" "]);
    if (oldReal) [_byReal removeObjectForKey:@(oldReal)];
    [self launch:p completion:^(int error) {
        if (error) {
            EKLog(@"[%d %@] launch failed: %d", p.pid, p.name, error);
            for (NSNumber *fd in p.fds) close(fd.intValue);
            p.fds = nil;
            if (r.isExec) {
                [self process:p exitedWithStatus:W_EXITCODE(127, 0)];
            } else {
                [self->_procs removeObjectForKey:@(p.pid)];
            }
            completion(nil, error);
            return;
        }
        if (p.pendingSignal) {
            int sig = p.pendingSignal;
            p.pendingSignal = 0;
            [self deliverSignal:sig to:p];
        }
        if (p.isApp && self.appLaunchHandler) {
            EKAppLaunchHandler h = self.appLaunchHandler;
            dispatch_async(dispatch_get_main_queue(), ^{ h(p); });
        }
        completion(p, 0);
    }];
}

- (void)spawnPath:(NSString *)path argv:(NSArray<NSString *> *)argv env:(NSArray<NSString *> *)env cwd:(NSString *)cwd
              fds:(NSDictionary<NSNumber *, NSNumber *> *)fds parent:(EKProcess *)parent uid:(uid_t)uid gid:(gid_t)gid
       completion:(void (^)(EKProcess *, int))completion
{
    NSMutableDictionary *owned = [NSMutableDictionary dictionary];
    [fds enumerateKeysAndObjectsUsingBlock:^(NSNumber *t, NSNumber *fd, BOOL *stop) {
        int d = dup(fd.intValue);
        if (d >= 0) { fcntl(d, F_SETFD, FD_CLOEXEC); owned[t] = @(d); }
    }];
    for (int t = 0; t < 3; t++) {
        if (owned[@(t)] == nil) {
            int d = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (d >= 0) owned[@(t)] = @(d);
        }
    }
    EKSpawnRequest *r = [EKSpawnRequest new];
    r.path = path;
    r.argv = argv;
    r.env = env ?: [self defaultEnvForUID:uid];
    r.cwd = cwd ?: [self defaultCwdForUID:uid];
    r.fds = owned;
    r.hasCreds = YES;
    r.uid = uid;
    r.gid = gid;
    dispatch_async(_queue, ^{
        [self spawn:r parent:parent ?: self->_init completion:^(EKProcess *p, int error) {
            if (completion) completion(p, error);
        }];
    });
}

// Programs in the jbroot translate absolute paths into the jbroot themselves (libroothide adds
// the jbroot to every absolute path that does not start with /rootfs), so the environment they
// get speaks in the bootstrap's own paths, like the real roothide's. Only the working directory is
// a real path: the guest runtime changes into it before any roothide code runs.
- (NSArray<NSString *> *)defaultEnvForUID:(uid_t)uid
{
    return @[
        @"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        uid == 0 ? @"HOME=/var/root" : @"HOME=/var/mobile",
        uid == 0 ? @"USER=root" : @"USER=mobile",
        uid == 0 ? @"LOGNAME=root" : @"LOGNAME=mobile",
        @"SHELL=/bin/sh",
        @"TERM=xterm-256color",
        @"LANG=en_US.UTF-8",
        @"TMPDIR=/tmp",
    ];
}

- (NSString *)defaultCwdForUID:(uid_t)uid
{
    NSString *jb = EKPaths.jbroot;
    NSString *home = jb ? [jb stringByAppendingPathComponent:uid == 0 ? @"var/root" : @"var/mobile"]
                        : [EKPaths.rootfs stringByAppendingPathComponent:uid == 0 ? @"var/root" : @"var/mobile"];
    [NSFileManager.defaultManager createDirectoryAtPath:home withIntermediateDirectories:YES attributes:nil error:nil];
    return home;
}

#pragma mark Requests: who is asking

- (void)sync:(dispatch_block_t)block
{
    if (dispatch_get_specific(&kEKKernelQueueKey)) block();
    else dispatch_sync(_queue, block);
}

// The process a request acts for: its sender, or the fork() child the sender is emulating.
- (EKProcess *)actorFor:(EKRequest *)req
{
    EKProcess *caller = _byReal[@(req.realPid)];
    if (caller == nil) return nil;
    int64_t as = ek_dict_int((__bridge CFDictionaryRef)req.body, EK_REQ_AS, 0);
    if (as <= 0 || as == caller.pid) return caller;
    EKProcess *t = _procs[@(as)];
    if ([self isEmulated:t by:caller]) return t;
    return caller;
}

// Is `p` a fork() child (or grandchild…) that `emulator` is still running inside its own process?
- (BOOL)isEmulated:(EKProcess *)p by:(EKProcess *)emulator
{
    for (EKProcess *q = p; q; q = self->_procs[@(q.ppid)]) {
        if (q == emulator) return q != p;
        if (q.state != EKProcReserved) return NO;
    }
    return NO;
}

- (EKProcess *)realCallerOf:(EKRequest *)req
{
    return _byReal[@(req.realPid)];
}

#pragma mark Requests: processes

- (void)opForkReserve:(EKRequest *)req
{
    EKProcess *parent = req.caller;
    if (parent == nil) { [req fail:ESRCH]; return; }
    EKProcess *c = [self newChildOf:parent];
    if (c.pid < 0) { [_procs removeObjectForKey:@(c.pid)]; [req fail:EAGAIN]; return; }
    c.state = EKProcReserved;
    c.realPid = 0;
    c.bundleID = parent.bundleID;
    c.bundlePath = parent.bundlePath;
    c.home = parent.home;
    c.startTime = NSDate.date.timeIntervalSince1970;
    [req reply:@{ @"pid": @(c.pid) }];
}

- (void)opSpawn:(EKRequest *)req
{
    EKProcess *caller = req.caller;
    NSDictionary *b = req.body;
    NSArray *targets = [b[@"fdTargets"] isKindOfClass:NSArray.class] ? b[@"fdTargets"] : @[];
    NSArray<NSNumber *> *ports = req.ports;
    req.ports = nil;
    NSMutableDictionary<NSNumber *, NSNumber *> *fds = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < ports.count; i++) {
        mach_port_t port = ports[i].unsignedIntValue;
        int fd = fileport_makefd(port);
        mach_port_deallocate(mach_task_self(), port);
        if (fd < 0 || i >= targets.count) { if (fd >= 0) close(fd); continue; }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        NSNumber *t = targets[i];
        if (fds[t]) close(fds[t].intValue);
        fds[t] = @(fd);
    }
    NSString *path = b[@"path"];
    if (caller == nil || ![path isKindOfClass:NSString.class]) {
        EKCloseFDs(fds);
        [req fail:caller ? EINVAL : ESRCH];
        return;
    }
    EKSpawnRequest *r = [EKSpawnRequest new];
    r.path = path;
    r.argv = [b[@"argv"] isKindOfClass:NSArray.class] ? b[@"argv"] : @[ path ];
    r.env = [b[@"env"] isKindOfClass:NSArray.class] ? b[@"env"] : caller.env;
    r.cwd = [b[@"cwd"] isKindOfClass:NSString.class] ? b[@"cwd"] : caller.cwd;
    r.fds = fds;
    r.pgroup = b[@"pgroup"] ? [b[@"pgroup"] intValue] : -1;
    r.setsid = [b[@"setsid"] boolValue];
    r.resetIDs = [b[@"resetids"] boolValue];
    r.isExec = [b[@"exec"] boolValue];
    // posix_spawnattr_set_persona_uid_np/_gid_np: how Sileo and Zebra run apt/dpkg as root. As on a
    // jailbroken device, it takes root or the persona-mgmt entitlement the program was signed with.
    if (b[@"personaUID"] || b[@"personaGID"]) {
        BOOL allowed = caller.euid == 0 ||
            [[EKSigner.shared entitlementsForPath:caller.path][@"com.apple.private.persona-mgmt"] boolValue];
        if (allowed) {
            r.hasCreds = YES;
            r.uid = b[@"personaUID"] ? (uid_t)[b[@"personaUID"] intValue] : caller.uid;
            r.gid = b[@"personaGID"] ? (gid_t)[b[@"personaGID"] intValue] : caller.gid;
        } else {
            EKLog(@"[%d %@] persona refused: no com.apple.private.persona-mgmt", caller.pid, caller.name);
        }
    }
    r.reserved = [b[@"reserved"] intValue];
    if (r.reserved && ![self isEmulated:_procs[@(r.reserved)] by:[self realCallerOf:req]] && _procs[@(r.reserved)].ppid != caller.pid) {
        EKCloseFDs(fds);
        [req fail:ESRCH];
        return;
    }
    if (r.isExec && caller.state == EKProcReserved) {
        // exec() inside an emulated fork() child: the child becomes a real process
        r.isExec = NO;
        r.reserved = caller.pid;
        caller = _procs[@(caller.ppid)] ?: _init;
    }
    [self spawn:r parent:caller completion:^(EKProcess *p, int error) {
        if (error) [req fail:error];
        else [req reply:@{ @"pid": @(p.pid) }];
    }];
}

- (void)opChildExit:(EKRequest *)req
{
    EKProcess *real = [self realCallerOf:req];
    EKProcess *c = _procs[@(ek_dict_int((__bridge CFDictionaryRef)req.body, "pid", 0))];
    if (real == nil || c == nil || ![self isEmulated:c by:real]) { [req fail:ESRCH]; return; }
    int status = (int)ek_dict_int((__bridge CFDictionaryRef)req.body, "status", 0);
    c.state = EKProcRunning;   // it did run (inside its parent)
    [self process:c exitedWithStatus:status];
    [req reply:nil];
}

- (void)opExit:(EKRequest *)req
{
    EKProcess *p = [self realCallerOf:req];
    if (p == nil) { [req fail:ESRCH]; return; }
    int status = (int)ek_dict_int((__bridge CFDictionaryRef)req.body, "status", 0);
    [req reply:nil];
    [self process:p exitedWithStatus:status];
}

- (BOOL)child:(EKProcess *)c matches:(pid_t)pid parent:(EKProcess *)parent
{
    if (c.ppid != parent.pid) return NO;
    if (pid > 0) return c.pid == pid;
    if (pid == -1) return YES;
    if (pid == 0) return c.pgid == parent.pgid;
    return c.pgid == -pid;
}

- (void)reap:(EKProcess *)p
{
    if (_procs[@(p.pid)] == p) [_procs removeObjectForKey:@(p.pid)];
    [_exitBlocks removeObjectForKey:@(p.pid)];
}

- (void)opWait:(EKRequest *)req
{
    EKProcess *parent = req.caller;
    if (parent == nil) { [req fail:ECHILD]; return; }
    pid_t pid = (pid_t)ek_dict_int((__bridge CFDictionaryRef)req.body, "pid", -1);
    int options = (int)ek_dict_int((__bridge CFDictionaryRef)req.body, "options", 0);
    BOOL any = NO;
    for (EKProcess *c in _procs.allValues) {
        if (![self child:c matches:pid parent:parent]) continue;
        any = YES;
        if (c.state == EKProcZombie) {
            [self reap:c];
            [req reply:@{ @"pid": @(c.pid), @"status": @(c.waitStatus) }];
            return;
        }
    }
    if (!any) { [req fail:ECHILD]; return; }
    if (options & WNOHANG) { [req reply:@{ @"pid": @0, @"status": @0 }]; return; }
    EKWait *w = [EKWait new];
    w.request = req;
    w.pid = pid;
    w.options = options;
    NSMutableArray *list = _waits[@(parent.pid)] ?: (_waits[@(parent.pid)] = [NSMutableArray array]);
    [list addObject:w];
}

// A child of `parent` became a zombie: answers the first wait that wants it.
- (BOOL)answerWaitsOf:(EKProcess *)parent child:(EKProcess *)c
{
    NSMutableArray<EKWait *> *list = _waits[@(parent.pid)];
    for (EKWait *w in [list copy]) {
        if (![self child:c matches:w.pid parent:parent]) continue;
        [list removeObject:w];
        if (list.count == 0) [_waits removeObjectForKey:@(parent.pid)];
        [self reap:c];
        [w.request reply:@{ @"pid": @(c.pid), @"status": @(c.waitStatus) }];
        return YES;
    }
    return NO;
}

// An unexplained extension loss is also reported as SIGKILL. Only undo the
// current launch's increment when we requested that signal or saw exit(0).
static void EKFinishSpringBoardRun(EKProcess *p, int status)
{
    if (!p.springBoardRun.length || !p.home.length) return;
    BOOL clean = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    BOOL requested = WIFSIGNALED(status) && WTERMSIG(status) == p.lastSignal &&
                     (p.lastSignal == SIGKILL || p.lastSignal == SIGTERM);
    if (!clean && !requested) return;
    NSString *dir = [p.home stringByAppendingPathComponent:@"Library/SpringBoard"];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *file in [fm contentsOfDirectoryAtPath:dir error:nil]) {
        if (![file hasPrefix:@".escapist-"] || ![file hasSuffix:@"-in-progress"]) continue;
        NSString *path = [dir stringByAppendingPathComponent:file];
        NSString *record = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        if (![record hasSuffix:[@" " stringByAppendingString:p.springBoardRun]]) continue;
        NSInteger prior = record.integerValue - 1;
        BOOL ok = prior > 0 ? [[@(prior) stringValue] writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil]
                            : [fm removeItemAtPath:path error:nil];
        EKLog(@"springboard: %@ %@ prior=%ld", ok ? @"rolled back" : @"cannot roll back", file, (long)prior);
    }
}

- (void)process:(EKProcess *)p exitedWithStatus:(int)status
{
    if (p.state == EKProcZombie || _procs[@(p.pid)] != p || p == _init) return;
    EKFinishSpringBoardRun(p, status);
    // A script may ignore a failed postinst and exit 0. Preserve the first failure before
    // wait/reparenting removes its ancestry. An extension lost without an exit RPC reports SIGKILL.
    if (WIFSIGNALED(status) && p.state != EKProcReserved &&
        [@[@"sh", @"dash", @"bash"] containsObject:p.path.lastPathComponent]) {
        NSString *failure = [NSString stringWithFormat:@"[shell failure: %d %@ signal %d]", p.pid, p.name, WTERMSIG(status)];
        for (EKProcess *q = p; q && q != _init; q = _procs[@(q.ppid)])
            if (!q.shellFailure) q.shellFailure = failure;
    }
    p.state = EKProcZombie;
    p.waitStatus = status;
    if (p.realPid && _byReal[@(p.realPid)] == p) [_byReal removeObjectForKey:@(p.realPid)];
    if (p.token && _byToken[p.token] == p) [_byToken removeObjectForKey:p.token];
    if (p.requestID) [_slotsByRequest removeObjectForKey:p.requestID];
    for (NSNumber *fd in p.fds) close(fd.intValue);
    p.fds = nil;
    p.extension = nil;
    p.fbProcess = nil;
    double ran = p.launchTime > 0 ? NSDate.date.timeIntervalSince1970 - p.launchTime : 0;
    if (WIFSIGNALED(status)) EKLog(@"[%d %@] killed by signal %d (%s) after %.2f s", p.pid, p.name, WTERMSIG(status), strsignal(WTERMSIG(status)), ran);
    else if (!p.quiet || WEXITSTATUS(status) != 0) EKLog(@"[%d %@] exit %d (%.2f s)", p.pid, p.name, WEXITSTATUS(status), ran);

    // the waits it was making itself
    for (EKWait *w in _waits[@(p.pid)]) [w.request fail:EINTR];
    [_waits removeObjectForKey:@(p.pid)];
    // fork() children it was still running inside itself end with it (they were never a
    // process of their own; a SIGPIPE in dpkg-deb left them listed forever, build 41388cee03ee)
    for (EKProcess *c in _procs.allValues) {
        if (c.ppid == p.pid && c.state == EKProcReserved) [self process:c exitedWithStatus:status];
    }
    // its children go to init
    for (EKProcess *c in _procs.allValues) {
        if (c.ppid != p.pid) continue;
        c.ppid = 1;
        if (c.state == EKProcZombie) [self reap:c];
    }
    NSArray *blocks = _exitBlocks[@(p.pid)];
    [_exitBlocks removeObjectForKey:@(p.pid)];
    for (void (^b)(EKProcess *) in blocks) b(p);
    [EKLaunchd.shared processExited:p];
    [EKTTYs.shared processExited:p];
    [EKNowPlaying.shared processExited:p];
    if ([p.path.lastPathComponent isEqualToString:@"dpkg"]) [self afterPackageChanges];
    if (p.isApp && self.appExitHandler) {
        void (^h)(EKProcess *) = self.appExitHandler;
        dispatch_async(dispatch_get_main_queue(), ^{ h(p); });
    }
    EKProcess *parent = _procs[@(p.ppid)];
    if (parent == nil || parent == _init) { [self reap:p]; return; }
    [self answerWaitsOf:parent child:p];
    if (parent.state == EKProcRunning) [self deliverSignal:SIGCHLD to:parent];
}

- (void)whenExited:(EKProcess *)p run:(void (^)(EKProcess *))block
{
    [self sync:^{
        if (p.state == EKProcZombie || self->_procs[@(p.pid)] != p) { block(p); return; }
        NSMutableArray *list = self->_exitBlocks[@(p.pid)] ?: (self->_exitBlocks[@(p.pid)] = [NSMutableArray array]);
        [list addObject:[block copy]];
    }];
}

- (NSArray<EKProcess *> *)processGroup:(pid_t)pgid
{
    NSMutableArray *a = [NSMutableArray array];
    for (EKProcess *p in _procs.allValues) if (p.pgid == pgid && p != _init && p.state != EKProcZombie) [a addObject:p];
    return a;
}

// dpkg ran: links packages installed, apps they added
- (void)afterPackageChanges
{
    static dispatch_block_t pending;
    if (pending) dispatch_block_cancel(pending);
    pending = dispatch_block_create(0, ^{
        NSUInteger n = [EKPaths repairAbsoluteLinks];
        if (n) EKLog(@"kernel: made %lu absolute links in the jbroot relative", (unsigned long)n);
        [EKApps.shared rescan];
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), _work, pending);
}

#pragma mark Signals

- (void)deliverSignal:(int)sig to:(EKProcess *)t
{
    if (sig <= 0 || sig >= NSIG || t == nil || t == _init || t.state == EKProcZombie) return;
    if (t.state == EKProcReserved) return;   // runs inside its parent until it execs or exits
    id ext = t.extension;
    if (ext == nil) {
        if (sig != SIGCHLD && sig != SIGWINCH && sig != SIGURG) t.pendingSignal = sig;
        return;
    }
    if (sig == SIGKILL || sig == SIGTERM || sig == SIGINT || sig == SIGHUP || sig == SIGQUIT) t.lastSignal = sig;
    static dispatch_queue_t sq;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ sq = dispatch_queue_create("escapist.kernel.signal", DISPATCH_QUEUE_SERIAL); });
    dispatch_async(sq, ^{
        @try { [ext _kill:sig]; } @catch (__unused NSException *e) {}
    });
}

- (void)opKill:(EKRequest *)req
{
    EKProcess *caller = req.caller;
    pid_t pid = (pid_t)ek_dict_int((__bridge CFDictionaryRef)req.body, "pid", 0);
    int sig = (int)ek_dict_int((__bridge CFDictionaryRef)req.body, "sig", 0);
    if (sig < 0 || sig >= NSIG) { [req fail:EINVAL]; return; }
    NSMutableArray<EKProcess *> *targets = [NSMutableArray array];
    if (pid > 0) {
        EKProcess *t = _procs[@(pid)];
        if (t && t.state != EKProcZombie) [targets addObject:t];
        else if (t) { [req reply:nil]; return; }   // signalling a zombie succeeds
    } else if (pid == 0) {
        [targets addObjectsFromArray:[self processGroup:caller ? caller.pgid : 1]];
    } else if (pid == -1) {
        for (EKProcess *t in _procs.allValues) if (t != _init && t != caller && t.state != EKProcZombie) [targets addObject:t];
    } else {
        [targets addObjectsFromArray:[self processGroup:-pid]];
    }
    if (pid > 0 && pid == 1) { [req reply:nil]; return; }
    if (targets.count == 0) { [req fail:ESRCH]; return; }
    if (caller && caller.euid != 0) {
        for (EKProcess *t in targets) {
            if (t.uid != caller.uid && t.uid != caller.euid && t.suid != caller.uid && t.suid != caller.euid) {
                [req fail:EPERM];
                return;
            }
        }
    }
    for (EKProcess *t in targets) [self deliverSignal:sig to:t];
    [req reply:nil];
}

- (void)kill:(pid_t)pid signal:(int)sig
{
    dispatch_async(_queue, ^{
        NSArray *targets = pid > 0 ? (self->_procs[@(pid)] ? @[ self->_procs[@(pid)] ] : @[]) : [self processGroup:-pid];
        for (EKProcess *t in targets) [self deliverSignal:sig to:t];
    });
}

#pragma mark Requests: identity

- (NSDictionary *)describe:(EKProcess *)t
{
    NSMutableDictionary *d = [@{
        @"pid": @(t.pid), @"ppid": @(t.ppid), @"pgid": @(t.pgid), @"sid": @(t.sid),
        @"uid": @(t.uid), @"euid": @(t.euid), @"suid": @(t.suid), @"gid": @(t.gid), @"egid": @(t.egid), @"sgid": @(t.sgid),
        @"realpid": @(t.realPid), @"path": t.path ?: @"", @"name": t.name ?: @"", @"argv": t.argv ?: @[],
        @"cwd": t.cwd ?: @"/", @"state": @(t.state), @"start": @(t.startTime), @"app": @(t.isApp),
    } mutableCopy];
    if (t.bundleID) d[@"bundleId"] = t.bundleID;
    if (t.bundlePath) d[@"bundlePath"] = t.bundlePath;
    return d;
}

- (void)opProcGet:(EKRequest *)req
{
    NSDictionary *b = req.body;
    EKProcess *t = nil;
    if (b[@"realpid"]) {
        pid_t rp = [b[@"realpid"] intValue];
        t = _byReal[@(rp)];
        if (t == nil && rp == getpid()) t = _init;
    } else {
        pid_t pid = [b[@"pid"] intValue];
        t = pid == 0 ? req.caller : _procs[@(pid)];
        if (t == nil && [b[@"orreal"] boolValue]) t = _byReal[@(pid)];
    }
    if (t == nil) { [req fail:ESRCH]; return; }
    [req reply:[self describe:t]];
}

- (void)opProcList:(EKRequest *)req
{
    NSMutableArray *pids = [NSMutableArray array];
    for (EKProcess *p in _procs.allValues) if (p.state != EKProcReserved) [pids addObject:@(p.pid)];
    [pids sortUsingSelector:@selector(compare:)];
    [req reply:@{ @"pids": pids }];
}

- (void)opSetpgid:(EKRequest *)req
{
    EKProcess *caller = req.caller;
    if (caller == nil) { [req fail:ESRCH]; return; }
    pid_t pid = (pid_t)ek_dict_int((__bridge CFDictionaryRef)req.body, "pid", 0);
    pid_t pgid = (pid_t)ek_dict_int((__bridge CFDictionaryRef)req.body, "pgid", 0);
    EKProcess *t = pid == 0 ? caller : _procs[@(pid)];
    if (t == nil || (t != caller && t.ppid != caller.pid)) { [req fail:ESRCH]; return; }
    if (pgid < 0) { [req fail:EINVAL]; return; }
    if (t.sid == t.pid && t.pgid == t.pid && pgid != t.pid && pgid != 0) { [req fail:EPERM]; return; }
    t.pgid = pgid == 0 ? t.pid : pgid;
    [req reply:nil];
}

- (void)opSetsid:(EKRequest *)req
{
    EKProcess *caller = req.caller;
    if (caller == nil) { [req fail:ESRCH]; return; }
    if (caller.pgid == caller.pid) {
        BOOL others = NO;
        for (EKProcess *p in [self processGroup:caller.pid]) if (p != caller) { others = YES; break; }
        if (others || caller.sid == caller.pid) { [req fail:EPERM]; return; }
    }
    caller.sid = caller.pid;
    caller.pgid = caller.pid;
    [req reply:@{ @"ret": @(caller.sid) }];
}

- (void)opSetcred:(EKRequest *)req
{
    EKProcess *t = req.caller;
    if (t == nil) { [req fail:ESRCH]; return; }
    CFDictionaryRef b = (__bridge CFDictionaryRef)req.body;
    int64_t nu = ek_dict_int(b, "uid", -1), ne = ek_dict_int(b, "euid", -1), ns = ek_dict_int(b, "suid", -1);
    int64_t gu = ek_dict_int(b, "gid", -1), ge = ek_dict_int(b, "egid", -1), gs = ek_dict_int(b, "sgid", -1);
    if (t.euid != 0) {
        BOOL (^okU)(int64_t) = ^BOOL(int64_t v) { return v < 0 || v == t.uid || v == t.euid || v == t.suid; };
        BOOL (^okG)(int64_t) = ^BOOL(int64_t v) { return v < 0 || v == t.gid || v == t.egid || v == t.sgid; };
        if (!okU(nu) || !okU(ne) || !okU(ns) || !okG(gu) || !okG(ge) || !okG(gs)) { [req fail:EPERM]; return; }
    }
    if (nu >= 0) t.uid = (uid_t)nu;
    if (ne >= 0) t.euid = (uid_t)ne;
    if (ns >= 0) t.suid = (uid_t)ns;
    if (gu >= 0) t.gid = (gid_t)gu;
    if (ge >= 0) t.egid = (gid_t)ge;
    if (gs >= 0) t.sgid = (gid_t)gs;
    [req reply:@{ @"uid": @(t.uid), @"euid": @(t.euid), @"suid": @(t.suid), @"gid": @(t.gid), @"egid": @(t.egid), @"sgid": @(t.sgid) }];
}

- (void)opEntitlement:(EKRequest *)req
{
    NSDictionary *b = req.body;
    EKProcess *t = nil;
    if (b[@"realpid"]) t = _byReal[b[@"realpid"]];
    else {
        pid_t pid = [b[@"pid"] intValue];
        t = pid == 0 ? req.caller : (_procs[@(pid)] ?: _byReal[@(pid)]);
    }
    if (t == nil || t == _init) { [req fail:ESRCH]; return; }
    NSString *path = t.path;
    NSString *key = [b[@"key"] isKindOfClass:NSString.class] ? b[@"key"] : nil;
    dispatch_async(_work, ^{
        NSDictionary *ents = [EKSigner.shared entitlementsForPath:path] ?: @{};
        id value = key ? ents[key] : ents;
        [req reply:value ? @{ @"value": value } : @{}];
    });
}

#pragma mark Requests: code, services, terminals

- (void)opPrepare:(EKRequest *)req
{
    NSString *path = [self stringArg:req key:"path"];
    if (path.length == 0) { [req fail:EINVAL]; return; }
    char real[PATH_MAX];
    if (realpath(path.fileSystemRepresentation, real) == NULL) { [req fail:ENOENT]; return; }
    NSString *resolved = @(real);
    if (![resolved hasPrefix:EKPaths.base] && ![resolved hasPrefix:[@"/private" stringByAppendingString:EKPaths.base]]) {
        [req reply:nil];   // outside Escapist's own files: nothing to prepare (system libraries)
        return;
    }
    dispatch_async(_work, ^{
        NSString *err = nil;
        BOOL ok = [EKSigner.shared prepareLibrary:resolved error:&err];
        if (!ok) EKLog(@"kernel: cannot prepare %@: %@", resolved, err);
        [req reply:ok ? nil : @{ @"errno": @(EACCES), @"error": err ?: @"" }];
    });
}

- (void)opSvcRegister:(EKRequest *)req
{
    NSString *name = [self stringArg:req key:"name"];
    if (name.length == 0 || req.ports.count == 0 || req.caller == nil) { [req fail:EINVAL]; return; }
    mach_port_t port = req.ports.firstObject.unsignedIntValue;
    req.ports = [req.ports subarrayWithRange:NSMakeRange(1, req.ports.count - 1)];
    [EKLaunchd.shared registerService:name port:port owner:req.caller];
    [req reply:nil];
}

- (void)opOpenpty:(EKRequest *)req
{
    [EKTTYs.shared openpty:req];
}

- (void)opLog:(EKRequest *)req
{
    NSString *line = [self stringArg:req key:"line"];
    EKProcess *p = req.caller;
    if (line) EKLog(@"[%d %@] %@", p.pid, p.name ?: @"?", line);
    [req reply:nil];
}

#pragma mark Requests: apps and the shell

/// Delete App from the home screen. Only for an app that no package owns (an imported .ipa): a
/// package's app is removed with its package (Sileo / Zebra), or dpkg's records would go wrong.
- (void)opUninstall:(EKRequest *)req
{
    if (![req.caller.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) { [req fail:EPERM]; return; }
    NSString *bid = [req.body[@"bundleId"] isKindOfClass:NSString.class] ? req.body[@"bundleId"] : nil;
    EKApp *app = bid ? [EKApps.shared appWithID:bid] : nil;
    if (app == nil || app.path.length == 0) { [req reply:@{ @"refused": @"Escapist itself cannot be deleted here." }]; return; }
    NSString *jb = EKPaths.jbroot;
    NSString *rel = [@"/Applications" stringByAppendingPathComponent:app.path.lastPathComponent];
    NSString *info = [jb stringByAppendingPathComponent:@"var/lib/dpkg/info"];
    for (NSString *n in [NSFileManager.defaultManager contentsOfDirectoryAtPath:info error:nil]) {
        if (![n.pathExtension isEqualToString:@"list"]) continue;
        NSString *list = [NSString stringWithContentsOfFile:[info stringByAppendingPathComponent:n] encoding:NSUTF8StringEncoding error:nil];
        for (NSString *line in [list componentsSeparatedByString:@"\n"]) {
            if (![line isEqualToString:rel]) continue;
            NSString *pkg = n.stringByDeletingPathExtension;
            EKLog(@"uninstall: %@ belongs to the package %@; not deleted", bid, pkg);
            [req reply:@{ @"refused": [NSString stringWithFormat:@"“%@” was installed by the package %@. Remove it with Sileo or Zebra.", app.name, pkg] }];
            return;
        }
    }
    EKProcess *running = [self processForBundleID:bid];
    if (running) [self kill:running.pid signal:SIGKILL];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = NSFileManager.defaultManager;
        NSError *err = nil;
        BOOL ok = [fm removeItemAtPath:app.path error:&err];
        if (ok) {
            [EKApps.shared setBadge:nil forBundleID:bid];
            if (app.dataPath.length && ![fm removeItemAtPath:app.dataPath error:&err] &&
                !([err.domain isEqual:NSCocoaErrorDomain] && err.code == NSFileNoSuchFileError)) {
                ok = NO;
                err = [NSError errorWithDomain:NSCocoaErrorDomain code:err.code userInfo:@{
                    NSLocalizedDescriptionKey: [NSString stringWithFormat:@"App removed, but its data could not be deleted: %@", err.localizedDescription]
                }];
            }
        }
        EKLog(@"uninstall: %@ %@", bid, ok ? @"deleted" : err.localizedDescription);
        [EKApps.shared rescan];
        dispatch_async(self.queue, ^{
            if (ok) [req reply:nil];
            else [req reply:@{ @"refused": err.localizedDescription ?: @"The app could not be deleted." }];
        });
    });
}

- (void)opBadge:(EKRequest *)req
{
    NSString *bid = req.caller.bundleID;
    if (bid.length == 0) { [req fail:ESRCH]; return; }
    NSDictionary *b = req.body ?: @{};
    if ([b[@"get"] boolValue]) {
        id v = [EKApps.shared badgeForBundleID:bid];
        [req reply:v ? @{ @"value": v } : @{}];
        return;
    }
    [EKApps.shared setBadge:b[@"value"] forBundleID:bid];
    [req reply:nil];
}

- (void)opApps:(EKRequest *)req
{
    NSInteger gen = (NSInteger)ek_dict_int((__bridge CFDictionaryRef)req.body, "generation", -1);
    [EKApps.shared answer:req newerThan:gen];
}

- (void)opOpenApp:(EKRequest *)req
{
    NSString *bid = [self stringArg:req key:"bundleId"];
    NSString *url = [self stringArg:req key:"url"];
    if (bid.length == 0 && url.length) bid = [EKApps.shared bundleIDForURL:url];
    if (bid.length == 0) { [req fail:ENOENT]; return; }
    if (![bid isEqualToString:@EK_LOADER_BUNDLE_ID] && [EKApps.shared appWithID:bid] == nil) { [req fail:ENOENT]; return; }
    if ([req.caller.bundleID isEqual:@EK_SPRINGBOARD_ID]) {
        NSDictionary *shortcut = req.body[@"shortcut"];
        if ([shortcut isKindOfClass:NSDictionary.class] && ![bid isEqual:@EK_LOADER_BUNDLE_ID]) {
            NSString *dir = [[EKPaths dataContainerForBundleID:bid] stringByAppendingPathComponent:@"Library/Caches"];
            [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            if (![@{@"shortcut":shortcut, @"app":bid, @"time":@(CFAbsoluteTimeGetCurrent())}
                  writeToFile:[dir stringByAppendingPathComponent:@EK_OPEN_URL_FILE] atomically:YES]) { [req fail:EIO]; return; }
            notify_post([@EK_NOTE_OPEN_URL stringByAppendingString:bid].UTF8String);
        }
        void (^h)(NSString *, NSDictionary *) = self.shellActionHandler;
        NSString *rect = [self stringArg:req key:"iconRect"] ?: @"";
        if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(@"origin", @{@"app":bid, @"rect":rect, @"caller":@EK_SPRINGBOARD_ID}); });
    }
    [req reply:nil];
    [self openApplication:bid url:url];
}

// Main queue only. Reading the host's UIKit data must not block the kernel queue.
static NSDictionary *EKHostStatusData(void)
{
    static UIView *bar;
    static __weak UIStatusBarManager *owner;
    static id local;
    static dispatch_once_t once;
    @try {
        Class cls = NSClassFromString(@"UIStatusBar_Modern");
        if (!bar && [cls isSubclassOfClass:UIView.class])
            bar = [[cls alloc] initWithFrame:CGRectMake(0, 0, UIScreen.mainScreen.bounds.size.width, 44)];
        NSString *route = nil;
        id data = EKStatusRead(bar, NO, &route);
        Class dataClass = NSClassFromString(@"_UIStatusBarData");
        id legacy = data, current = nil, aggregate = nil;
        if (!EKStatusTime(data)) {
            // Keep the scene's local bar alive between requests so UIKit can populate it.
            for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
                if (![scene isKindOfClass:UIWindowScene.class] || scene.activationState != UISceneActivationStateForegroundActive) continue;
                UIStatusBarManager *manager = ((UIWindowScene *)scene).statusBarManager;
                if (manager != owner || !local) {
                    owner = manager;
                    local = EKStatusObject(manager, @"createLocalStatusBar");
                }
                id inner = EKStatusObject(local, @"statusBar") ?: local;
                current = EKStatusObject(inner, @"currentData");
                aggregate = EKStatusObject(inner, @"currentAggregatedData");
                if ([aggregate isKindOfClass:dataClass] && EKStatusTime(aggregate)) {
                    data = aggregate; route = @"scene aggregate"; break;
                }
                if ([current isKindOfClass:dataClass] && EKStatusTime(current)) {
                    data = current; route = @"scene current"; break;
                }
            }
        }
        NSError *error = nil;
        NSData *bytes = [data isKindOfClass:dataClass] ?
            [NSKeyedArchiver archivedDataWithRootObject:data requiringSecureCoding:YES error:&error] : nil;
        dispatch_once(&once, ^{
            EKLog(@"status bar: host %@ bytes=%lu error=%@ legacy[%@] scene=%@ current[%@] aggregate[%@]",
                  route, (unsigned long)bytes.length, error.domain, EKStatusFields(legacy), [local class],
                  EKStatusFields(current), EKStatusFields(aggregate));
        });
        return @{@"data": bytes ?: NSData.data, @"route": route ?: @"none", @"error": error.domain ?: @""};
    } @catch (NSException *e) {
        return @{@"error": e.name};
    }
}

- (void)opShell:(EKRequest *)req
{
    NSString *action = [self stringArg:req key:"action"] ?: @"";
    if ([action isEqualToString:@"first-window"]) {
        if (req.caller.isApp) req.caller.firstWindowReady = YES;
        [req reply:nil];
        return;
    }
    if ([action isEqualToString:@"statusbar-data"]) {
        if (![req.caller.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) { [req fail:EPERM]; return; }
        dispatch_async(dispatch_get_main_queue(), ^{
            NSDictionary *result = EKHostStatusData();
            dispatch_async(self->_queue, ^{ [req reply:result]; });
        });
        return;
    }
    NSMutableDictionary *body = [req.body ?: @{} mutableCopy];
    if (req.caller.bundleID) body[@"caller"] = req.caller.bundleID;   // who asked (the status bar is SpringBoard's only)
    [req reply:nil];
    void (^h)(NSString *, NSDictionary *) = self.shellActionHandler;
    if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(action, body); });
}

- (void)opSBInfo:(EKRequest *)req
{
    NSMutableArray *running = [NSMutableArray array];
    for (EKProcess *p in _procs.allValues) {
        if (p.isApp && p.bundleID && p.state != EKProcZombie && ![p.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) [running addObject:p.bundleID];
    }
    NSString *wallpaper = [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile/Library/SpringBoard/Wallpaper.jpg"];
    NSMutableDictionary *d = [@{ @"running": running, @"loader": @EK_LOADER_BUNDLE_ID,
                                 @"tweaks": @(![NSUserDefaults.standardUserDefaults boolForKey:@"EKTweaksDisabled"]) } mutableCopy];
    if ([NSFileManager.defaultManager fileExistsAtPath:wallpaper]) d[@"wallpaper"] = wallpaper;
    d[@"blur"] = @([NSUserDefaults.standardUserDefaults boolForKey:@"EKBlurWallpaper"]);
    d[@"gestureOnly"] = @([NSUserDefaults.standardUserDefaults boolForKey:@"EKGestureOnly"]);
    if (EKPaths.jbroot) d[@"jbroot"] = EKPaths.jbroot;
    [req reply:d];
}

#pragma mark Public helpers

- (EKProcess *)processForPid:(pid_t)pid
{
    __block EKProcess *p = nil;
    [self sync:^{ p = self->_procs[@(pid)]; }];
    return p;
}

- (EKProcess *)processForBundleID:(NSString *)bundleID
{
    __block EKProcess *found = nil;
    [self sync:^{
        for (EKProcess *p in self->_procs.allValues) {
            if (p.isApp && p.state != EKProcZombie && [p.bundleID isEqualToString:bundleID]) { found = p; break; }
        }
    }];
    return found;
}

- (NSArray<EKProcess *> *)allProcesses
{
    __block NSArray *a = nil;
    [self sync:^{
        a = [self->_procs.allValues sortedArrayUsingComparator:^NSComparisonResult(EKProcess *x, EKProcess *y) {
            return x.pid < y.pid ? NSOrderedAscending : x.pid > y.pid ? NSOrderedDescending : NSOrderedSame;
        }];
    }];
    return a;
}

- (NSString *)processTable
{
    static NSArray *states;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ states = @[ @"fork", @"start", @"run", @"zombie" ]; });
    NSMutableString *s = [NSMutableString stringWithString:@"  PID  PPID  PGID   SID  UID EUID STATE   REAL  COMMAND\n"];
    for (EKProcess *p in self.allProcesses) {
        [s appendFormat:@"%5d %5d %5d %5d %4d %4d %-6@ %6d  %@\n", p.pid, p.ppid, p.pgid, p.sid, p.uid, p.euid,
            states[MIN((NSUInteger)p.state, states.count - 1)], p.realPid, [p.argv componentsJoinedByString:@" "] ?: p.name];
    }
    return s;
}

- (void)openApplication:(NSString *)bundleID url:(NSString *)url
{
    [self openApplication:bundleID url:url failure:nil];
}

- (void)openApplication:(NSString *)bundleID url:(NSString *)url failure:(void (^)(int))failure
{
    if ([bundleID isEqualToString:@EK_LOADER_BUNDLE_ID]) {
        void (^h)(NSString *, NSDictionary *) = self.shellActionHandler;
        if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(@"loader", @{}); });
        return;
    }
    // A URL to open the app with is left in its data container; the guest runtime hands it to the
    // app once the app is in front (LiveProcess/EKAppSupport.m), as iOS would.
    if (url.length && ![bundleID isEqualToString:@EK_SPRINGBOARD_ID]) {
        NSString *home = [EKPaths dataContainerForBundleID:bundleID];
        NSString *caches = [home stringByAppendingPathComponent:@"Library/Caches"];
        [NSFileManager.defaultManager createDirectoryAtPath:caches withIntermediateDirectories:YES attributes:nil error:nil];
        [@{ @"url": url, @"app": bundleID, @"time": @(CFAbsoluteTimeGetCurrent()) }
            writeToFile:[caches stringByAppendingPathComponent:@EK_OPEN_URL_FILE] atomically:YES];
        EKLog(@"kernel: open %@ with %@", bundleID, url);
        // an app that is already running takes it now
        notify_post([@EK_NOTE_OPEN_URL stringByAppendingString:bundleID].UTF8String);
    }
    dispatch_async(_queue, ^{
        if ([self->_openingApps containsObject:bundleID]) {
            EKLog(@"launch: coalesced %@", bundleID);
            return;
        }
        EKProcess *running = nil;
        for (EKProcess *p in self->_procs.allValues) {
            if (p.isApp && p.state != EKProcZombie && [p.bundleID isEqualToString:bundleID]) { running = p; break; }
        }
        if (running) {
            EKAppLaunchHandler h = self.appLaunchHandler;
            if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(running); });
            return;
        }
        EKApp *app = [EKApps.shared appWithID:bundleID];
        NSString *exe = app.executablePath;
        if ([bundleID isEqualToString:@EK_SPRINGBOARD_ID]) {
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[EKPaths.springBoardBundle stringByAppendingPathComponent:@"Info.plist"]];
            if (info[@"CFBundleExecutable"]) exe = [EKPaths.springBoardBundle stringByAppendingPathComponent:info[@"CFBundleExecutable"]];
        }
        if (exe == nil) {
            EKLog(@"kernel: no app %@", bundleID);
            if (failure) dispatch_async(dispatch_get_main_queue(), ^{ failure(ENOENT); });
            return;
        }
        uid_t uid = [bundleID isEqualToString:@EK_SPRINGBOARD_ID] ? 501 : 501;
        NSMutableArray *env = [[self defaultEnvForUID:uid] mutableCopy];
        if (url.length) [env addObject:[@"EK_OPEN_URL=" stringByAppendingString:url]];
        NSString *log = [EKPaths.logs stringByAppendingPathComponent:[NSString stringWithFormat:@"app-%@.log", bundleID]];
        int out = open(log.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
        EKSpawnRequest *r = [EKSpawnRequest new];
        r.path = exe;
        r.argv = @[ exe ];
        r.env = env;
        r.cwd = @"/";
        NSMutableDictionary *fds = [NSMutableDictionary dictionary];
        if (nul >= 0) fds[@0] = @(nul);
        if (out >= 0) { fds[@1] = @(out); fds[@2] = @(dup(out)); }
        r.fds = fds;
        r.forceApp = YES;
        r.hasCreds = YES;
        r.uid = uid;
        r.gid = uid;
        r.setsid = YES;
        // Signing can take longer than the interval between two taps.
        if (![bundleID isEqual:@EK_SPRINGBOARD_ID]) [self->_openingApps addObject:bundleID];
        [self spawn:r parent:self->_init completion:^(EKProcess *p, int error) {
            [self->_openingApps removeObject:bundleID];
            if (error) {
                EKLog(@"kernel: cannot open %@: %d", bundleID, error);
                if (failure) dispatch_async(dispatch_get_main_queue(), ^{ failure(error); });
            }
        }];
    });
}

static NSString *EKFindInPath(NSString *name)
{
    if ([name hasPrefix:@"/"]) return name;
    NSString *jb = EKPaths.jbroot;
    for (NSString *dir in @[ @"/usr/local/sbin", @"/usr/local/bin", @"/usr/sbin", @"/usr/bin", @"/sbin", @"/bin" ]) {
        NSString *p = [dir stringByAppendingPathComponent:name];
        if (jb && [NSFileManager.defaultManager fileExistsAtPath:[jb stringByAppendingString:p]]) return p;
    }
    return [@"/usr/bin" stringByAppendingPathComponent:name];
}

- (int)runCommand:(NSArray<NSString *> *)argv timeout:(NSTimeInterval)timeout output:(NSString **)output
{
    NSAssert(!NSThread.isMainThread, @"runCommand on the main thread");
    if (argv.count == 0) return -1;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int status = W_EXITCODE(127, 0);
    __block EKProcess *proc = nil;
    __block BOOL exited = NO;
    NSString *path = EKFindInPath(argv[0]);
    [self spawnPath:path argv:argv env:nil cwd:nil fds:@{ @1: @(pfd[1]), @2: @(pfd[1]) } parent:nil uid:0 gid:0
         completion:^(EKProcess *p, int error) {
        if (p == nil) {
            status = W_EXITCODE(error == ENOENT ? 127 : 126, 0);
            exited = YES;
            dispatch_semaphore_signal(done);
            return;
        }
        proc = p;
        if (argv.count == 5 && [argv[1] isEqual:@"--deck-samples"])
            EKLog(@"switcher: guest started pid=%d", p.pid);
        [self whenExited:p run:^(EKProcess *q) {
            status = q.waitStatus;
            exited = YES;
            dispatch_semaphore_signal(done);
        }];
    }];
    close(pfd[1]);
    NSMutableData *data = [NSMutableData data];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    NSDate *grace = nil;
    BOOL timedOut = NO;
    for (;;) {
        NSTimeInterval left = [deadline timeIntervalSinceNow];
        if (exited && grace == nil) grace = [NSDate dateWithTimeIntervalSinceNow:0.5];
        if (grace) left = MIN(left, [grace timeIntervalSinceNow]);
        if (left <= 0) { timedOut = !exited; break; }
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int r = poll(&pf, 1, (int)MIN(left * 1000, 200));
        if (r < 0 && errno != EINTR) break;
        if (r <= 0) continue;
        char buf[16384];
        ssize_t n = read(pfd[0], buf, sizeof(buf));
        if (n <= 0) { if (exited || n < 0) break; continue; }
        [data appendBytes:buf length:(NSUInteger)n];
        if (data.length > 4 * 1024 * 1024) [data replaceBytesInRange:NSMakeRange(0, data.length - 2 * 1024 * 1024) withBytes:NULL length:0];
    }
    if (timedOut && proc) {
        [self kill:proc.pid signal:SIGKILL];
        dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)));
        if (!exited) status = W_EXITCODE(0, SIGKILL);
    } else {
        dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)));
    }
    close(pfd[0]);
    if (output) {
        NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (s == nil) s = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
        NSString *failure = proc.shellFailure;
        *output = failure ? [NSString stringWithFormat:@"%@\n%@\n", s ?: @"", failure] : (s ?: @"");
    }
    return status;
}

- (NSString *)runCommand:(NSArray<NSString *> *)argv timeout:(NSTimeInterval)timeout
{
    NSString *out = nil;
    int status = [self runCommand:argv timeout:timeout output:&out];
    NSString *head = WIFSIGNALED(status) ? [NSString stringWithFormat:@"signal %d", WTERMSIG(status)]
                                         : [NSString stringWithFormat:@"exit %d", WEXITSTATUS(status)];
    return [NSString stringWithFormat:@"$ %@\n%@%@[%@]\n", [argv componentsJoinedByString:@" "], out ?: @"",
            (out.length && ![out hasSuffix:@"\n"]) ? @"\n" : @"", head];
}

@end
