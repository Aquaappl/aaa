// Escapist — launchd for the guests: Mach service names and the jbroot's LaunchDaemons.
//
// A guest that listens on a Mach service (xpc_connection_create_mach_service with the LISTENER
// flag) registers the name here instead of with iOS's launchd, which it may not use; a guest that
// connects looks the name up here first. A name a LaunchDaemon declares in its MachServices
// starts that daemon on the first lookup, like launchd's on-demand launch, and the lookup is
// answered as soon as the daemon has registered. RunAtLoad / KeepAlive daemons start at boot, and
// KeepAlive ones are started again when they exit (with launchd's throttling).
//
// Everything here runs on the kernel queue, except launchctl (a builtin), which syncs onto it.
#import "EKKernelInternal.h"
#import "EKPaths.h"
#import "EKLog.h"
#import "EKApps.h"
#include "../../Shared/EKProtocol.h"
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <pwd.h>

@interface EKService : NSObject
@property (copy) NSString *name;
@property mach_port_t port;          // send right
@property pid_t owner;
@end
@implementation EKService
@end

@interface EKDaemon : NSObject
@property (copy) NSString *label;
@property (copy) NSString *plistPath;
@property (copy) NSDictionary *plist;
@property (copy) NSArray<NSString *> *machServices;
@property BOOL keepAlive, runAtLoad, loaded;
@property pid_t pid;                 // 0: not running
@property int lastStatus;
@property NSUInteger quickExits;
@property double lastStart;
@property BOOL starting, stopping, restartOnExit;
@property NSUInteger generation;   // invalidate delayed retries after a new start or explicit stop
@end
@implementation EKDaemon
@end

@implementation EKLaunchd {
    NSMutableDictionary<NSString *, EKService *> *_services;
    NSMutableDictionary<NSString *, NSMutableArray<EKRequest *> *> *_pending;
    NSMutableDictionary<NSString *, EKDaemon *> *_daemons;
}

+ (EKLaunchd *)shared
{
    static EKLaunchd *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [EKLaunchd new]; });
    return l;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _services = [NSMutableDictionary dictionary];
        _pending = [NSMutableDictionary dictionary];
        _daemons = [NSMutableDictionary dictionary];
    }
    return self;
}

static BOOL EKPortAlive(mach_port_t port)
{
    mach_port_type_t type = 0;
    if (mach_port_type(mach_task_self(), port, &type) != KERN_SUCCESS) return NO;
    return (type & MACH_PORT_TYPE_SEND) != 0 && (type & MACH_PORT_TYPE_DEAD_NAME) == 0;
}

#pragma mark Services

- (void)registerService:(NSString *)name port:(mach_port_t)port owner:(EKProcess *)owner
{
    EKDaemon *d = [self daemonForService:name];
    if (d.stopping && (d.pid == owner.pid || d.starting)) {
        mach_port_deallocate(mach_task_self(), port);
        return;
    }
    EKService *old = _services[name];
    if (old) mach_port_deallocate(mach_task_self(), old.port);
    EKService *s = [EKService new];
    s.name = name;
    s.port = port;
    s.owner = owner.pid;
    _services[name] = s;
    EKLog(@"launchd: %@ registered by [%d %@]", name, owner.pid, owner.name);
    NSArray *waiting = _pending[name];
    [_pending removeObjectForKey:name];
    for (EKRequest *r in waiting) [r reply:nil ports:@[ @(port) ] disposition:MACH_MSG_TYPE_COPY_SEND];
}

- (EKDaemon *)daemonForService:(NSString *)name
{
    for (EKDaemon *d in _daemons.allValues) if (d.loaded && [d.machServices containsObject:name]) return d;
    return nil;
}

- (void)lookupService:(NSString *)name request:(EKRequest *)request
{
    if (name.length == 0) { [request fail:EINVAL]; return; }
    EKDaemon *d = [self daemonForService:name];
    EKService *s = _services[name];
    if (s && ((d.stopping && d.pid == s.owner) || !EKPortAlive(s.port))) {
        mach_port_deallocate(mach_task_self(), s.port);
        [_services removeObjectForKey:name];
        s = nil;
    }
    if (s) {
        [request reply:nil ports:@[ @(s.port) ] disposition:MACH_MSG_TYPE_COPY_SEND];
        return;
    }
    if (d == nil) { [request fail:ESRCH]; return; }   // not ours: the guest asks iOS's launchd
    NSMutableArray *list = _pending[name] ?: (_pending[name] = [NSMutableArray array]);
    [list addObject:request];
    // A lookup during shutdown needs the replacement, never the outgoing port.
    if (d.stopping) d.restartOnExit = YES;
    if (d.pid == 0 && !d.starting) {
        EKLog(@"launchd: %@ wanted by [%d %@], starting %@", name, request.caller.pid, request.caller.name, d.label);
        [self start:d];
    }
    __weak EKRequest *weakReq = request;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)), EKKernel.shared.queue, ^{
        EKRequest *r = weakReq;
        if (r == nil || r.answered) return;
        [self->_pending[name] removeObject:r];
        if (!self->_pending[name].count) [self->_pending removeObjectForKey:name];
        EKLog(@"launchd: %@ was not registered in time", name);
        [r fail:ETIMEDOUT];
    });
}

- (void)processExited:(EKProcess *)process
{
    for (EKService *s in _services.allValues.copy) {
        if (s.owner != process.pid) continue;
        mach_port_deallocate(mach_task_self(), s.port);
        [_services removeObjectForKey:s.name];
    }
    for (EKDaemon *d in _daemons.allValues) {
        if (d.pid != process.pid) continue;
        d.pid = 0;
        d.lastStatus = process.waitStatus;
        double ran = NSProcessInfo.processInfo.systemUptime - d.lastStart;
        d.quickExits = ran < 10 ? d.quickExits + 1 : 0;
        BOOL stopping = d.stopping;
        d.stopping = NO;
        if (!d.loaded) continue;
        if (d.restartOnExit) {
            d.restartOnExit = NO;
            d.quickExits = 0;
            [self start:d];
            continue;
        }
        if (stopping) continue;
        BOOL again = d.keepAlive || (self->_pending.count && [self hasPendingFor:d]);
        if (!again) continue;
        if (d.quickExits >= 6) {
            EKLog(@"launchd: %@ keeps exiting (%@), not restarting it", d.label, [self describeStatus:d.lastStatus]);
            continue;
        }
        double delay = ran < 10 ? 10 - ran : 0.1;   // launchd's ThrottleInterval
        EKLog(@"launchd: %@ exited (%@), restarting in %.0fs", d.label, [self describeStatus:d.lastStatus], delay);
        NSUInteger generation = d.generation;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), EKKernel.shared.queue, ^{
            if (d.loaded && generation == d.generation && (d.keepAlive || [self hasPendingFor:d])) [self start:d];
        });
    }
}

- (BOOL)hasPendingFor:(EKDaemon *)d
{
    for (NSString *n in d.machServices) if ([_pending[n] count]) return YES;
    return NO;
}

- (NSString *)describeStatus:(int)status
{
    if (WIFSIGNALED(status)) return [NSString stringWithFormat:@"signal %d", WTERMSIG(status)];
    return [NSString stringWithFormat:@"exit %d", WEXITSTATUS(status)];
}

#pragma mark Daemons

- (EKDaemon *)parse:(NSString *)plistPath error:(NSString **)error
{
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![plist isKindOfClass:NSDictionary.class]) { if (error) *error = @"not a property list"; return nil; }
    NSString *label = plist[@"Label"];
    if (![label isKindOfClass:NSString.class] || label.length == 0) { if (error) *error = @"no Label"; return nil; }
    EKDaemon *d = [EKDaemon new];
    d.label = label;
    d.plistPath = plistPath;
    d.plist = plist;
    NSMutableArray *names = [NSMutableArray array];
    if ([plist[@"MachServices"] isKindOfClass:NSDictionary.class]) [names addObjectsFromArray:[plist[@"MachServices"] allKeys]];
    d.machServices = names;
    id ka = plist[@"KeepAlive"];
    d.keepAlive = [ka isKindOfClass:NSNumber.class] ? [ka boolValue] : [ka isKindOfClass:NSDictionary.class];
    d.runAtLoad = [plist[@"RunAtLoad"] boolValue];
    return d;
}

- (NSString *)daemonsDirectory
{
    NSString *jb = EKPaths.jbroot;
    return jb ? [jb stringByAppendingPathComponent:@"Library/LaunchDaemons"] : nil;
}

- (void)loadDaemons
{
    NSString *dir = [self daemonsDirectory];
    if (dir == nil) return;
    NSArray *names = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *name in names) {
        if (![name.pathExtension isEqualToString:@"plist"]) continue;
        NSString *err = nil;
        [self load:[dir stringByAppendingPathComponent:name] force:NO error:&err];
        if (err) EKLog(@"launchd: %@: %@", name, err);
    }
}

- (EKDaemon *)load:(NSString *)plistPath force:(BOOL)force error:(NSString **)error
{
    EKDaemon *d = [self parse:plistPath error:error];
    if (d == nil) return nil;
    if ([d.plist[@"Disabled"] boolValue] && !force) { if (error) *error = @"disabled"; return nil; }
    EKDaemon *old = _daemons[d.label];
    if (old && old.loaded) {
        old.plist = d.plist;
        old.machServices = d.machServices;
        old.keepAlive = d.keepAlive;
        old.runAtLoad = d.runAtLoad;
        old.plistPath = plistPath;
        if (error) *error = @"service already loaded";
        return old;
    }
    d.loaded = YES;
    _daemons[d.label] = d;
    EKLog(@"launchd: loaded %@%@%@", d.label, d.machServices.count ? [@" serving " stringByAppendingString:[d.machServices componentsJoinedByString:@", "]] : @"",
          d.keepAlive ? @" (KeepAlive)" : d.runAtLoad ? @" (RunAtLoad)" : @"");
    if (d.runAtLoad || d.keepAlive) [self start:d];
    return d;
}

- (void)unload:(EKDaemon *)d
{
    d.loaded = NO;
    if (d.pid) {
        d.stopping = YES;
        [EKKernel.shared deliverSignal:SIGTERM to:EKKernel.shared.procs[@(d.pid)]];
        pid_t pid = d.pid;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), EKKernel.shared.queue, ^{
            EKProcess *p = EKKernel.shared.procs[@(pid)];
            if (p && d.pid == pid) [EKKernel.shared deliverSignal:SIGKILL to:p];
        });
    }
    [_daemons removeObjectForKey:d.label];
    for (NSString *n in d.machServices) {
        for (EKRequest *r in _pending[n]) [r fail:ESRCH];
        [_pending removeObjectForKey:n];
    }
}

- (void)start:(EKDaemon *)d
{
    if (!d.loaded || d.pid || d.starting) return;
    d.generation++;
    NSDictionary *pl = d.plist;
    NSMutableArray<NSString *> *argv = [NSMutableArray array];
    if ([pl[@"ProgramArguments"] isKindOfClass:NSArray.class]) for (id a in pl[@"ProgramArguments"]) [argv addObject:[a description]];
    NSString *program = [pl[@"Program"] isKindOfClass:NSString.class] ? pl[@"Program"] : argv.firstObject;
    if (program.length == 0) { EKLog(@"launchd: %@ has no program", d.label); return; }
    if (argv.count == 0) [argv addObject:program];

    uid_t uid = 0;
    gid_t gid = 0;
    NSString *user = pl[@"UserName"];
    if ([user isKindOfClass:NSString.class] && [user isEqualToString:@"mobile"]) { uid = 501; gid = 501; }
    NSString *group = pl[@"GroupName"];
    if ([group isKindOfClass:NSString.class] && [group isEqualToString:@"mobile"]) gid = 501;

    EKKernel *k = EKKernel.shared;
    NSMutableArray *env = [[k defaultEnvForUID:uid] mutableCopy];
    if ([pl[@"EnvironmentVariables"] isKindOfClass:NSDictionary.class]) {
        [pl[@"EnvironmentVariables"] enumerateKeysAndObjectsUsingBlock:^(id key, id value, BOOL *stop) {
            [env addObject:[NSString stringWithFormat:@"%@=%@", key, value]];
        }];
    }
    [env addObject:[@"XPC_SERVICE_NAME=" stringByAppendingString:d.label]];
    NSString *cwd = [k defaultCwdForUID:uid];
    if ([pl[@"WorkingDirectory"] isKindOfClass:NSString.class]) {
        NSString *w = [EKPaths resolveGuestPath:pl[@"WorkingDirectory"]];
        if (w) cwd = w;
    }
    NSString *log = [EKPaths.logs stringByAppendingPathComponent:[NSString stringWithFormat:@"daemon-%@.log", d.label]];
    int out = open(log.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
    NSMutableDictionary *fds = [NSMutableDictionary dictionary];
    if (nul >= 0) fds[@0] = @(nul);
    if (out >= 0) { fds[@1] = @(out); int e = dup(out); if (e >= 0) { fcntl(e, F_SETFD, FD_CLOEXEC); fds[@2] = @(e); } }

    EKSpawnRequest *r = [EKSpawnRequest new];
    r.path = program;
    r.argv = argv;
    r.env = env;
    r.cwd = cwd;
    r.fds = fds;
    r.hasCreds = YES;
    r.uid = uid;
    r.gid = gid;
    r.setsid = YES;
    r.daemonLabel = d.label;
    r.stdioLog = log;
    d.starting = YES;
    d.lastStart = NSProcessInfo.processInfo.systemUptime;
    [k spawn:r parent:k.launchdProcess completion:^(EKProcess *p, int error) {
        d.starting = NO;
        // An unload can finish while the extension is still starting. A replacement
        // daemon may already own the same label and its pending lookups.
        if (!d.loaded) {
            if (p) [k deliverSignal:SIGKILL to:p];
            return;
        }
        if (p == nil || p.state == EKProcZombie) {
            d.restartOnExit = NO;
            d.stopping = NO;
        }
        if (p == nil) {
            EKLog(@"launchd: cannot start %@ (%@): error %d", d.label, program, error);
            for (NSString *n in d.machServices) {
                for (EKRequest *req in self->_pending[n]) [req fail:ESRCH];
                [self->_pending removeObjectForKey:n];
            }
            return;
        }
        if (p.state == EKProcZombie) return;   // a builtin, already done
        d.pid = p.pid;
        if (d.stopping) [k deliverSignal:SIGKILL to:p];
        EKLog(@"launchd: %@ started as [%d]", d.label, p.pid);
    }];
}

- (EKDaemon *)daemonNamed:(NSString *)target
{
    // "system/<label>", "gui/501/<label>", "<label>" or a plist path
    NSString *label = target;
    NSRange slash = [target rangeOfString:@"/" options:NSBackwardsSearch];
    if (slash.location != NSNotFound && ![target hasPrefix:@"/"]) label = [target substringFromIndex:slash.location + 1];
    EKDaemon *d = _daemons[label];
    if (d) return d;
    if ([target hasPrefix:@"/"]) {
        NSString *real = [EKPaths resolveGuestPath:target];
        for (EKDaemon *x in _daemons.allValues) if ([x.plistPath isEqualToString:real] || [x.plistPath isEqualToString:target]) return x;
        NSDictionary *pl = real ? [NSDictionary dictionaryWithContentsOfFile:real] : nil;
        if ([pl[@"Label"] isKindOfClass:NSString.class]) return _daemons[pl[@"Label"]];
    }
    return nil;
}

#pragma mark launchctl

- (int)launchctl:(NSArray<NSString *> *)args output:(NSMutableString *)out
{
    __block int status = 0;
    [EKKernel.shared sync:^{ status = [self launchctlLocked:args output:out]; }];
    return status;
}

- (NSArray<NSString *> *)plistPathsIn:(NSArray<NSString *> *)args
{
    NSMutableArray *paths = [NSMutableArray array];
    for (NSString *a in args) {
        if ([a hasPrefix:@"-"] || [a isEqualToString:@"system"] || [a hasPrefix:@"gui/"] || [a hasPrefix:@"user/"]) continue;
        NSString *real = [EKPaths resolveGuestPath:a];
        BOOL dir = NO;
        if (real && [NSFileManager.defaultManager fileExistsAtPath:real isDirectory:&dir] && dir) {
            for (NSString *n in [NSFileManager.defaultManager contentsOfDirectoryAtPath:real error:nil])
                if ([n.pathExtension isEqualToString:@"plist"]) [paths addObject:[real stringByAppendingPathComponent:n]];
        } else if (real) {
            [paths addObject:real];
        } else {
            [paths addObject:a];
        }
    }
    return paths;
}

- (int)launchctlLocked:(NSArray<NSString *> *)args output:(NSMutableString *)out
{
    NSString *cmd = args.firstObject ?: @"help";
    NSArray *rest = args.count > 1 ? [args subarrayWithRange:NSMakeRange(1, args.count - 1)] : @[];
    EKKernel *k = EKKernel.shared;

    if ([cmd isEqualToString:@"load"] || [cmd isEqualToString:@"bootstrap"]) {
        BOOL force = [rest containsObject:@"-w"] || [rest containsObject:@"-F"];
        int rc = 0;
        for (NSString *path in [self plistPathsIn:rest]) {
            NSString *err = nil;
            if (![NSFileManager.defaultManager fileExistsAtPath:path]) { [out appendFormat:@"%@: No such file or directory\n", path]; rc = 1; continue; }
            EKDaemon *d = [self load:path force:force || [cmd isEqualToString:@"bootstrap"] error:&err];
            if (d == nil) { [out appendFormat:@"%@: %@\n", path.lastPathComponent, err]; rc = [cmd isEqualToString:@"bootstrap"] ? 5 : rc; }
            else if (err && [cmd isEqualToString:@"bootstrap"]) { [out appendFormat:@"Bootstrap failed: 5: Input/output error (%@ is already loaded)\n", d.label]; }
        }
        return rc;
    }
    if ([cmd isEqualToString:@"unload"] || [cmd isEqualToString:@"bootout"] || [cmd isEqualToString:@"remove"]) {
        int rc = 0;
        NSMutableArray *targets = [NSMutableArray array];
        for (NSString *a in rest) {
            if ([a hasPrefix:@"-"] || [a isEqualToString:@"system"]) continue;
            [targets addObject:a];
        }
        for (NSString *t in targets) {
            EKDaemon *d = [self daemonNamed:t];
            if (d == nil) {
                NSString *real = [EKPaths resolveGuestPath:t];
                if ([cmd isEqualToString:@"remove"] || real == nil) { [out appendFormat:@"Could not find specified service: %@\n", t]; rc = [cmd isEqualToString:@"bootout"] ? 113 : 0; }
                continue;
            }
            [self unload:d];
        }
        return rc;
    }
    if ([cmd isEqualToString:@"start"] || [cmd isEqualToString:@"kickstart"]) {
        BOOL killFirst = [rest containsObject:@"-k"];
        BOOL printPid = [rest containsObject:@"-p"];
        for (NSString *a in rest) {
            if ([a hasPrefix:@"-"]) continue;
            EKDaemon *d = [self daemonNamed:a];
            if (d == nil) { [out appendFormat:@"Could not find service \"%@\"\n", a]; return 113; }
            if (killFirst || d.stopping) {
                [self restartDaemon:d];
            } else if (!d.pid) {
                [self start:d];
            }
            if (printPid) [out appendFormat:@"service spawned with pid: %d\n", d.pid];
        }
        return 0;
    }
    if ([cmd isEqualToString:@"stop"] || [cmd isEqualToString:@"kill"]) {
        int sig = SIGTERM;
        NSMutableArray *targets = [NSMutableArray array];
        for (NSString *a in rest) {
            if ([cmd isEqualToString:@"kill"] && targets.count == 0 && rest.count > 1 && a == rest.firstObject) {
                NSString *s = [a.uppercaseString hasPrefix:@"SIG"] ? [a substringFromIndex:3] : a;
                int n = s.intValue;
                if (n > 0) sig = n;
                else if ([s.uppercaseString isEqualToString:@"KILL"]) sig = SIGKILL;
                else if ([s.uppercaseString isEqualToString:@"HUP"]) sig = SIGHUP;
                else if ([s.uppercaseString isEqualToString:@"INT"]) sig = SIGINT;
                continue;
            }
            [targets addObject:a];
        }
        for (NSString *t in targets) {
            EKDaemon *d = [self daemonNamed:t];
            if ([cmd isEqualToString:@"stop"]) {
                d.generation++;
                d.restartOnExit = NO;
                d.stopping = d.pid || d.starting;
            }
            if (d.pid) [k deliverSignal:sig to:k.procs[@(d.pid)]];
        }
        return 0;
    }
    if ([cmd isEqualToString:@"list"]) {
        if (rest.count) {
            EKDaemon *d = [self daemonNamed:rest.firstObject];
            if (d == nil) { [out appendFormat:@"Could not find service \"%@\" in domain for system\n", rest.firstObject]; return 113; }
            [out appendFormat:@"{\n\t\"Label\" = \"%@\";\n\t\"LastExitStatus\" = %d;\n%@\t\"Program\" = \"%@\";\n};\n", d.label,
                d.lastStatus, d.pid ? [NSString stringWithFormat:@"\t\"PID\" = %d;\n", d.pid] : @"",
                d.plist[@"Program"] ?: [d.plist[@"ProgramArguments"] firstObject] ?: @""];
            return 0;
        }
        [out appendString:@"PID\tStatus\tLabel\n"];
        for (EKDaemon *d in [_daemons.allValues sortedArrayUsingDescriptors:@[ [NSSortDescriptor sortDescriptorWithKey:@"label" ascending:YES] ]]) {
            int st = d.lastStatus;
            [out appendFormat:@"%@\t%d\t%@\n", d.pid ? @(d.pid).stringValue : @"-", WIFSIGNALED(st) ? -WTERMSIG(st) : WEXITSTATUS(st), d.label];
        }
        return 0;
    }
    if ([cmd isEqualToString:@"print"]) {
        NSString *t = rest.firstObject ?: @"system";
        if ([t isEqualToString:@"system"]) {
            [out appendString:@"system = {\n\tservices = {\n"];
            for (EKDaemon *d in _daemons.allValues) [out appendFormat:@"\t\t%@\t%@\n", d.pid ? @(d.pid).stringValue : @"-", d.label];
            [out appendString:@"\t}\n\tendpoints = {\n"];
            for (NSString *n in _services) [out appendFormat:@"\t\t%@\n", n];
            [out appendString:@"\t}\n}\n"];
            return 0;
        }
        EKDaemon *d = [self daemonNamed:t];
        if (d == nil) { [out appendFormat:@"Could not find service \"%@\" in domain for system\n", t]; return 113; }
        [out appendFormat:@"%@ = {\n\tpath = %@\n\tstate = %@\n\tpid = %d\n\tlast exit code = %@\n\tendpoints = {\n", t, d.plistPath,
            d.pid ? @"running" : @"not running", d.pid, [self describeStatus:d.lastStatus]];
        for (NSString *n in d.machServices) [out appendFormat:@"\t\t\"%@\" = { active = %d }\n", n, _services[n] != nil];
        [out appendString:@"\t}\n}\n"];
        return 0;
    }
    if ([cmd isEqualToString:@"enable"] || [cmd isEqualToString:@"disable"] || [cmd isEqualToString:@"setenv"] ||
        [cmd isEqualToString:@"unsetenv"] || [cmd isEqualToString:@"config"] || [cmd isEqualToString:@"limit"]) {
        return 0;
    }
    if ([cmd isEqualToString:@"getenv"]) return 0;
    if ([cmd isEqualToString:@"version"]) { [out appendString:@"Escapist launchd\n"]; return 0; }
    if ([cmd isEqualToString:@"reboot"] || [cmd isEqualToString:@"userspace"]) {
        [self restartAll];
        void (^h)(NSString *, NSDictionary *) = k.shellActionHandler;
        if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(@"respring", @{}); });
        return 0;
    }
    if ([cmd isEqualToString:@"help"]) {
        [out appendString:@"Usage: launchctl load|bootstrap|unload|bootout|start|kickstart|stop|kill|list|print|reboot ...\n"];
        return 0;
    }
    [out appendFormat:@"Unrecognized subcommand: %@\n", cmd];
    return 1;
}

// Keep the old pid until processExited: retires its services. A fixed delay
// could leave two instances running or start a daemon after it was unloaded.
- (void)restartDaemon:(EKDaemon *)d
{
    d.quickExits = 0;
    if (!d.pid && !d.starting) {
        [self start:d];
        return;
    }
    d.stopping = YES;
    d.restartOnExit = YES;
    if (d.pid) [EKKernel.shared deliverSignal:SIGKILL to:EKKernel.shared.procs[@(d.pid)]];
}

- (void)restartAll
{
    for (EKDaemon *d in _daemons.allValues) {
        if (d.runAtLoad || d.keepAlive || [self hasPendingFor:d]) {
            [self restartDaemon:d];
        } else {
            // An idle on-demand service waits for its next lookup after reboot.
            d.generation++;
            d.restartOnExit = NO;
            d.stopping = d.pid || d.starting;
            if (d.pid) [EKKernel.shared deliverSignal:SIGKILL to:EKKernel.shared.procs[@(d.pid)]];
        }
    }
}

- (NSString *)status
{
    __block NSMutableString *s = [NSMutableString string];
    [EKKernel.shared sync:^{
        [s appendString:@"daemons:\n"];
        for (EKDaemon *d in [self->_daemons.allValues sortedArrayUsingDescriptors:@[ [NSSortDescriptor sortDescriptorWithKey:@"label" ascending:YES] ]]) {
            [s appendFormat:@"  %-40@ %@ last=%@%@%@\n", d.label, d.pid ? [NSString stringWithFormat:@"pid %d", d.pid] : (d.starting ? @"starting" : @"-"),
                [self describeStatus:d.lastStatus], d.keepAlive ? @" KeepAlive" : @"",
                d.machServices.count ? [@" " stringByAppendingString:[d.machServices componentsJoinedByString:@","]] : @""];
        }
        [s appendString:@"services:\n"];
        for (EKService *sv in self->_services.allValues) [s appendFormat:@"  %@ (owner %d%@)\n", sv.name, sv.owner, EKPortAlive(sv.port) ? @"" : @", dead"];
        for (NSString *n in self->_pending) [s appendFormat:@"  waiting: %@ ×%lu\n", n, (unsigned long)[self->_pending[n] count]];
    }];
    return s;
}

@end
