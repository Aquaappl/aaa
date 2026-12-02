#import "KGPackageProcess.h"
#import "KGPackageGroup.h"
#import "KGJITWorkerAdmission.h"
#import "../Runtime/KGJITSetup.h"
#import <signal.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>
#import <xpc/xpc.h>
// iOS does not ship <servers/bootstrap.h>, and XPC's Mach-service entry points
// are marked unavailable. libSystem still exports them; LiveSimBooter uses the
// same private names (bootstrap_check_in + xpc_pipe_*).
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_check_in(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern xpc_object_t KGPipeCreateFromPort(mach_port_t port, uint32_t flags)
    __asm("_xpc_pipe_create_from_port");
extern int KGPipeRoutine(xpc_object_t pipe, xpc_object_t message, xpc_object_t *reply)
    __asm("_xpc_pipe_routine");
extern int KGPipeReceive(mach_port_t port, xpc_object_t *message, uint64_t flags)
    __asm("_xpc_pipe_receive");
extern int KGPipeRoutineReply(xpc_object_t reply)
    __asm("_xpc_pipe_routine_reply");

#import <objc/message.h>

extern void CLOG(const char *format, ...);

@class NSExtension;

static const char *KGPackageSpawnService = "group.jp.amania.kagura.spawn";
static const char *KGPackageWorkerService = "group.jp.amania.kagura.pkg";
static mach_port_t gSpawnServicePort = MACH_PORT_NULL;
static int gSpawnReadFD = -1;
static int gSpawnWriteFD = -1;
static BOOL gSpawnFDProbeMode = NO;
static NSExtension *gWorkerExtension;
static NSUUID *gWorkerRequestID;
static dispatch_source_t gJITWorkerMonitor;
static unsigned gJITWorkerFailures;

// Private PlugInKit surface shared with KGGuestHost. Declared locally so this
// helper does not depend on the guest host object graph.
@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
@end

@implementation KGPackageProcess

+ (NSData *)bookmarkForURL:(NSURL *)url {
    return [url bookmarkDataWithOptions:(1 << 11) // NSURLBookmarkCreationWithSecurityScope
         includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
}

// PoC for the native process boundary: register the App Group Mach service and
// hand one pipe end to a freshly launched LiveProcess appex.
+ (void)startSpawnFDProbeListener {
    if (gSpawnServicePort != MACH_PORT_NULL) return;
    kern_return_t status = bootstrap_check_in(bootstrap_port, KGPackageSpawnService,
                                              &gSpawnServicePort);
    if (status != KERN_SUCCESS) {
        CLOG("[spawn-fd] check-in failed status=%d", status);
        gSpawnServicePort = MACH_PORT_NULL;
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (;;) {
            xpc_object_t request = NULL;
            int receiveError = KGPipeReceive(gSpawnServicePort, &request, 0);
            if (receiveError || !request) {
                CLOG("[spawn-fd] receive ended error=%d", receiveError);
                break;
            }
            const char *kind = xpc_dictionary_get_string(request, "kind");
            if (kind && !strcmp(kind, "hello")) {
                xpc_object_t reply = xpc_dictionary_create_reply(request);
                xpc_dictionary_set_string(reply, "kind", "fd");
                if (gSpawnWriteFD >= 0) {
                    xpc_dictionary_set_fd(reply, "fd", gSpawnWriteFD);
                    close(gSpawnWriteFD);
                    gSpawnWriteFD = -1;
                }
                int replyError = KGPipeRoutineReply(reply);
                CLOG("[spawn-fd] hello reply=%d", replyError);
            } else if (kind && !strcmp(kind, "done")) {
                CLOG("[spawn-fd] appex done status=%lld",
                     xpc_dictionary_get_int64(request, "status"));
            }
        }
    });
    CLOG("[spawn-fd] listener ready service=%s", KGPackageSpawnService);
}

+ (void)runSpawnFDProbe {
    if (gSpawnFDProbeMode) return;
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) { CLOG("[spawn-fd] pipe failed errno=%d", errno); return; }
    gSpawnReadFD = fds[0];
    gSpawnWriteFD = fds[1];
    gSpawnFDProbeMode = YES;
    [self startSpawnFDProbeListener];
    [self runCommand:@[@"__spawn_fd_probe__"] completion:^(int status, NSString *output) {
        char buffer[8192] = {0};
        ssize_t got = read(gSpawnReadFD, buffer, sizeof(buffer) - 1);
        if (got < 0) got = 0;
        NSString *report = [NSString stringWithFormat:@"status=%d\npipe=%s\nappex_output=%@\n",
                            status, buffer, output ?: @""];
        NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-spawn-fd.txt"];
        [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CLOG("[spawn-fd] result status=%d pipe_bytes=%ld %s", status, (long)got, buffer);
        if (gSpawnReadFD >= 0) { close(gSpawnReadFD); gSpawnReadFD = -1; }
        gSpawnFDProbeMode = NO;
    }];
}

// Start one persistent package worker. The extension request is retained for the
// host lifetime; the worker registers group.jp.amania.kagura.pkg and serves apt/dpkg.
+ (BOOL)startWorker {
    if (gWorkerExtension && gWorkerRequestID) return YES;
    NSError *error = nil;
    NSString *identifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    NSExtension *extension = [NSExtension extensionWithIdentifier:identifier error:&error];
    if (!extension) {
        CLOG("[worker] extension unavailable: %s", error.localizedDescription.UTF8String ?: "-");
        return NO;
    }
    NSString *home = NSHomeDirectory();
    NSURL *root = [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents/bindfs"]];
    NSData *bookmark = [self bookmarkForURL:root];
    NSMutableDictionary *info = [@{
        @"hostIdentifier": NSBundle.mainBundle.bundleIdentifier ?: @"",
        @"bindfsRoot": root.path,
        @"packageContainer": @"SileoData",
        @"spawnWorker": @YES,
    } mutableCopy];
    BOOL jitWorker = getenv("KAGURA_SILEO_JIT") != NULL;
    if (jitWorker) {
        info[@"jitWorker"] = @YES;
        info[@"jitService"] = [@"group.jp.amania.kagura.jit."
            stringByAppendingString:NSUUID.UUID.UUIDString];
        NSString *ready = KGJITWorkerReadyPath();
        if (ready) syscall(SYS_unlink, ready.fileSystemRepresentation);
    }
    if (bookmark) info[@"bookmarks"] = @[bookmark];
    Class environment = NSClassFromString(@"KGEnvironmentStore");
    if (environment) {
        NSDictionary *credentials = ((NSDictionary *(*)(id, SEL))objc_msgSend)(
            environment, sel_registerName("signingCredentials"));
        if ([credentials isKindOfClass:NSDictionary.class]) {
            info[@"signingP12"] = credentials[@"p12"];
            info[@"signingPass"] = credentials[@"password"];
            CLOG("[worker] signing credentials present bytes=%lu",
                 (unsigned long)[credentials[@"p12"] length]);
        }
    }
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = info;
    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifierUUID) {
        if (!identifierUUID) {
            CLOG("[worker] request rejected");
            return;
        }
        gWorkerExtension = extension;
        gWorkerRequestID = identifierUUID;
        int pid = [extension pidForRequestIdentifier:identifierUUID];
        CLOG("[worker] started pid=%d", pid);
        if (jitWorker && pid > 0) {
            [KGJITSetup enableTargetPID:pid];
            // The current JIT loader is one-shot. Replace the worker only after
            // its previous process exits; never run two guests in one machine.
            gJITWorkerMonitor = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC,
                (uintptr_t)pid, DISPATCH_PROC_EXIT, dispatch_get_main_queue());
            if (gJITWorkerMonitor) {
                dispatch_source_t monitor = gJITWorkerMonitor;
                dispatch_source_set_event_handler(monitor, ^{
                    dispatch_source_cancel(monitor);
                    gJITWorkerMonitor = nil;
                    gWorkerExtension = nil;
                    gWorkerRequestID = nil;
                    NSString *completionPath = [[KGPackageGroupURL().path
                        stringByAppendingPathComponent:@"JITStatus"]
                        stringByAppendingPathComponent:@"sileo-worker.completed"];
                    NSString *completed = KGJITWorkerReadCoordination(completionPath);
                    CLOG("[worker] pid=%d completion=%s path=%s", pid,
                         completed.UTF8String ?: "-", completionPath.UTF8String ?: "-");
                    if (completed.intValue == pid) {
                        gJITWorkerFailures = 0;
                        syscall(SYS_unlink, completionPath.fileSystemRepresentation);
                    } else if (++gJITWorkerFailures >= 3) {
                        CLOG("[worker] stopping JIT worker after repeated startup failures");
                        return;
                    }
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                        dispatch_get_main_queue(), ^{ [self startWorker]; });
                });
                dispatch_resume(monitor);
            }
        }
    }];
    return YES;
}

+ (int)runWorkerCommand:(NSArray<NSString *> *)argv outFd:(int)outFd {
    NSString *jitService = getenv("KAGURA_SILEO_JIT") ? KGJITWorkerClaimReady() : nil;
    if (getenv("KAGURA_SILEO_JIT") && !jitService) return -1;
    mach_port_t service = MACH_PORT_NULL;
    for (int attempt = 0; attempt < 100; attempt++) {
        const char *serviceName = jitService ? jitService.UTF8String : KGPackageWorkerService;
        if (bootstrap_look_up(bootstrap_port, serviceName, &service) == KERN_SUCCESS)
            break;
        service = MACH_PORT_NULL;
        usleep(200 * 1000);
    }
    if (service == MACH_PORT_NULL) {
        CLOG("[worker] service not found");
        return -1;
    }
    xpc_object_t pipe = KGPipeCreateFromPort(service, 0);
    if (!pipe) return -2;
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    xpc_object_t argvArray = xpc_array_create(NULL, 0);
    for (NSString *argument in argv)
        xpc_array_set_string(argvArray, XPC_ARRAY_APPEND, argument.UTF8String);
    xpc_object_t envArray = xpc_array_create(NULL, 0);
    xpc_array_set_string(envArray, XPC_ARRAY_APPEND, "PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/usr/bin:/bin");
    xpc_array_set_string(envArray, XPC_ARRAY_APPEND, "HOME=/var/jb/var/mobile");
    // Simulate Sileo's guest environment: the worker must ignore an APT_CONFIG
    // that points into a different container.
    xpc_array_set_string(envArray, XPC_ARRAY_APPEND, "APT_CONFIG=/guest/container/apt.conf");
    xpc_array_set_string(envArray, XPC_ARRAY_APPEND, "TMPDIR=/guest/plugin/container/tmp");
    xpc_object_t fdsArray = xpc_array_create(NULL, 0);
    xpc_object_t targetsArray = xpc_array_create(NULL, 0);
    if (outFd >= 0) {
        xpc_object_t descriptor = xpc_fd_create(outFd);
        if (descriptor) {
            xpc_array_append_value(fdsArray, descriptor);
            xpc_array_set_int64(targetsArray, XPC_ARRAY_APPEND, 1);
            xpc_array_append_value(fdsArray, descriptor);
            xpc_array_set_int64(targetsArray, XPC_ARRAY_APPEND, 2);
        }
    }
    xpc_dictionary_set_value(request, "argv", argvArray);
    xpc_dictionary_set_value(request, "env", envArray);
    xpc_dictionary_set_value(request, "fds", fdsArray);
    xpc_dictionary_set_value(request, "targets", targetsArray);
    NSString *cwd = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"]
        stringByAppendingPathComponent:@"var/jb"];
    xpc_dictionary_set_string(request, "cwd", cwd.fileSystemRepresentation);
    xpc_object_t reply = NULL;
    int error = KGPipeRoutine(pipe, request, &reply);
    int status = -3;
    xpc_object_t statusValue = reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY ?
        xpc_dictionary_get_value(reply, "status") : NULL;
    if (!error && statusValue && xpc_get_type(statusValue) == XPC_TYPE_INT64)
        status = (int)xpc_dictionary_get_int64(reply, "status");
    CLOG("[worker] command=%s routine=%d status=%d",
         [argv componentsJoinedByString:@" "].UTF8String ?: "-", error, status);
    return status;
}

+ (void)runJITWorkerProbe {
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) return;
    int status = [self runWorkerCommand:@[@"/var/jb/usr/bin/apt-get", @"--version"] outFd:fds[1]];
    close(fds[1]);
    char buffer[4096] = {0};
    ssize_t count = read(fds[0], buffer, sizeof(buffer) - 1);
    close(fds[0]);
    if (count < 0) count = 0;
    NSString *report = [NSString stringWithFormat:@"status=%d\n%.*s", status, (int)count, buffer];
    [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-jit-worker-probe.txt"]
              atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

+ (void)runWorkerProbe {
    [self startWorker];
    NSMutableString *report = [NSMutableString string];
    NSArray<NSArray<NSString *> *> *commands = @[
        @[@"/var/jb/usr/bin/dpkg", @"--version"],
        @[@"/var/jb/usr/bin/apt-get", @"--version"],
        @[@"/var/jb/usr/bin/apt-get", @"-sqf", @"--allow-remove-essential",
          @"--allow-change-held-packages", @"--allow-downgrades",
          @"-oquiet::NoUpdate=true", @"-oApt::Get::HideAutoRemove=true",
          @"-oquiet::NoProgress=true", @"-oquiet::NoStatistic=true",
          @"-oDir::State::lists=/var/jb/var/lib/apt/sileolists/",
          @"-oAcquire::AllowUnsizedPackages=true",
          @"-oAPT::Get::Show-User-Simulation-Note=False",
          @"-oAPT::Format::for-sileo=true", @"-oAPT::Format::JSON=true",
          @"install", @"--reinstall", @"com.emp0ry.localfence=0.2.1"],
    ];
    for (NSArray<NSString *> *command in commands) {
        int fds[2] = {-1, -1};
        if (pipe(fds) != 0) continue;
        int status = [self runWorkerCommand:command outFd:fds[1]];
        close(fds[1]);
        char buffer[8192] = {0};
        ssize_t got = read(fds[0], buffer, sizeof(buffer) - 1);
        if (got < 0) got = 0;
        close(fds[0]);
        [report appendFormat:@"%@ status=%d\n%s\n", command.firstObject, status, buffer];
    }
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-worker-probe.txt"];
    [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    CLOG("[worker] probe finished:\n%s", report.UTF8String);
}

+ (void)runCommand:(NSArray<NSString *> *)argv
        completion:(void (^)(int, NSString *))completion {
    if (!completion) return;
    if (!argv.count) {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(-1, @"No command was supplied."); });
        return;
    }
    NSURL *group = KGPackageGroupURL();
    if (!group) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, [NSString stringWithFormat:
                @"App Group %@ is unavailable. The signing profile must include it.",
                KGPackageGroupIdentifier]);
        });
        return;
    }
    NSString *home = NSHomeDirectory();
    BOOL useHostBindfs = getenv("KAGURA_PKG_HOST_BINDFS") != NULL;
    NSURL *packageRoot = useHostBindfs
        ? [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents/bindfs"]]
        : [group URLByAppendingPathComponent:@"PackageRoot"];
    NSURL *directory = [[group URLByAppendingPathComponent:@"PackageProcess"]
        URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSError *error = nil;
    NSArray<NSURL *> *required = useHostBindfs
        ? @[directory]
        : @[packageRoot, [packageRoot URLByAppendingPathComponent:@"var/jb"], directory];
    for (NSURL *url in required) {
        if (![NSFileManager.defaultManager createDirectoryAtURL:url
                withIntermediateDirectories:YES attributes:nil error:&error]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(-1, error.localizedDescription ?: @"Could not create the App Group package root.");
            });
            return;
        }
    }
    // The appex cannot see the host's Documents tree. Seed the shared package
    // root from the host bindfs once so dpkg has /var/jb/usr/bin and the dpkg
    // database. Later package changes must be synced back explicitly.
    NSString *hostJb = [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *sharedJb = [[packageRoot URLByAppendingPathComponent:@"var/jb"] path];
    NSString *sharedDpkg = [sharedJb stringByAppendingPathComponent:@"usr/bin/dpkg"];
    if (!useHostBindfs && access(sharedDpkg.fileSystemRepresentation, F_OK) != 0 &&
        [[NSFileManager defaultManager] fileExistsAtPath:hostJb]) {
        [[NSFileManager defaultManager] removeItemAtPath:sharedJb error:nil];
        NSError *copyError = nil;
        if (![[NSFileManager defaultManager] copyItemAtPath:hostJb toPath:sharedJb error:&copyError])
            CLOG("[pkg-process] package root sync failed: %s", copyError.localizedDescription.UTF8String ?: "-");
        else
            CLOG("[pkg-process] package root synced from %s", hostJb.UTF8String);
    }
    NSString *outputPath = [directory URLByAppendingPathComponent:@"output.txt"].path;
    NSString *statusPath = [directory URLByAppendingPathComponent:@"status.txt"].path;
    NSMutableDictionary *userInfo = [@{
        @"hostIdentifier": NSBundle.mainBundle.bundleIdentifier ?: @"",
        @"packageCommand": argv,
        @"packageCwd": [packageRoot URLByAppendingPathComponent:@"var/jb"].path,
        @"packageOutputPath": outputPath,
        @"packageStatusPath": statusPath,
        @"packageContainer": @"SileoData",
        @"bindfsRoot": packageRoot.path,
    } mutableCopy];
    if (getenv("KAGURA_PKG_IO_TRACE")) userInfo[@"packageIOTrace"] = @YES;
    if (gSpawnFDProbeMode) userInfo[@"spawnFDProbe"] = @YES;
    if (useHostBindfs) {
        // Diagnostic: run the package command against the same bindfs tree the
        // Sileo guest uses, instead of the App Group copy.
        NSData *bookmark = [self bookmarkForURL:packageRoot];
        if (bookmark) userInfo[@"bookmarks"] = @[bookmark];
        CLOG("[pkg-process] host bindfs mode root=%s", packageRoot.path.UTF8String);
    }

    // A completed guest keeps the LiveProcess instance alive. The extension
    // cannot re-enter LiveProcessMain for a second request, so stop it first.
    Class guestHostClass = NSClassFromString(@"KGGuestHost");
    id guestHost = [guestHostClass respondsToSelector:@selector(shared)] ?
        ((id(*)(id, SEL))objc_msgSend)(guestHostClass, @selector(shared)) : nil;
    if (guestHost && [guestHost respondsToSelector:@selector(terminateGuest)])
        ((void(*)(id, SEL))objc_msgSend)(guestHost, @selector(terminateGuest));
    if (guestHost) usleep(300 * 1000);

    NSString *extensionIdentifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    CLOG("[pkg-process] extension=%s command=%s", extensionIdentifier.UTF8String,
         [[argv componentsJoinedByString:@" "] UTF8String] ?: "-");
    NSExtension *extension = [NSExtension extensionWithIdentifier:extensionIdentifier error:&error];
    if (!extension) {
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(-1, error.localizedDescription ?: @"The LiveProcess extension is unavailable.");
        });
        return;
    }
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = userInfo;

    NSLock *lock = [NSLock new];
    __block BOOL finished = NO;
    __block int requestedPid = -1;
    __block NSString *lastState = @"not started";
    void (^finish)(int, NSString *) = ^(int status, NSString *message) {
        [lock lock];
        if (finished) { [lock unlock]; return; }
        finished = YES;
        [lock unlock];
        NSString *output = [NSString stringWithContentsOfFile:outputPath
            encoding:NSUTF8StringEncoding error:nil] ?: @"";
        if (!output.length) output = message ?: @"";
        CLOG("[pkg-process] finish status=%d state=%@", status, lastState);
        if (requestedPid > 0) [extension _kill:SIGKILL];
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(status, output);
        });
    };

    NSTimeInterval timeout = 60.0;
    const char *timeoutEnv = getenv("KAGURA_PKG_TIMEOUT");
    if (timeoutEnv && timeoutEnv[0]) {
        double requested = atof(timeoutEnv);
        if (requested >= 5.0 && requested <= 300.0) timeout = requested;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        finish(-1, [NSString stringWithFormat:
            @"Timed out after %.0fs waiting for the package process (%@). Check Logs.",
            timeout, lastState]);
    });

    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        if (!identifier) {
            finish(-1, @"The LiveProcess extension did not accept the request. Is a guest already running?");
            return;
        }
        [lock lock];
        BOOL alreadyFinished = finished;
        [lock unlock];
        if (alreadyFinished) {
            if (requestedPid > 0) [extension _kill:SIGKILL];
            return;
        }
        requestedPid = [extension pidForRequestIdentifier:identifier];
        CLOG("[pkg-process] pid=%d status=%s", requestedPid, statusPath.UTF8String);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int status = -1;
            BOOL gotFinal = NO;
            NSString *state = @"appex started";
            NSUInteger steps = (NSUInteger)(timeout * 10.0);
            for (NSUInteger i = 0; i < steps; i++) {
                NSString *raw = [NSString stringWithContentsOfFile:statusPath
                    encoding:NSUTF8StringEncoding error:nil];
                if (raw.length) {
                    NSString *trim = [raw stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceAndNewlineCharacterSet];
                    CLOG("[pkg-process] poll raw=%s", trim.UTF8String ?: "-");
                    if (trim.length && ![trim isEqualToString:@"RUNNING"] &&
                        ![trim isEqualToString:@"BINDFS"] && ![trim isEqualToString:@"APT"]) {
                        status = trim.intValue;
                        gotFinal = YES;
                        break;
                    }
                    if (trim.length) state = trim;
                }
                usleep(100 * 1000);
            }
            if (!gotFinal) {
                finish(-1, [NSString stringWithFormat:
                    @"The package process did not finish (state=%@). Check Logs.", state]);
                return;
            }
            finish(status, @"");
        });
    }];
}

@end
