// Escapist — kernel internals shared by EKKernel.m, EKLaunchd.m and EKBuiltins.m.
#pragma once
#import "EKKernel.h"
#include "../../Shared/EKRPC.h"

NS_ASSUME_NONNULL_BEGIN

/// One RPC request waiting for (or getting) its answer.
@interface EKRequest : NSObject
@property uint32_t op;
@property (nullable) NSDictionary *body;
@property mach_port_t replyPort;     // send-once
@property pid_t realPid;
@property (nullable) NSArray<NSNumber *> *ports;   // received rights (fileports / sends), owned
@property (weak, nullable) EKProcess *caller;
@property BOOL answered;
- (void)reply:(nullable NSDictionary *)body;
- (void)reply:(nullable NSDictionary *)body ports:(nullable NSArray<NSNumber *> *)ports disposition:(mach_msg_type_name_t)disposition;
- (void)fail:(int)err;
/// Releases any received rights the handler did not take.
- (void)dropPorts;
@end

/// A spawn as asked for by a guest or by the kernel itself.
@interface EKSpawnRequest : NSObject
@property (copy) NSString *path;
@property (copy) NSArray<NSString *> *argv;
@property (copy, nullable) NSArray<NSString *> *env;
@property (copy, nullable) NSString *cwd;
@property (nullable) NSDictionary<NSNumber *, NSNumber *> *fds;   // target → kernel-owned fd
@property pid_t pgroup;      // -1: inherit, 0: own pid, >0: that group
@property BOOL setsid;
@property BOOL resetIDs;
@property BOOL isExec;       // replaces `parent` itself
@property pid_t reserved;    // fills a fork() child reserved earlier
@property BOOL forceApp;
@property (copy, nullable) NSString *daemonLabel;
@property (copy, nullable) NSString *stdioLog;
@property BOOL hasCreds;
@property uid_t uid;
@property gid_t gid;
@end

@interface EKKernel ()
@property (readonly) dispatch_queue_t queue;        // all process-table state lives on this queue
@property (readonly) NSMutableDictionary<NSNumber *, EKProcess *> *procs;
@property (readonly) EKProcess *launchdProcess;
@property (readonly, nullable) NSString *jbroot;

/// Spawns on the kernel queue. `parent` may be the kernel's init process.
- (void)spawn:(EKSpawnRequest *)request parent:(EKProcess *)parent
   completion:(void (^)(EKProcess *_Nullable process, int error))completion;
/// Runs `block` (on the kernel queue) when `process` has exited — at once if it already has.
- (void)whenExited:(EKProcess *)process run:(void (^)(EKProcess *process))block;
/// Runs `block` synchronously on the kernel queue (also when already on it).
- (void)sync:(dispatch_block_t)block;
/// Marks a process as exited (kernel queue).
- (void)process:(EKProcess *)process exitedWithStatus:(int)status;
- (void)deliverSignal:(int)sig to:(EKProcess *)target;
/// Every live process in process group `pgid` (kernel queue).
- (NSArray<EKProcess *> *)processGroup:(pid_t)pgid;
- (NSArray<NSString *> *)defaultEnvForUID:(uid_t)uid;
- (NSString *)defaultCwdForUID:(uid_t)uid;
@end

// EKTTY.m — emulated terminals
@interface EKTTYs : NSObject
@property (class, readonly) EKTTYs *shared;
- (void)openpty:(EKRequest *)request;
- (void)handle:(EKRequest *)request;
- (void)processExited:(EKProcess *)process;
- (NSString *)status;
@end

// EKNowPlaying.m — the now-playing relay between apps and SpringBoard
@interface EKNowPlaying : NSObject
@property (class, readonly) EKNowPlaying *shared;
- (void)handle:(EKRequest *)request;
- (void)processExited:(EKProcess *)process;
@end

// EKLaunchd.m — Mach services and LaunchDaemons
@interface EKLaunchd : NSObject
@property (class, readonly) EKLaunchd *shared;
- (void)registerService:(NSString *)name port:(mach_port_t)port owner:(EKProcess *)owner;
- (void)lookupService:(NSString *)name request:(EKRequest *)request;
- (void)processExited:(EKProcess *)process;
/// Reads the jbroot's LaunchDaemons and starts RunAtLoad / KeepAlive ones (kernel queue).
- (void)loadDaemons;
/// launchctl, as a builtin: returns the exit status, writes output into `output`.
- (int)launchctl:(NSArray<NSString *> *)args output:(NSMutableString *)output;
- (NSString *)status;
@end

/// Commands the kernel answers itself instead of running (launchctl, uicache, sbreload, killall…):
/// the guest's own copy cannot reach iOS's launchd / LaunchServices from inside the sandbox.
/// Returns YES if `argv` was handled; `status` / output then describe the result.
BOOL EKRunBuiltin(NSString *resolvedPath, NSArray<NSString *> *argv, NSMutableString *output, int *status);

NS_ASSUME_NONNULL_END
