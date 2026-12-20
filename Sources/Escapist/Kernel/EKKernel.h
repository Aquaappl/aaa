// Escapist — the kernel: Escapist.app's own process acting as the operating system for its guests.
//
// Every guest program runs in its own LiveProcess extension process. The kernel gives each one a
// virtual pid and keeps the process tree (parents, process groups, sessions, credentials, exit
// status), starts processes (posix_spawn, exec, fork children), answers waitpid, delivers
// signals, registers Mach services between guests (launchd), runs the jbroot's LaunchDaemons and
// signs guest code. It never touches anything outside Escapist's own container.
#pragma once
#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, EKProcState) {
    EKProcReserved = 0,   // a fork() child the parent is still emulating
    EKProcStarting,
    EKProcRunning,
    EKProcZombie,
};

@class EKProcess;

/// Called on the main queue for every app-kind process that starts (the shell shows its scene).
typedef void (^EKAppLaunchHandler)(EKProcess *process);

@interface EKProcess : NSObject
@property pid_t pid, ppid, pgid, sid;
@property pid_t realPid;
@property uid_t uid, euid, suid;
@property gid_t gid, egid, sgid;
@property mode_t umask;
@property (copy) NSString *path;              // executable (real path)
@property (copy) NSArray<NSString *> *argv;
@property (copy) NSArray<NSString *> *env;
@property (copy) NSString *cwd;
@property (copy, nullable) NSString *bundleID;
@property (copy, nullable) NSString *bundlePath;
@property (copy, nullable) NSString *home;
@property BOOL isApp;
@property (atomic) BOOL firstWindowReady;
@property BOOL tweaks;
@property BOOL linkeditBypass;
@property EKProcState state;
@property int waitStatus;
@property (nullable) NSArray<NSNumber *> *fdTargets;
@property (nullable) NSArray<NSNumber *> *fds;       // kernel-held descriptors until check-in
@property (copy, nullable) NSString *token;
@property (strong, nullable) id extension;           // NSExtension
@property (strong, nullable) id fbProcess;           // FBProcess
@property (strong, nullable) NSUUID *requestID;
@property NSInteger generation;                      // bumps on exec
@property int lastSignal;
@property (copy, nullable) NSString *springBoardRun;
@property (copy, nullable) NSString *daemonLabel;
@property (copy, nullable) NSString *stdioLog;       // daemons: where stdout/stderr go
@property double startTime;                          // seconds since 1970
@property double launchTime;                         // this executable's launch (spawn or exec), seconds since 1970
@property (copy, nullable) NSString *shellFailure; // first signalled shell in this command tree
@property BOOL quiet;                                // EK_LOG_QUIET=1: its routine lines stay out of kernel.log
@property int pendingSignal;                         // sent before the process was up
@property (strong, nullable) id launchSlot;           // EKLaunchSlot: the extension process this incarnation runs in
@property BOOL spare;                                 // a started extension process waiting to become a process
@property (readonly) NSString *name;
- (NSDictionary *)infoDictionary;
@end

@interface EKKernel : NSObject
@property (class, readonly) EKKernel *shared;
@property (readonly) mach_port_t port;               // receive right; guests get send rights
@property (copy, nullable) EKAppLaunchHandler appLaunchHandler;
@property (copy, nullable) void (^appExitHandler)(EKProcess *process);
@property (copy, nullable) void (^shellActionHandler)(NSString *action, NSDictionary *request);
@property (readonly) BOOL booted;

/// Starts the RPC server, check-in listener, LaunchDaemons. Safe to call once.
- (void)boot;

/// Spawns a guest program as a child of `parent` (nil = the kernel itself, pid 1).
/// `fds` maps target descriptor → host descriptor (dup'ed by the call). Completion on any queue.
- (void)spawnPath:(NSString *)path argv:(NSArray<NSString *> *)argv env:(nullable NSArray<NSString *> *)env
              cwd:(nullable NSString *)cwd fds:(nullable NSDictionary<NSNumber *, NSNumber *> *)fds
           parent:(nullable EKProcess *)parent uid:(uid_t)uid gid:(gid_t)gid
       completion:(void (^_Nullable)(EKProcess *_Nullable process, int error))completion;

/// Opens an installed app (or the loader pseudo-app) as a new process, or brings it forward.
- (void)openApplication:(NSString *)bundleID url:(nullable NSString *)url;
/// Reports lookup or spawn failures on the main queue. Success goes to appLaunchHandler.
- (void)openApplication:(NSString *)bundleID url:(nullable NSString *)url failure:(nullable void (^)(int error))failure;

/// Runs a command (resolved in the jbroot) with stdout+stderr into a pipe, waits up to `timeout`
/// seconds and returns "exit N"/"signal N" plus the output. Never call on the main thread.
- (NSString *)runCommand:(NSArray<NSString *> *)argv timeout:(NSTimeInterval)timeout;
- (int)runCommand:(NSArray<NSString *> *)argv timeout:(NSTimeInterval)timeout output:(NSString *_Nullable *_Nullable)output;

- (void)kill:(pid_t)pid signal:(int)sig;
- (nullable EKProcess *)processForPid:(pid_t)pid;
- (nullable EKProcess *)processForBundleID:(NSString *)bundleID;
- (NSArray<EKProcess *> *)allProcesses;
/// A text table of every process (for the logs).
- (NSString *)processTable;
@end

NS_ASSUME_NONNULL_END
