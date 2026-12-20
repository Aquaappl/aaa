// Escapist — the guest runtime: everything that runs inside a LiveProcess extension process
// around the guest program, making it behave as a process of Escapist's kernel.
//
//   main.m          extension entry, check-in with the kernel, loading and starting the program
//   EKGuestRPC.c    calls to the kernel
//   EKRebind.c      redirecting calls of guest images to the runtime (GOT rebinding)
//   EKProc.c        process identity: pids, groups, sessions, credentials, signals, waiting
//   EKFork.c        fork() and vfork() by running the child inside this process, then rolling back
//   EKSpawn.c       posix_spawn, exec*, system, popen: new processes are the kernel's
//   EKFiles.c       virtual ownership, paths a sandboxed process may not use, terminals
//   EKServices.m    Mach / XPC services through the kernel's launchd; peer identity
//   EKTweaks.m      ellekit and MSHookFunction without writable code
//   EKAppSupport.m  app-only adjustments (URLs, app groups)
//   EKCrash.c       logs: os_log / syslog copies, crashes, uncaught exceptions
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/param.h>
#include <sys/types.h>
#include "../Shared/EKRPC.h"
#include "../Shared/EKProtocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pid_t pid, ppid, pgid, sid;      // the actor: this process, or the fork() child it emulates
    uid_t uid, euid, suid;
    gid_t gid, egid, sgid;
    mode_t umask;
    char login[MAXLOGNAME];
} ek_ident_t;

typedef struct {
    pid_t basePid;                   // this process's own virtual pid (unchanged by fork emulation)
    pid_t realPid;
    mach_port_t kport;
    bool isApp;
    bool deckWorker;                // geometry only, no system service fallback
    bool tweaks;
    char path[PATH_MAX];             // executable (real path)
    char jbroot[PATH_MAX];
    size_t jbrootLen;
    char rootfs[PATH_MAX];
    size_t rootfsLen;
    char logdir[PATH_MAX];
    char bundleID[256];
    char bundlePath[PATH_MAX];
    char home[PATH_MAX];
} ek_proc_t;

extern ek_ident_t ek_id;
extern ek_proc_t ek_proc;

// ---- RPC (EKGuestRPC.c) ----
/// Calls the kernel as the current actor. Returns 0 or an errno value; *reply (retained) may be NULL.
int ek_call(uint32_t op, CFMutableDictionaryRef req, CFDictionaryRef *reply,
            const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition,
            mach_port_t **rports, uint32_t *nrports);
/// Shorthand: no ports. `req` may be NULL.
int ek_call0(uint32_t op, CFMutableDictionaryRef req, CFDictionaryRef *reply);
/// A request dictionary with the given string/int pairs (keys are C strings).
CFMutableDictionaryRef ek_req(void);
void ek_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/// A message the program itself logged (os_log / NSLog / syslog), as one line of at most a few
/// hundred bytes: some apps log whole HTTP responses, which buried everything else in guest.log.
void ek_log_message(const char *kind, const char *msg);
/// The tweak injector that ek_tweaks_load() loaded, or NULL.
extern const char *ek_tweaks_injector;
/// EK_LOG_QUIET=1 in the environment (the Logs screen's own checks): routine lines are left out.
bool ek_log_quiet(void);

// ---- rebinding (EKRebind.c) ----
/// Registers `replacement` for every call a guest image makes to `replacee`.
void ek_rebind(void *replacee, void *replacement);
/// The same, looking the replacee up by name (for functions the iOS SDK marks unavailable).
void ek_rebind_named(const char *name, void *replacement);
/// Applies the registered rebinds to every loaded image and to every image loaded later.
void ek_rebind_commit(void);
/// SecItem* calls naming an access group the extension lacks are made again without it (EKKeychain.m).
void ek_keychain_install(void);
/// The replacement for `fn`, or `fn`.
void *ek_rebind_map(void *fn);
/// Rebinds in every image except the one holding `exceptIn` (used for MSHookFunction).
void ek_rebind_function_hook(void *target, void *replacement, const void *exceptIn);
/// Is `header` one of the dyld shared cache's images?
bool ek_in_shared_cache(const void *address);

// ---- the parts' installers ----
void ek_proc_install(void);
void ek_dyld_map_install(const char *home);
/// Once per kernel boot: removes the code clones made before it (EKDyldMap.c).
void ek_dyld_prune_clones(double bootTime);
int ek_dyld_map_stats(int *failed);
// where the breakpoint on dyld's mmap sits (0 when not installed), for the crash report
uint64_t ek_dyld_map_stub(void);
void ek_fork_install(void);
void ek_spawn_install(void);
void ek_files_install(void);
/// Moves /var/jb strings of programs roothide Patcher converted to the jbroot (EKRootless.c).
void ek_rootless_install(void);
/// libroot for rootless code when the jbroot has no libroot.dylib: a handle for dlopen, or NULL (EKRootless.c).
/// The program itself was converted by roothide Patcher (set by EKRootless.c).
extern bool ek_rootless_program;
void *ek_libroot_open(const char *path);
bool ek_libroot_is_handle(void *handle);
void *ek_libroot_sym(const char *symbol);
void ek_services_install(void);
void ek_crash_install(void);
void ek_tweaks_prepare(void);       // before the program image is loaded
void ek_tweaks_load(CFArrayRef excluded);          // after it, before its main
void ek_app_install(void);
void ek_badge_install(void);
/// apps and the SpringBoard: FrontBoard relaunch requests (SBSRelaunchAction) → Escapist's SpringBoard restarts (EKRespring.m).
void ek_respring_install(void);
/// The loader's "Rootless packages" switch (EKRootlessDebs.c): the index rewrite after a rename into
/// apt's lists, and the conversion of rootless .debs handed to dpkg (a new argv to free, or NULL).
bool ek_rootless_mode(void);
void ek_rootless_index_written(const char *path);
char **ek_rootless_convert_debs(const char *path, char *const argv[]);         // apps: icon badges → the kernel → SpringBoard
void ek_now_playing_install(void);   // apps: MPNowPlayingInfoCenter → SpringBoard's widget

// ---- shared between parts ----
/// True while a fork() child is being emulated (any level).
bool ek_forking(void);
// Lets the parked fork children (EKFork.c) run before the process waits for a child or exits.
void ek_fork_run_parked(void);
/// Ends the innermost emulated fork() child: `exec` = it became a real process (the kernel started
/// it), else it exited with `status`. Never returns (continues in the parent's fork()).
void ek_fork_child_done(bool exec, int status) __attribute__((noreturn));
/// Real path of a guest path a sandboxed process cannot use (var/mobile, tmp…), or NULL.
const char *ek_map_path(const char *path, char *buf, size_t size);
/// Resolves an executable the way the kernel will (jbroot first); returns true if it exists.
bool ek_find_executable(const char *path, char *out, size_t size);
/// The guest's current descriptors that a new process inherits (not close-on-exec).
int ek_inheritable_fds(int *fds, int max);
/// NSTask support (EKTask.m): spawn with stdio and directory, wait, kill — as the guest's own calls.
int ek_task_spawn_root(pid_t *pid, const char *path, char *const argv[], char *const envp[], int in, int out, int errfd);
int ek_task_spawn(pid_t *pid, const char *path, char *const argv[], char *const envp[], const char *cwd,
                  int in, int out, int errfd);
pid_t ek_task_wait(pid_t pid, int *status, int options);
int ek_task_kill(pid_t pid, int sig);
void ek_task_install(void);
/// Sends a spawn to the kernel. `fds`/`targets` describe the child's table (ours, not consumed).
int ek_spawn_rpc(const char *path, char *const argv[], char *const envp[], const char *cwd,
                 const int *fds, const int *targets, int nfds, pid_t pgroup, bool setsid, bool resetids,
                 bool exec, pid_t *outPid);
/// Exits for real without telling the kernel (after exec handed the pid to a new process).
void ek_vanish(void) __attribute__((noreturn));
/// exit() for the process itself (records the status the kernel is told at the very end).
void ek_exit_process(int status) __attribute__((noreturn));
/// The program's main returned `status`.
void ek_main_returned(int status) __attribute__((noreturn));
/// Kernel identity of a process by real pid (cached); returns false if unknown.
bool ek_proc_from_real(pid_t real, pid_t *vpid, uid_t *euid, gid_t *egid, uid_t *ruid, gid_t *rgid);

// Originals (the runtime's own references resolve to libSystem directly).
int ek_real_kill(pid_t pid, int sig);
/// Logs "identity: <what> <detail>" once per distinct pair (EKServices.m).
void ek_log_once(const char *what, const char *detail);

#ifdef __cplusplus
}
#endif
