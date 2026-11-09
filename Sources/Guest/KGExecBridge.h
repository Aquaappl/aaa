//
//  KGExecBridge.h
//  KAGURA
//
//  In-process process engine: iOS denies fork/vfork/posix_spawn entirely (probed on-device:
//  EPERM for all three), so "child processes" become pthreads that run converted Mach-O
//  dylib mains inside this process, with virtual pids served to hooked waitpid/wait.
//  This is the same architecture a-Shell's ios_system uses (commands as embedded dylibs,
//  no subprocesses ever). Foreign ELF is never executed.
//

#import <Foundation/Foundation.h>
#import <spawn.h>
#include <stdint.h>
#include "KGVirtualSession.h"

NS_ASSUME_NONNULL_BEGIN

// Install the spawn/exit/wait hooks. Idempotent. Call once at host startup.
void KGExecBridgeStart(void);
// Explicit isolated-I/O path for audited native builtins only (cat, ls,
// readlink, uname, id/whoami, true/false, mkdir/rmdir/rm/chmod/chown/chgrp,
// ln/cp/mv/touch/install, sleep, killall). Does not install legacy exec hooks.// bash/dash/apt/dpkg are intentionally ENOTSUP here until their internal
// stdio/fork state has been ported. Caller owns and destroys the session.
KGVirtualSession * _Nullable KGExecBridgeCreateVirtualSession(char *const _Nullable envp[]);
// Explicitly rebind the spawn family inside a JUST-LOADED guest image (any code address
// in it). Logs pre/post GOT reference counts to the exec-bridge log.
void KGExecBridgeRebindGuestImage(void *anyAddrInGuest);

// Diagnostic: address of one of the bridge hooks ("fork", "ie_execv", "execve"), or NULL.
void *KGExecBridgeDebugHook(const char *name);
void KGExecBridgeGetSpawnHookCounts(uint64_t *spawn, uint64_t *spawnp);

// Register an in-process implementation for an executable path (bindfs-absolute, e.g.
// "/var/jb/usr/bin/dpkg"). mainFn has C main semantics: int main(int argc, char *argv[], char *envp[]).
// Re-registering a path replaces the previous implementation.
void KGExecBridgeRegister(const char *path, void *mainFn);

// Run a registered program synchronously in-process (no hook involvement). Returns the
// program's exit status, or -1 with errno=ENOENT if not registered. Used by the Terminal
// guest and by tests.
int KGExecBridgeRunSync(const char *path, char *const argv[], char *const envp[]);

// Run a registered program with stdin=/dev/null, stdout=outFd, stderr=errFd.
// Serialized: file actions are process-wide, so only one captured command runs at a time.
// The caller owns outFd/errFd and must close them.
int KGExecBridgeRunCaptured(const char *path, char *const argv[], char *const envp[],
                            int outFd, int errFd);

// Convenience for the SSH server: run `bash -c command` with the kagura PATH/HOME.
int KGSSHRunShellCommand(const char *command, int outFd, int errFd);

// Diagnostic: run the apt install archive prefetch directly.
void KGExecBridgePrefetchAptInstall(char *const argv[]);
// Restrictive fast path for SSH exec: quoting + '|' pipelines over audited
// session-capable builtins only, run in a throwaway virtual session with the
// kagura PATH/HOME and the supplied guest cwd. inFd/outFd/errFd are borrowed
// native descriptors owned by the caller. Returns 0 with *exitStatus when the
// command was handled here. Returns -1 with EINVAL/ENOENT/ENOTSUP when the
// line or its commands are outside the fast path (caller falls back to a real
// shell; nothing was executed); any other errno is a real failure — do NOT
// re-run the line in bash after partial side effects.
int KGExecBridgeRunVirtualCommand(const char *commandLine, const char *currentDirectory,
                                  int inFd, int outFd, int errFd, int *exitStatus);
// Borrowed stdin; the caller must keep all three FDs alive until return.
// Returns -1/EBUSY rather than indefinitely queueing behind a live native shell.
int KGSSHRunShellCommandWithInput(const char *command, int inFd, int outFd, int errFd);

// Long-lived shell session for SSH: stdin/stdout/stderr pipes. The caller owns
// inFd/outFd/errFd and must call KGExecBridgeShellClose(pid) when the shell ends.
// Only one session is allowed at a time (the bridge's fd table is process-wide).
int KGExecBridgeSpawnShell(const char *path, char *const argv[], char *const envp[],
                           int *inFd, int *outFd, int *errFd, pid_t *pid);
int KGExecBridgeSpawnBashShell(int *inFd, int *outFd, int *errFd, pid_t *pid);
void KGExecBridgeShellClose(pid_t pid);
// Reap/release once and return the shell exit code (128+signal when signaled).
int KGExecBridgeShellWait(pid_t pid);

// Register an isolated guest: each spawn gets a PRIVATE copy of the tool dylib (fresh
// globals - the in-process replacement for fork()'s address-space isolation). symbol is
// the C entry exported by KGTools ("<tool>_main").
void KGExecBridgeRegisterIsolated(const char *path, const char *symbol);

// Direct runner access for callers that already hold the file actions (Sileo path keeps
// using posix_spawn, which dispatches here).
// Direct runner access for callers inside the host binary (litehook cannot rebind calls from
// the image the hooks live in). Sileo and other guest dylibs keep using plain posix_spawn /
// waitpid — their calls ARE intercepted.
int KGExecBridgePosixSpawn(pid_t *pid, const char *path,
                            const posix_spawn_file_actions_t *file_actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]);
int  KGExecBridgeWaitPid(pid_t pid, int *status, int options);
void KGExecBridgeFaInit(posix_spawn_file_actions_t *a);
void KGExecBridgeFaAddDup2(posix_spawn_file_actions_t *a, int newfd, int target);
void KGExecBridgeFaAddClose(posix_spawn_file_actions_t *a, int fd);
void KGExecBridgeFaAddOpen(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode);
void KGExecBridgeFaAddChdir(posix_spawn_file_actions_t *a, const char *path);
void KGExecBridgeFaDestroy(posix_spawn_file_actions_t *a);

// Number of guest programs currently running (diagnostics).
int KGExecBridgeActiveCount(void);

// Private stdin/stdout/stderr for the guest running on this thread (the spawn's dup2
// sources), so a long-lived in-process method is not disturbed when another guest starts.
void KGExecBridgeCurrentStdio(int *inFd, int *outFd, int *errFd);

// Register a command whose guest only reads/writes its private stdio descriptors. Required
// for long-lived in-process programs that run concurrently with their own parent (apt's
// acquire methods): the spawn's dup2 onto 0/1/2 would otherwise hijack the parent's stdout
// for as long as the guest lives.
void KGExecBridgeMarkPrivateStdio(const char *path);

// Absolute path of the host .app bundle (safe to call while a guest is running).
NSString *KGHostBundlePath(void);
// True while the in-process terminal bridge owns a fake PTY master descriptor.
int KGExecBridgePTYActive(void);

NS_ASSUME_NONNULL_END
