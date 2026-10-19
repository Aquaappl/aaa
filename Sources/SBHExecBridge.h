//
//  SBHExecBridge.h
//  SBHost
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

NS_ASSUME_NONNULL_BEGIN

// Install the spawn/exit/wait hooks. Idempotent. Call once at host startup.
void SBHExecBridgeStart(void);
// Explicitly rebind the spawn family inside a JUST-LOADED guest image (any code address
// in it). Logs pre/post GOT reference counts to the exec-bridge log.
void SBHExecBridgeRebindGuestImage(void *anyAddrInGuest);
void SBHExecBridgeGetSpawnHookCounts(uint64_t *spawn, uint64_t *spawnp);

// Register an in-process implementation for an executable path (bindfs-absolute, e.g.
// "/var/jb/usr/bin/dpkg"). mainFn has C main semantics: int main(int argc, char *argv[], char *envp[]).
// Re-registering a path replaces the previous implementation.
void SBHExecBridgeRegister(const char *path, void *mainFn);

// Run a registered program synchronously in-process (no hook involvement). Returns the
// program's exit status, or -1 with errno=ENOENT if not registered. Used by the Terminal
// guest and by tests.
int SBHExecBridgeRunSync(const char *path, char *const argv[], char *const envp[]);

// Register an isolated guest: each spawn gets a PRIVATE copy of the tool dylib (fresh
// globals - the in-process replacement for fork()'s address-space isolation). symbol is
// the C entry exported by SBHTools ("<tool>_main").
void SBHExecBridgeRegisterIsolated(const char *path, const char *symbol);

// Direct runner access for callers that already hold the file actions (Sileo path keeps
// using posix_spawn, which dispatches here).
// Direct runner access for callers inside the host binary (litehook cannot rebind calls from
// the image the hooks live in). Sileo and other guest dylibs keep using plain posix_spawn /
// waitpid — their calls ARE intercepted.
int SBHExecBridgePosixSpawn(pid_t *pid, const char *path,
                            const posix_spawn_file_actions_t *file_actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]);
int  SBHExecBridgeWaitPid(pid_t pid, int *status, int options);
void SBHExecBridgeFaInit(posix_spawn_file_actions_t *a);
void SBHExecBridgeFaAddDup2(posix_spawn_file_actions_t *a, int newfd, int target);
void SBHExecBridgeFaAddClose(posix_spawn_file_actions_t *a, int fd);
void SBHExecBridgeFaAddOpen(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode);
void SBHExecBridgeFaAddChdir(posix_spawn_file_actions_t *a, const char *path);
void SBHExecBridgeFaDestroy(posix_spawn_file_actions_t *a);

// Number of guest programs currently running (diagnostics).
int SBHExecBridgeActiveCount(void);
// True while the in-process terminal bridge owns a fake PTY master descriptor.
int SBHExecBridgePTYActive(void);

NS_ASSUME_NONNULL_END
