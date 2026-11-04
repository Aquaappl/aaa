#ifndef KGVirtualSession_h
#define KGVirtualSession_h

#include "KGVirtualFD.h"

// Explicit-I/O tools only. No emulated fork, libc FILE* interposition, or
// process-global stdio/cwd/environment changes. Mains must return normally;
// native exit/abort and unsupervised helper threads are NOT safe here.
enum { KGVirtualSessionCapSessionIO = 1 << 0 };
typedef int KGVirtualSessionMain(int argc, char *const argv[], char *const envp[]);
typedef int (*KGVirtualSessionResolveFn)(void *context, const char *path,
    KGVirtualSessionMain **outMain, int *outCapabilities);
typedef struct KGVirtualSession KGVirtualSession;

// Resolver registration is synchronized. The callback/context must remain valid
// until all runs that used them finish. Each run snapshots the resolver once.
void KGVirtualSessionSetResolver(KGVirtualSessionResolveFn resolver, void *context);

// Image resolver for tools that must run from a dlopen'ed copy (dpkg family).
// The engine calls release(handle) after the main returns, on every path. Tried
// before the plain resolver; a nonzero return falls through to it.
typedef void (*KGVirtualSessionReleaseFn)(void *handle);
typedef int (*KGVirtualSessionImageResolveFn)(void *context, const char *path,
    KGVirtualSessionMain **outMain, int *outCapabilities, void **outHandle);
void KGVirtualSessionSetImageResolver(KGVirtualSessionImageResolveFn resolver,
                                      void *context, KGVirtualSessionReleaseFn release);

// NULL envp snapshots the host environment. Non-NULL envp, including an empty
// vector, is used exactly as supplied. The caller owns the session and must
// join all users before destroying it. Setters can safely overlap runs.
KGVirtualSession *KGVirtualSessionCreate(char *const envp[]);
void KGVirtualSessionDestroy(KGVirtualSession *session);
int KGVirtualSessionSetEnvp(KGVirtualSession *session, char *const envp[]);
// Context-local path prefix; does not chdir or validate guest filesystem access.
int KGVirtualSessionSetCwd(KGVirtualSession *session, const char *path);
int KGVirtualSessionCopyCwd(KGVirtualSession *session, char *buffer, size_t size);

// Paths are physical/native at this layer. Relative paths use the session's
// cwd. A bindfs adapter must map guest paths before calling these APIs.
int KGVirtualSessionOpen(KGVirtualSession *session, const char *path, int flags, mode_t mode);
int KGVirtualSessionPipe(KGVirtualSession *session, int endpoints[2], int flags);
int KGVirtualSessionClose(KGVirtualSession *session, int fd);
int KGVirtualSessionDup2(KGVirtualSession *session, int source, int target);
// Export a session slot to a native descriptor (borrower closes it).
int KGVirtualSessionExportFD(KGVirtualSession *session, int fd);
// Optional guest->physical path mapper for redirection targets (bindfs on
// device). The callback must be thread-safe and outlive the session. Without a
// mapper, redirection paths are used as native paths, relative to the cwd.
typedef const char *(*KGVirtualSessionPathMapFn)(void *context, const char *guestPath,
                                                 int create, char *buffer, size_t size);
void KGVirtualSessionSetPathMapper(KGVirtualSession *session,
                                   KGVirtualSessionPathMapFn mapper, void *context);

enum {
    KGVirtualRedirectionTruncate = 0, // O_WRONLY|O_CREAT|O_TRUNC
    KGVirtualRedirectionAppend   = 1, // O_WRONLY|O_CREAT|O_APPEND
    KGVirtualRedirectionRead     = 2, // O_RDONLY
    KGVirtualRedirectionDup      = 3, // dup2(sourceFD, fd) inside the stage table
    KGVirtualRedirectionClose    = 4, // close fd in the stage table (EBADF ignored)
};
typedef struct {
    int fd;             // target slot (0..2 supported by the command layer)
    int kind;
    const char *path;   // for open kinds (guest-relative allowed)
    int sourceFD;       // for KGVirtualRedirectionDup
} KGVirtualRedirection;

// Like RunPipeline, but each stage applies its redirections after pipeline
// wiring and before its main starts; any open/dup failure starts nothing.
int KGVirtualSessionRunPipelineRedirections(KGVirtualSession *session,
    char *const *const stages[], const KGVirtualRedirection *const redirections[],
    const int counts[], int stageCount, int *exitStatus);

// Asynchronous child inside a session, the explicit-I/O replacement for
// fork+exec. The child gets a table cloned from the session, its own redirection
// list and a snapshot of cwd/env, and starts immediately unless capability
// resolution fails (ENOENT/ENOTSUP, nothing started). Native mains cannot be
// cancelled, so JobCancel always fails with ENOTSUP rather than pretending.
typedef struct KGVirtualSessionJob KGVirtualSessionJob;
int KGVirtualSessionSpawn(KGVirtualSession *session, char *const argv[],
                          const KGVirtualRedirection *redirections, int redirectionCount,
                          KGVirtualSessionJob **job);
// Joins the child and frees the job. *status receives a waitpid-style word.
int KGVirtualSessionJobWait(KGVirtualSessionJob *job, int *status);
// nonblock=0 waits like JobWait (and frees the job); nonblock=1 returns 0 when
// *status is ready (job still must be waited) or 1 while the child runs.
int KGVirtualSessionJobPoll(KGVirtualSessionJob *job, int *status, int nonblock);
int KGVirtualSessionJobCancel(KGVirtualSessionJob *job);
// Session owning the currently running main (NULL outside a run).
KGVirtualSession *KGVirtualSessionCurrent(void);
// Spawn from the CURRENT run: the child table is cloned from this run's table
// (inherited descriptors) and uses this run's cwd/env/session mapper. This is
// the call a migrated tool uses in place of fork+exec.
int KGVirtualSessionSpawnInCurrentContext(char *const argv[],
    const KGVirtualRedirection *redirections, int redirectionCount,
    KGVirtualSessionJob **job);
// Same, but the child's stdio comes from native host descriptors (bind them as
// fd 0/1/2). Pass -1 to inherit this run's fd. Used by the exec-bridge adapter.
int KGVirtualSessionSpawnWithNativeStdio(char *const argv[], int nativeIn,
    int nativeOut, int nativeErr, KGVirtualSessionJob **job);
// Bind a BORROWED host descriptor to a virtual slot (retains its own duplicate).
int KGVirtualSessionBindFD(KGVirtualSession *session, int hostFD, int target);
ssize_t KGVirtualSessionRead(KGVirtualSession *session, int fd, void *buffer, size_t length);
ssize_t KGVirtualSessionWrite(KGVirtualSession *session, int fd, const void *buffer, size_t length);

// Synchronous caller API, concurrent stage execution. argv/env/cwd/FD tables
// are copied before starting ANY main. Every stage is capability-checked first.
// A missing command returns ENOENT; a legacy main returns ENOTSUP. Setup/spawn
// failure starts no mains; all prepared tables and waiting threads are reaped.
// Returns 0 with a waitpid-style status, -1 with errno on infrastructure failure.
// Ordinary nonzero tool exits are not infrastructure errors; pipeline status is
// the LAST stage's exit status. Cancellation of arbitrary native mains is not
// supported. Do not call these synchronous APIs from an NIO/UI event loop.
int KGVirtualSessionRun(KGVirtualSession *session, const char *path,
    char *const argv[], int *exitStatus);
int KGVirtualSessionRunPipeline(KGVirtualSession *session,
    char *const *const stages[], int stageCount, int *exitStatus);

// A run inherits session descriptors except FD_CLOEXEC (fork + exec). Pipe endpoints used only
// for capturing output MUST be closed by the owner before waiting for EOF.
// Missing fd 0/1/2 is replaced by /dev/null, never the host stdio.
// Helpers outside a run retain normal native behavior for migrated tool code.
ssize_t KGVirtualSessionTLSWrite(int fd, const void *buffer, size_t length);
ssize_t KGVirtualSessionTLSRead(int fd, void *buffer, size_t length);
int KGVirtualSessionTLSDprintf(int fd, const char *format, ...) __attribute__((format(printf, 2, 3)));
char *KGVirtualSessionTLSGetEnv(const char *name);
int KGVirtualSessionTLSIsActive(void);
// Capture a tool's exit() as a normal return of its own run (waitpid-style
// status). Returns 1 when captured; the caller must not continue normally.
int KGVirtualSessionTLSExit(int status);
// Register (or clear, with NULL) a cleanup that runs after the main returns or
// after an exit-trap longjmp; used to release locks and stream redirections.
void KGVirtualSessionTLSSetCleanup(void (*cleanup)(void *), void *context);
const char *KGVirtualSessionResolvePath(const char *path, char *buffer, size_t size);

#ifdef KG_VIRTUAL_SESSION_TESTING
// Fail thread creation after N successes; -1 disables. No production hooks.
void KGVirtualSessionTestFailThreadAfter(int successes);
#endif

#endif
