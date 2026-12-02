//
//  KGExecBridge.m
//  KAGURA
//
//  In-process process engine.
//
//  On-device probes (iOS 27.0, iPhone 16e) proved that the app sandbox denies every
//  process-creation path: fork -> EPERM, vfork -> EPERM, posix_spawn -> EPERM (even for a
//  copy of our own signed binary). Guest tools therefore cannot run as child processes.
//
//  Architecture (same as a-Shell's ios_system): every guest tool is converted into a Mach-O
//  dylib whose C main is registered under its logical path ("/var/jb/usr/bin/dpkg", ...).
//  posix_spawn of a registered path starts a pthread that runs the main with a private
//  argv/envp, applying the spawn's file actions to the real fd space for the duration of the
//  run. posix_spawn returns a VIRTUAL pid; waitpid/wait on that pid block on the runner
//  thread. exit/_exit/abort inside a guest unwind to the runner via longjmp, so they never
//  terminate the host. execv/execve/execvp of a registered path behaves like exec: the
//  calling guest never returns from it; the new main re-enters the runner loop in the same
//  thread and its exit status replaces the caller's (as exec would).
//
//  Known limitation: fd redirection (dup2 onto 0/1/2) is process-global, so two guests with
//  concurrent stdio redirections can capture each other's output. Real flows (dpkg -> sh)
//  are sequential, and a wrong-fd write is cosmetic, never a crash.
//

#import <Foundation/Foundation.h>
#import <xpc/xpc.h>
// Private launchd/XPC entry points (same symbols LiveSimBooter uses).
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern xpc_object_t KGPipeCreateFromPort(mach_port_t port, uint32_t flags)
    __asm("_xpc_pipe_create_from_port");
extern int KGPipeRoutine(xpc_object_t pipe, xpc_object_t message, xpc_object_t *reply)
    __asm("_xpc_pipe_routine");
#import "KGRuntime.h"
#import <dlfcn.h>
#import <execinfo.h>
#import <errno.h>
#import <dirent.h>
#import <pwd.h>
#import <grp.h>
#import <fcntl.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <mach-o/getsect.h>
#import <mach/mach.h>
#import <mach/arm/thread_status.h>
#import <malloc/malloc.h>
#import <ptrauth.h>
#import <os/log.h>
#import <pthread.h>
#import <signal.h>
// The iOS 27 SDK gates the deprecated ucontext routines behind _XOPEN_SOURCE;
// the crash trace below only needs uc_mcontext, so scope the define to the import.
#define _XOPEN_SOURCE 700
#import <ucontext.h>
#undef _XOPEN_SOURCE
#import <setjmp.h>
#import <spawn.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/ioctl.h>
#import <sys/socket.h>
#import <sys/event.h>
#import <termios.h>
#import <util.h>
#import <sys/wait.h>
#import <unistd.h>

#import "KGExecBridge.h"
#import "KGExecutionLease.h"
#import "KGVirtualCommand.h"
#import "KGExecArguments.h"
#import "../Package/KGJITWorkerAdmission.h"
#import "../litehook/src/litehook.h"

extern char **environ;
// Optional login-shell helpers (dircolors, tput, ...) keep a missing-command
// status instead of a silent success. Defined with the busybox applet table.
static BOOL ebIsOptionalShellUtility(const char *path);
static int shebangResolve(const char *path, char *const argv[], char **interpPath, char ***outArgv);
// Declared before bridgeSpawn: the busybox applet table lives further down.
static BOOL ebBusyboxHasApplet(const char *name);

extern const char *KGBindfsRoot(void);
extern const char *KGBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
static char *(*o_getenv)(const char *);                    // real getenv (defined below)

// Environment lookup that goes through the ORIGINAL getenv (a guest's getenv hook only sees
// that guest's envp) and accepts the pre-rename SBHOST_* spelling as a fallback.
static const char *KGEnvCompat(const char *name) {
    const char *v = o_getenv ? o_getenv(name) : NULL;
    if (v) return v;
    if (name && strncmp(name, "KAGURA_", 7) == 0) {
        static _Thread_local char legacy[192];
        snprintf(legacy, sizeof legacy, "SBHOST_%s", name + 7);
        return o_getenv ? o_getenv(legacy) : NULL;
    }
    return NULL;
}

static void EBLOG(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void KGScheduleSpawnHookCountSamples(void);
static const char *eblogPath(void) {
    static char path[420];
    static int tried = 0;
    if (!tried) {
        tried = 1;
        const char *e = KGEnvCompat("KAGURA_EBLOG");
        // "1" means enable, not a literal relative filename; use the stable
        // bindfs-side log that survives app reinstalls.
        if (e && e[0] && strcmp(e, "1") != 0) snprintf(path, sizeof(path), "%s", e);
        else if (KGBindfsRoot) snprintf(path, sizeof(path), "%s/eblog.txt", KGBindfsRoot());
    }
    return path;
}
// Diagnostic only (KAGURA_CRASH_TRACE=1): a hard fault in the guest bridge
// otherwise makes the host vanish without a report. Write pc/lr/sp plus a raw
// backtrace to the trace file, then die with the original signal.
static void ebCrashHandler(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    char line[512];
    int n = snprintf(line, sizeof(line),
        "crash sig=%d addr=%p pc=%p lr=%p sp=%p fp=%p x26=%p x27=%p x28=%p",
        sig, info ? info->si_addr : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__pc : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__lr : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__sp : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__fp : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__x[26] : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__x[27] : NULL,
        uc ? (void *)uc->uc_mcontext->__ss.__x[28] : NULL);
    const char *path = eblogPath();
    if (path[0] && n > 0) {
        char mp[520];
        const char *q = KGBindfsMapPath(path, mp, sizeof(mp), 1);
        int fd = open(q, O_WRONLY | O_CREAT | O_APPEND, 0666);
        if (fd >= 0) {
            ssize_t ign = write(fd, line, (size_t)n);
            ign = write(fd, "\n", 1);
            void *frames[64];
            int count = backtrace(frames, 64);
            backtrace_symbols_fd(frames, count, fd);
            close(fd);
            (void)ign;
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}
static void ebInstallCrashTrace(void) {
    static int installed = 0;
    if (installed) return;
    installed = 1;
    if (!KGEnvCompat("KAGURA_CRASH_TRACE")) return;
    struct sigaction sa = {0};
    sa.sa_sigaction = ebCrashHandler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    int signals[] = {SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE, 0};
    for (int i = 0; signals[i]; i++) sigaction(signals[i], &sa, NULL);
}
static void EBLOG(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    os_log(OS_LOG_DEFAULT, "[exec] %{public}@", s);
    // also append to a file for reliable capture (idevicesyslog drops lines under load).
    // NOTE: getenv is hooked; inside a guest thread it only consults that guest's envp,
    // so always go through the ORIGINAL getenv here.
    const char *eblogPathValue = eblogPath();
    if (eblogPathValue[0]) {
        static int toStderr = -1;
        if (toStderr < 0) {
            const char *e = KGEnvCompat("KAGURA_EBLOG_STDERR");
            toStderr = (e && e[0]) ? 1 : 0;
        }
        if (toStderr) {
            const char *line = s.UTF8String;
            write(2, "[eb] ", 5);
            write(2, line, strlen(line));
            write(2, "\n", 1);
        }
        char mp[520];
        const char *q = KGBindfsMapPath(eblogPathValue, mp, sizeof(mp), 1);
        int fd = open(q, O_WRONLY | O_CREAT | O_APPEND, 0666);
        if (fd >= 0) {
            // Keep the trace small enough to pull off-device: a full install is
            // otherwise pushed past the transfer limit by periodic samples.
            struct stat est;
            if (fstat(fd, &est) == 0 && est.st_size > 4 * 1024 * 1024) ftruncate(fd, 0);
            const char *line = s.UTF8String;
            ssize_t ign1 = write(fd, line, strlen(line));
            ssize_t ign2 = write(fd, "\n", 1);
            (void)ign1; (void)ign2;
            close(fd);
        }
    }
}

// Diagnostic only (KAGURA_HANG_TRACE=1): when a guest stops producing bridge
// events the host just sits in waitpid and nothing else is logged. Sample every
// thread of this process so a wedge points at the frame that is stuck.
static void ebDumpThreadsPC(void) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
        EBLOG(@"hang: task_threads failed");
        return;
    }
    EBLOG(@"hang: threads=%u", count);
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        arm_thread_state64_t st;
        mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], ARM_THREAD_STATE64,
                             (thread_state_t)&st, &sc) == KERN_SUCCESS) {
            Dl_info d = {0};
            const char *img = "?";
            long off = 0;
            if (dladdr((void *)(uintptr_t)st.__pc, &d) && d.dli_fname) {
                const char *q = strrchr(d.dli_fname, '/');
                img = q ? q + 1 : d.dli_fname;
                if (d.dli_fbase) off = (long)((uintptr_t)st.__pc - (uintptr_t)d.dli_fbase);
            }
            EBLOG(@"hang #%u pc=%s+%ld sym=%s", i, img, off, d.dli_sname ?: "-");
        }
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads,
                  (vm_size_t)count * sizeof(thread_t));
}

static _Atomic int g_hangDumpArmed;
static void ebArmHangDump(void) {
    if (!KGEnvCompat("KAGURA_HANG_TRACE")) return;
    if (atomic_exchange(&g_hangDumpArmed, 1)) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        ebDumpThreadsPC();
        atomic_store(&g_hangDumpArmed, 0);
    });
}

// ------------------------------------------------------------------------------------------
// Data model
// ------------------------------------------------------------------------------------------

typedef struct {
    int type;            // 1=open, 2=dup2, 3=close, 4=inheritfd, 5=chdir
    int fd;              // target fd (open/dup2/close/inheritfd)
    int newfd;           // source fd (dup2)
    int oflag;           // open flags
    mode_t mode;         // open mode
    char *path;          // open path / chdir path
} EBAction;

typedef struct {
    pid_t vpid;
    pid_t parentVpid;   // virtual parent for waitpid(-1) semantics
    pthread_t thread;
    int hasThread;      // runner thread was created (joinable at reap)
    pthread_mutex_t lock;
    pthread_cond_t cond;
    volatile int done;    // runner published the status
    volatile int reaped;  // a waitpid consumed the status and freed the record
    volatile int freed;   // freeProc has run (idempotent guard)
    int status;           // waitpid-style status word
    jmp_buf jmp;          // runner's re-entry/finish point
    volatile int jmpArmed;
    // program description
    void *mainFn;
    char *path;
    char **argv;
    int argc;
    char **envp;
    // isolated guest bookkeeping: the dlopen handle to dlclose at reap
    void *guestHandle;
    char *guestCopy;
    // shadow file actions
    EBAction *actions;
    int nActions;
    pthread_mutex_t applyLock;      // file actions applied in the runner (real spawn ordering)
    pthread_cond_t applyCond;
    int appliedFlag;
    // The fd each guest sees as stdin/stdout/stderr. In-process there is one fd table, so the
    // spawn's dup2(from -> 0/1/2) is applied globally and is undone the moment the *next*
    // guest starts (its own actions save/restore 0/1/2). Any guest that must keep reading
    // while another one runs — apt's acquire methods are exactly that — has to use the
    // private source fd (from) instead of the shared 0/1/2, which this records.
    int stdioFd[3];
    // Set for the fork emulation only: those stdio sources were created by the emulated
    // child (dup of the pipes), so they belong to the guest and must disappear when it
    // exits -- otherwise apt never sees EOF on a method that quit, and closing them right
    // after the spawn (as this used to do) made every overlapping method read EBADF.
    int ownsStdio;
    // In-process acquire methods must never be handed the shared 0/1/2: apt itself writes its
    // status lines to fd 1, and while a method's dup2 was in effect those lines landed inside
    // the method's protocol pipe ("Get:1 ... InRelease" read back as a partial message, then a
    // blocking WaitFd). Such a guest only ever uses its private descriptors.
    int privateStdio;
    // Leaked status/progress pipe write ends from Sileo's spawn actions. The bridge
    // skips closing them, so close them when this guest reaps: that is what lets
    // Sileo's reader see EOF and leave the "queued" state.
    int statusSourceFd;
    int progressSourceFd;
    int inheritsPackageIoLock;
    int ownsPackageIoLock;
} EBProc;

// Paths whose guest is implemented in-process with private stdio (see EBProc.privateStdio).
static NSMutableArray<NSString *> *g_privateStdioPaths;
static int ebPathWantsPrivateStdio(const char *path) {
    if (!path) return 0;
    @synchronized (g_privateStdioPaths ?: (g_privateStdioPaths = [NSMutableArray array])) {
        for (NSString *p in g_privateStdioPaths) {
            if (strcmp(p.UTF8String, path) == 0) return 1;
        }
    }
    return 0;
}
void KGExecBridgeMarkPrivateStdio(const char *path) {
    if (!path || !path[0]) return;
    NSString *s = [NSString stringWithUTF8String:path];
    @synchronized (g_privateStdioPaths ?: (g_privateStdioPaths = [NSMutableArray array])) {
        if (![g_privateStdioPaths containsObject:s]) [g_privateStdioPaths addObject:s];
    }
    EBLOG(@"private stdio for %@", s);
}

static NSMutableArray<NSValue *> *g_procs;   // NSValue(pointer to EBProc)
static pthread_mutex_t g_procsLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t g_tlsProc;
static _Thread_local int tlsStdio[3] = {0, 1, 2};
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static _Atomic int g_activeProcCount = 0;
static _Atomic uint64_t g_posixSpawnHookHits = 0;
static _Atomic uint64_t g_posixSpawnpHookHits = 0;
static _Atomic uint64_t g_waitpidHookHits = 0;
static _Atomic uint64_t g_faDup2HookHits = 0;
static _Atomic uint64_t g_openptyHookHits = 0;
static _Atomic int g_fakePtyMaster = -1;
static _Atomic int g_fakePtySlave = -1;
static _Atomic int g_fakePtySessionActive = 0;
static _Atomic int g_fakePtyClosePending = 0;
static _Atomic pid_t g_fakePtyVirtualPid = -1;
// Fake-PTY output translation. A real tty applies ONLCR in its line discipline, but the
// socketpair used when /dev/ptmx is denied has no tty semantics at all. Doing this on the
// master read instead of write(2) covers stdio too: busybox printf, dprintf, NSFileHandle
// and friends call libsystem's internal write and never reach our GOT hook.
static pthread_mutex_t g_ptyTranslateLock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_ptyPrevCR = 0;      // last raw byte seen was CR
static _Atomic int g_ptyPendingLF = 0;   // one-byte caller buffer split a CRLF pair
// tty identity for the fake PTY. Tools (busybox ls, stty, ...) behave very differently
// when isatty() is false: ls degenerates to one entry per line and colour/escape handling
// is disabled. Present the socketpair as a terminal with a sane window size.
static pthread_mutex_t g_ptyWinsizeLock = PTHREAD_MUTEX_INITIALIZER;
// NewTerm calls openpty() with its own default 80x25, but the phone's terminal view is
// narrower (roughly 54 columns at the default font), so an 80-column layout wraps. Report
// a phone-fit default; any explicit TIOCSWINSZ from the guest still wins.
static struct winsize g_ptyWinsize = { .ws_row = 24, .ws_col = 54 };
static void *g_originalFaDup2 = NULL;
static void *g_loginShellTarget = NULL;
static void *g_zshShellTarget = NULL;
static pthread_once_t g_sigpipeOnce = PTHREAD_ONCE_INIT;
static NSMutableDictionary<NSNumber *, NSMutableArray *> *g_virtualProcSources;
static pthread_mutex_t g_virtualProcSourcesLock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint64_t g_virtualProcSourceHooks = 0;
static pid_t g_nextPid = 500000;             // well above the real pid range

// Shadow of file actions, keyed by the posix_spawn_file_actions_t pointer (the guest builds
// actions with the hooked builders; we replay them in the runner).
static NSMutableDictionary<NSValue *, NSMutableArray<NSValue *> *> *g_faShadow;
static pthread_mutex_t g_faLock = PTHREAD_MUTEX_INITIALIZER;

// Original implementations
static int  (*o_posix_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                             const posix_spawnattr_t *, char *const[], char *const[]);
static int  (*o_posix_spawnp)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                              const posix_spawnattr_t *, char *const[], char *const[]);
static int  (*o_openpty)(int *, int *, char *, struct termios *, struct winsize *);
static int  (*o_close)(int);
static int  (*o_isatty)(int);
static int  (*o_ioctl)(int, unsigned long, ...);
static ssize_t (*o_read)(int, void *, size_t);
static ssize_t (*o_write)(int, const void *, size_t);
static ssize_t (*o_read_nocancel)(int, void *, size_t);
static ssize_t (*o_write_nocancel)(int, const void *, size_t);
static dispatch_source_t (*o_dispatch_source_create)(dispatch_source_type_t, uintptr_t,
                                                       unsigned long, dispatch_queue_t);
static pid_t (*o_waitpid)(pid_t, int *, int);
static pid_t (*o_wait)(int *);
static int (*o_kill)(pid_t, int);
static void  (*o_exit)(int);
static void  (*o__exit)(int);
static void  (*o_abort)(void);
static int   (*o_execve)(const char *, char *const[], char *const[]);
static int   (*o_execvp)(const char *, char *const[]);
static pid_t (*o_fork)(void);
static pid_t (*o_vfork)(void);
static int   (*o_dup2)(int, int);
static int   (*o_fcntl)(int, int, ...);

// Registered programs: logical path -> main fn
static NSMutableDictionary<NSString *, NSValue *> *g_registered;

// Isolated programs: logical path -> symbol name. Each spawn of an isolated guest copies
// the tool dylib to a fresh temp file and dlopen()s it, so guest globals (dpkg's option
// tables, dash's state) are private per "process" - the in-process substitute for fork().
static NSMutableDictionary<NSString *, NSString *> *g_isolated;
static NSString *g_toolsPath;      // KGTools binary path (copy source)
static void *g_bashMain;           // upstream bash main, from Resources/BashPayload
static int g_dashEntry;            // the tools image exports a POSIX dash
// dash's in-process fork-child counter (Tools/dash-src/init.h): the emulated child runs
// on the parent's thread, so dash must keep the parent's input/trap/job state untouched.
static void (*g_dashChildEnter)(void);
static void (*g_dashChildLeave)(void);

static NSString *KGToolsFrameworkPath(void); // fwd: defined near LoadBundledTools

// Bindfs root (extern from main.m); "/var/jb/..." maps here for real file access.
extern const char *KGBindfsRoot(void);

// ------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------

static EBProc *tlsProc(void) { return (EBProc *)pthread_getspecific(g_tlsProc); }

static void faShadowAppend(const posix_spawn_file_actions_t *a, EBAction rec) {
    pthread_mutex_lock(&g_faLock);
    NSValue *k = [NSValue valueWithPointer:(void *)a];
    NSMutableArray<NSValue *> *l = [g_faShadow objectForKey:k];
    if (!l) { l = [NSMutableArray array]; [g_faShadow setObject:l forKey:k]; }
    [l addObject:[NSValue valueWithBytes:&rec objCType:@encode(EBAction)]];
    pthread_mutex_unlock(&g_faLock);
}

// Build the guest env: caller envp (or the host environ), with the bootstrap PATH,
// dpkg admindir, HOME and SHELL pointed into the mapped prefix.
static char **buildGuestEnv(char *const envp[]) {
    const char *root = KGBindfsRoot();
    char prefix[1024];
    snprintf(prefix, sizeof(prefix), "%s/var/jb", root ? root : "");
    char pathVar[1400], adminVar[1200], homeVar[1200], shellVar[1200], rootVar[1200];
    snprintf(pathVar,  sizeof(pathVar),  "PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/usr/local/bin");
    /* Bindfs-absolute: every guest path resolves through the KGBindfsMapPath
     * mapping (and the bundled bootstrap fallback for reads), so dpkg and its
     * children all see the same database no matter which real container path
     * backs it at runtime. */
    snprintf(adminVar, sizeof(adminVar), "DPKG_ADMINDIR=%s", "/var/jb/var/lib/dpkg");
    if (root && root[0]) {
        // The isolated dpkg/query epoch images do not always get their libc GOT
        // rebinds applied. Give dpkg the physical bindfs path so status/lock/tables
        // resolve without relying on the hook layer.
        snprintf(adminVar, sizeof(adminVar), "DPKG_ADMINDIR=%s/var/jb/var/lib/dpkg", root);
    }
    snprintf(homeVar,  sizeof(homeVar),  "HOME=/var/mobile");
    snprintf(shellVar, sizeof(shellVar), "SHELL=%s/bin/sh", prefix);
    // Extraction root must be an ABSOLUTE "/" (the deb carries rootless var/jb/...
    // entries); "" would resolve them relative to the guest cwd (/var/jb) and
    // double the path (observed: /var/jb/var/jb/Applications/NewTerm.app).
    snprintf(rootVar,  sizeof(rootVar),  "DPKG_ROOT=");
    // NOTE: empty DPKG_ROOT is correct: dpkg joins "%s/%s" and the deb carries
    // rootless var/jb/... paths, so ""+"/"+"var/jb" = "/var/jb". A "DPKG_ROOT=/"
    // value produced "//var/jb..." (mkdir EPERM, observed).

    int n = 0;
    while (envp && envp[n]) n++;
    char **out = (char **)calloc((size_t)n + 10, sizeof(char *));
    int k = 0;
    BOOL hasAptConfig = NO;
    for (int i = 0; i < n; i++) {
        if (strncmp(envp[i], "PATH=", 5) == 0) continue;
        if (strncmp(envp[i], "DPKG_ADMINDIR=", 14) == 0) continue;
        if (strncmp(envp[i], "HOME=", 5) == 0) continue;
        if (strncmp(envp[i], "SHELL=", 6) == 0) continue;
        if (strncmp(envp[i], "DPKG_ROOT=", 10) == 0) continue;
        if (strncmp(envp[i], "DPKG_FRONTEND_LOCKED=", 22) == 0) continue;
        if (strncmp(envp[i], "DEBIAN_FRONTEND=", 16) == 0) continue;
        if (strncmp(envp[i], "APT_CONFIG=", 11) == 0) hasAptConfig = YES;
        out[k++] = strdup(envp[i]);   // own every string: the record is freed at reap time
    }
    out[k++] = strdup(pathVar);
    out[k++] = strdup(adminVar);
    out[k++] = strdup(homeVar);
    out[k++] = strdup(shellVar);
    out[k++] = strdup(rootVar);
    if (!hasAptConfig) {
        const char *aptConfig = getenv("APT_CONFIG");
        if (aptConfig && *aptConfig) {
            char aptVar[2048];
            snprintf(aptVar, sizeof(aptVar), "APT_CONFIG=%s", aptConfig);
            out[k++] = strdup(aptVar);
        }
    }
    // apt already serializes package operations in-process. Do not let the
    // isolated dpkg copy block on the same frontend lock, and never wait for
    // debconf input from a terminal that does not exist.
    out[k++] = strdup("DPKG_FRONTEND_LOCKED=1");
    out[k++] = strdup("DEBIAN_FRONTEND=noninteractive");
    out[k] = NULL;
    return out;
}

static void signalVirtualProcSources(pid_t pid);

static void ebResetPtyTranslation(void) {
    atomic_store_explicit(&g_ptyPrevCR, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ptyPendingLF, 0, memory_order_relaxed);
}

// Any-child waiters must wake for whichever child finishes FIRST. The per-proc
// cond only covers a specific pid, so finishProc also broadcasts here. Only
// used to sleep/wake: never held while scanning g_procs (no lock inversion).
static pthread_mutex_t g_procExitLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_procExitCond = PTHREAD_COND_INITIALIZER;

static void finishProc(EBProc *p, int status) {
    pthread_mutex_lock(&p->lock);
    pid_t finishedPid = p->vpid;
    p->status = status;
    p->done = 1;
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->lock);
    pthread_mutex_lock(&g_procExitLock);
    pthread_cond_broadcast(&g_procExitCond);
    pthread_mutex_unlock(&g_procExitLock);
    atomic_fetch_sub_explicit(&g_activeProcCount, 1, memory_order_relaxed);
    (void)pthread_setspecific(g_tlsProc, NULL);
    signalVirtualProcSources(finishedPid);
    if (atomic_load_explicit(&g_fakePtyVirtualPid, memory_order_relaxed) == finishedPid) {
        atomic_store_explicit(&g_fakePtySessionActive, 0, memory_order_relaxed);
        atomic_store_explicit(&g_fakePtyClosePending, 0, memory_order_relaxed);
        atomic_store_explicit(&g_fakePtyVirtualPid, -1, memory_order_relaxed);
        int master = atomic_exchange_explicit(&g_fakePtyMaster, -1, memory_order_relaxed);
        atomic_store_explicit(&g_fakePtySlave, -1, memory_order_relaxed);
        ebResetPtyTranslation();
        if (master >= 0 && o_close) {
            o_close(master);
            EBLOG(@"closed fake-pty master fd=%d after virtual shell exit", master);
        }
    }
    EBLOG(@"proc %d finished status=%#x", finishedPid, status);
}

static uintptr_t g_bashUnwindBase;   // bash image base, 0 when not loaded
#define KG_BASH_UWCACHE_OFF   0xa7538
#define KG_BASH_FRAMELIST_OFF 0xa7548
#define KG_BASH_UNWIND_BYTES  0x18

typedef struct { int fd; int saved; } EBSavedFd;

// A guest's stdio needs an identity that outlives other guests. dup2-ing onto 0/1/2 makes
// the pipes correct *now*, but the next spawn (or this guest's own exit) rewrites 0/1/2, so
// a long-lived method holding fd 1 writes into whatever the newest spawn installed. Give the
// proc a private dup at 64+ — above every pipe apt opens, so nothing else can ever be handed
// that number — and have the method use that instead of 0/1/2.
static void ebAdoptStdio(EBProc *p, int target) {
    if (target < 0 || target > 2) return;
    int pf = fcntl(target, F_DUPFD, 64);
    if (pf < 0) { EBLOG(@"stdio adopt fd %d failed errno=%d", target, errno); return; }
    if (p->stdioFd[target] > 2) close(p->stdioFd[target]);
    p->stdioFd[target] = pf;
    p->ownsStdio = 1;
    EBLOG(@"stdio adopt %d -> %d (proc %d)", target, pf, p->vpid);
}

// A terminal shell owns fd 0/1/2 for its whole session. Paths vary by prefix
// (/usr/bin/login, /var/jb/usr/bin/login), so compare the basename.
static BOOL ebIsTerminalShellPath(const char *path) {
    if (!path) return NO;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return !strcmp(base, "login");
}

static EBSavedFd *applyActions(EBProc *p, int *nSavedOut, int *changedCwd, char cwdBackup[1024]) {
    EBSavedFd *saved = NULL; int nSaved = 0;
    for (int i = 0; i < p->nActions; i++) {
        EBAction *a = &p->actions[i];
        if (a->type == 5) {
            if (!*changedCwd) {
                *changedCwd = 1;
                if (!getcwd(cwdBackup, 1024)) cwdBackup[0] = 0;
            }
            // Map the guest cwd through the bindfs (the raw path has no real /var/jb).
            char cp[1024];
            const char *cq = KGBindfsMapPath(a->path, cp, sizeof(cp), 1);
            if (chdir(cq) != 0) EBLOG(@"apply chdir %s -> %s errno=%d", a->path ?: "", cq, errno);
            continue;
        }
        // type 3 (close): do NOT save or restore the fd. A close action is private to the
        // child's fd table; in-process the fd is shared. Saving it (dup) and restoring it
        // later re-opens the descriptor — fatally, it re-created the pipe write end after
        // the child finished, so a reader waiting for EOF (Sileo's dispatch read source on
        // dpkg's stdout) blocked forever. Skip it entirely; the parent owns its own copy.
        if (a->type == 3) {
            EBLOG(@"skip close of fd %d for proc %d", a->fd, p->vpid);
            continue;
        }
        int target = a->fd;
        // Sileo guards its dispatch-source fds (notably fd 5) with EXC_GUARD.
        // apt/dpkg spawns inherit status/progress descriptors there, and even a
        // dup() of the destination aborts the whole appex. We already strip apt's
        // status-fd options, so ignore high-numbered fd actions for these tools.
        if (!KGRGetenv("KAGURA_REMOTE_PKG") && p->path &&
            (strstr(p->path, "apt") || strstr(p->path, "dpkg"))) {
            if (target == 5 || target == 6) {
                EBLOG(@"skip guarded fd action type=%d target=%d src=%d for %s",
                      a->type, target, a->newfd, p->path);
                continue;
            }
        }
        if (p->privateStdio && target >= 0 && target <= 2) {
            // Keep the pipes private: duplicate the child's fd instead of publishing it as
            // the process-wide 0/1/2 (nothing is saved, so nothing is restored).
            int pf = a->type == 2 ? fcntl(a->newfd, F_DUPFD, 64) : -1;
            if (pf >= 0) {
                if (p->stdioFd[target] > 2) close(p->stdioFd[target]);
                p->stdioFd[target] = pf;
                p->ownsStdio = 1;
                EBLOG(@"private stdio %d -> %d (proc %d)", target, pf, p->vpid);
            } else {
                EBLOG(@"private stdio %d from %d failed errno=%d (proc %d)", target, a->newfd, errno, p->vpid);
            }
            continue;
        }
        int already = 0;
        for (int j = 0; j < nSaved; j++) { if (saved[j].fd == target) { already = 1; break; } }
        // A terminal shell owns its fd 0/1/2 for the whole session. The dup2 below
        // must still run (that is what connects the shell to the PTY slave), but
        // nothing may be recorded for restore, or the slave would later be
        // swapped back underneath the running shell.
        BOOL keepsTerminalFd = !already && ebIsTerminalShellPath(p->path) &&
            atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0;
        if (keepsTerminalFd)
            EBLOG(@"terminal shell keeps fd %d (no restore recorded)", target);
        if (!already && !keepsTerminalFd) {
            // Record the target even when it was originally closed. At guest exit a
            // -1 entry is closed: this is the in-process equivalent of the child's fd
            // table going away. Without it a dup2'd pipe write end (Sileo's fd 5/6)
            // stays open after apt exits, its DispatchSource never sees EOF, and the
            // install queue waits forever.
            int sd = dup(target);
            saved = (EBSavedFd *)realloc(saved, sizeof(EBSavedFd) * (size_t)(nSaved + 1));
            saved[nSaved++] = (EBSavedFd){ .fd = target, .saved = sd };
        }
        if (a->type == 1) {                     // open
            // Explicit bindfs mapping: the main executable's own open() is NOT reliably
            // intercepted (direct binds), so resolve the guest path ourselves.
            char mp[1024];
            const char *q = KGBindfsMapPath(a->path, mp, sizeof(mp), (a->oflag & O_CREAT) != 0);
            EBLOG(@"apply open attempt fd=%d path=%s q=%s oflag=%o", target, a->path ?: "", q, a->oflag);
            int fd = open(q, a->oflag, a->mode);
            if (fd >= 0) {
                if (fd != target) { dup2(fd, target); close(fd); }
                ebAdoptStdio(p, target);
                EBLOG(@"apply open fd=%d -> %s fd=%d errno=%d", target, q, fd, errno);
            } else {
                EBLOG(@"action open %@ failed errno=%d", [NSString stringWithUTF8String:q], errno);
            }
        } else if (a->type == 2) {              // dup2
            int rv = dup2(a->newfd, target);
            if (rv >= 0) ebAdoptStdio(p, target);
            EBLOG(@"apply dup2 %d -> %d rv=%d errno=%d", a->newfd, target, rv, errno);
        }
        // type 4 (inheritfd): inherited as-is, nothing to do
    }
    *nSavedOut = nSaved;
    return saved;
}

static void restoreActions(EBSavedFd *saved, int nSaved, int changedCwd, const char *cwdBackup) {
    for (int i = 0; i < nSaved; i++) {
        if (saved[i].saved >= 0) {
            dup2(saved[i].saved, saved[i].fd);
            close(saved[i].saved);
        } else {
            close(saved[i].fd);
        }
    }
    free(saved);
    if (changedCwd && cwdBackup[0]) chdir(cwdBackup);
}

// ------------------------------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------------------------------

static pthread_mutex_t g_aptInvocationLock = PTHREAD_MUTEX_INITIALIZER;

static void *runnerMain(void *arg) {
    EBProc *p = (EBProc *)arg;
    (void)pthread_setspecific(g_tlsProc, p);
    const char *program = strrchr(p->path ?: "", '/');
    program = program ? program + 1 : p->path;
    BOOL aptInvocation = !p->inheritsPackageIoLock && program &&
        (!strcmp(program, "apt-get") || !strcmp(program, "apt") ||
         !strcmp(program, "apt-config") || !strcmp(program, "gpgv") ||
         !strcmp(program, "kagura-gpgv-verify") || !strcmp(program, "dpkg-deb") ||
         !strcmp(program, "dpkg-query") || !strcmp(program, "dpkg"));
    // libapt configuration/cache globals are shared by its entry points. Source
    // refresh and queue resolution may arrive concurrently from Sileo. Its gpgv
    // and dpkg-deb queries also redirect process-global stdio; serialize those
    // top-level operations too, without blocking apt's own nested children.
    // Runner scope ensures exit's longjmp also reaches the unlock below.
    if (aptInvocation) {
        pthread_mutex_lock(&g_aptInvocationLock);
        p->ownsPackageIoLock = 1;
    }

    char cwdBackup[1024] = {0};
    int changedCwd = 0, nSaved = 0;
    EBSavedFd *saved = applyActions(p, &nSaved, &changedCwd, cwdBackup);
    tlsStdio[0] = p->stdioFd[0]; tlsStdio[1] = p->stdioFd[1]; tlsStdio[2] = p->stdioFd[2];
    // Real posix_spawn applies the file actions before returning; the parent (e.g. closing its
    // pipe write end) relies on that ordering, so publish "applied" now.
    pthread_mutex_lock(&p->applyLock);
    p->appliedFlag = 1;
    pthread_cond_broadcast(&p->applyCond);
    pthread_mutex_unlock(&p->applyLock);

    // The setjmp point serves three entries: first run (0), exec re-entry (2), exit unwind (3).
    // Re-arming per iteration keeps the buf valid for the next longjmp while this frame lives.
    // The exit/abort hooks wrote the full status word into p->status before unwinding, so the
    // status is published exactly once, at the end (the parent only reaps after that).
    int exitStatus = 0;
    int kind = setjmp(p->jmp);
    for (;;) {
        p->jmpArmed = 1;
        if (kind == 0 || kind == 2) {
            // diagnostic: what is fd0 at guest entry? (open applied? size? which dev?)
            {
                struct stat st0; memset(&st0, 0, sizeof(st0));
                int fr = fstat(0, &st0);
                off_t cur = lseek(0, 0, SEEK_CUR);
                if (fr == 0)
                    EBLOG(@"pre-main fd0 size=%lld mode=%o off=%lld dev=%llu inode=%llu",
                          (long long)st0.st_size, st0.st_mode, (long long)cur,
                          (unsigned long long)st0.st_dev, (unsigned long long)st0.st_ino);
                else
                    EBLOG(@"pre-main fd0 fstat failed errno=%d", errno);
            }
            typedef int (*MainFn)(int, char **, char **);
            errno = 0;
            int ret = 0;
            if (KGRGetenv("KAGURA_FORK_NOMAIN")) {
                EBLOG(@"NOMAIN: skipping guest main for %s", p->path ?: "-");
            } else {
                ret = ((MainFn)p->mainFn)(p->argc, p->argv, p->envp);
            }
            exitStatus = (ret & 0x7f) ? ((ret & 0xff) << 8) : (ret << 8);
            break;                              // program returned normally
        } else if (kind == 3) {
            exitStatus = p->status;             // exit/abort hook already wrote the status word
            break;
        }
        break;                                  // unknown kind -> treat as normal exit 0
    }
    p->jmpArmed = 0;

    // A dpkg-family guest ran in-process and reset the shared global cipaction
    // (one deduped symbol across the four mains). Restore the caller's value so
    // the dpkg parent's own queue switch still sees its action.
    {
        void (*sbhRestore)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "sbh_dpkg_cipaction_restore");
        if (sbhRestore) sbhRestore();
    }

    // A terminal shell keeps the descriptors it was launched with for its whole
    // lifetime: it is the owner of fd 0/1/2 (the PTY slave), not a short-lived
    // tool borrowing them. Restoring here would dup the pre-launch descriptors
    // back and close the PTY slave underneath the running shell.
    BOOL isTerminalShell = (atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0 &&
                            ebIsTerminalShellPath(p->path));
    if (isTerminalShell) {
        EBLOG(@"terminal shell exited; keeping its pty descriptors");
        free(saved);
    } else {
        restoreActions(saved, nSaved, changedCwd, cwdBackup);
    }
    if (aptInvocation) {
        p->ownsPackageIoLock = 0;
        pthread_mutex_unlock(&g_aptInvocationLock);
    }
    if (p->ownsStdio) {
        for (int i = 0; i < 3; i++) {
            if (p->stdioFd[i] > 2) { close(p->stdioFd[i]); p->stdioFd[i] = -1; }
        }
    }
    finishProc(p, exitStatus);
    return NULL;                                // record is freed at reap time
}

// ------------------------------------------------------------------------------------------
// Hooks
// ------------------------------------------------------------------------------------------

#import "KGDpkgStatusRepair.h"
static void ebRepairIdenticalDpkgDuplicates(void) {
    char buffer[2048];
    const char *mapped = KGBindfsMapPath("/var/jb/var/lib/dpkg/status", buffer, sizeof(buffer), 1);
    if (!mapped) return;
    NSString *path = @(mapped);
    NSData *original = [NSData dataWithContentsOfFile:path];
    NSString *text = original ? [[NSString alloc] initWithData:original encoding:NSUTF8StringEncoding] : nil;
    if (!text) return;
    NSString *repaired = KGDpkgRemoveIdenticalDuplicates(text);
    if (!repaired || [repaired isEqual:text]) return;
    NSString *backup = [path stringByAppendingFormat:@".kagura-before-dedup-%@", NSUUID.UUID.UUIDString];
    NSError *error = nil;
    if ([original writeToFile:backup options:NSDataWritingAtomic error:&error] &&
        [repaired writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error])
        EBLOG(@"preserved status backup and removed identical duplicate stanzas");
    else EBLOG(@"duplicate status repair failed: %@", error.localizedDescription);
}
static int bridgeSpawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const argv[], char *const envp[]);

// Sileo verifies repository metadata with `sh apt-key verify ...`. Running that
// through minish loses the status-fd stream; route this exact, stable interface
// straight to the in-process verifier while preserving the caller's file actions
// (the stdout pipe Sileo reads). Other shell invocations keep the normal path.
static BOOL bridgeIsAptKeyVerify(const char *path, char *const argv[]) {
    if (!path || !argv || !argv[0] || !argv[1] || !argv[2]) return NO;
    if (strcmp(path, "/bin/sh") && strcmp(path, "/usr/bin/sh") && strcmp(path, "/var/jb/bin/sh")) return NO;
    if (!strstr(argv[1], "apt-key") || strcmp(argv[2], "verify")) return NO;
    return YES;
}

// The shipped dpkg is built with --host=darwin-arm, so `dpkg --print-architecture`
// reports darwin-arm. Sileo then rejects every rootless iphoneos-arm64 package as an
// architecture mismatch. Answer the two architecture queries from the guest ABI
// instead of executing the darwin build.
static BOOL bridgeIsDpkgArchQuery(const char *path, char *const argv[]) {
    if (!path || !argv || !argv[1]) return NO;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strcmp(base, "dpkg") != 0) return NO;
    return strcmp(argv[1], "--print-architecture") == 0 ||
           strcmp(argv[1], "--print-foreign-architectures") == 0;
}

static int ebDpkgArchMain(int argc, char **argv, char **envp) {
    (void)envp;
    const char *out = "iphoneos-arm64\n";
    if (argc > 1 && strcmp(argv[1], "--print-foreign-architectures") == 0)
        out = "";
    ssize_t ignored = write(1, out, strlen(out));
    (void)ignored;
    return 0;
}

// A tweak's maintainer script usually restarts SpringBoard when it finishes
// (`killall -9 SpringBoard`, `sbreload`, ...). KAGURA hosts SpringBoard in its
// own process, so those commands either fail or kill the host. Neutralise just
// those lines and mirror the script's stderr to a log so a failing postinst can
// be diagnosed without the GUI error dialog.
static BOOL ebPathIsMachO(const char *path);
// Maintainer scripts are not always POSIX sh: some packages ship a compiled
// Mach-O preinst, and some use bash arrays/[[ ]]. Detect both before choosing an
// interpreter. A compiled preinst cannot run through the in-process guest
// engine (it is not a registered dylib), so skip it rather than failing the
// whole package; its usual job is legacy icon-state cleanup.
static BOOL ebIsMaintainerScript(const char *path) {
    if (!path) return NO;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    static const char *suffixes[] = {"preinst", "postinst", "prerm", "postrm", NULL};
    for (int i = 0; suffixes[i]; i++) {
        size_t n = strlen(suffixes[i]);
        size_t length = strlen(base);
        // tmp.ci uses the bare name; info/ uses <package>.postinst.
        if (!strcmp(base, suffixes[i])) return YES;
        if (length > n && !strcmp(base + length - n, suffixes[i]) &&
            base[length - n - 1] == '.') return YES;
    }
    return NO;
}
static BOOL ebPathIsMachO(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NO;
    uint32_t magic = 0;
    ssize_t got = read(fd, &magic, sizeof(magic));
    close(fd);
    if (got != (ssize_t)sizeof(magic)) return NO;
    return magic == MH_MAGIC_64 || magic == MH_CIGAM_64 ||
           magic == MH_MAGIC || magic == MH_CIGAM ||
           magic == FAT_MAGIC || magic == FAT_CIGAM;
}
static const char *ebRegisteredShell(const char *path) {
    if (!path) return NULL;
    NSString *key = [NSString stringWithUTF8String:path];
    return key && [g_registered objectForKey:key] ? path : NULL;
}
static const char *ebFallbackShell(void) {
    if (g_dashEntry && ebRegisteredShell("/var/jb/usr/bin/dash")) return "/var/jb/usr/bin/dash";
    if (g_bashMain && ebRegisteredShell("/var/jb/bin/bash")) return "/var/jb/bin/bash";
    if (ebRegisteredShell("/bin/sh")) return "/bin/sh";
    if (ebRegisteredShell("/var/jb/bin/sh")) return "/var/jb/bin/sh";
    return g_dashEntry ? "/var/jb/usr/bin/dash"
         : (g_bashMain ? "/var/jb/bin/bash" : "/bin/sh");
}
// Preserve Bash semantics for package scripts that explicitly request it.
// Running Bash-only syntax under dash can prevent dpkg from configuring any
// pending package. Do not silently substitute dash if Bash is unavailable.
static BOOL ebMaintScriptRequestsBash(const char *path) {
    FILE *file = fopen(path, "r");
    if (!file) return NO;
    char line[512] = {0};
    BOOL result = NO;
    if (fgets(line, sizeof(line), file) && line[0] == '#' && line[1] == '!') {
        char interpreter[256] = {0}, argument[256] = {0};
        int count = sscanf(line + 2, "%255s %255s", interpreter, argument);
        const char *name = strrchr(interpreter, '/');
        name = name ? name + 1 : interpreter;
        result = count > 0 && (!strcmp(name, "bash") ||
                 (!strcmp(name, "env") && count > 1 && !strcmp(argument, "bash")));
    }
    fclose(file);
    return result;
}
// update-alternatives is not maintained yet, and the in-process vfork bridge
// still loses the calling shell after the command itself exits 0 (dash then
// _exit(127)). Replace only the command word in the runtime copy with the
// `true' builtin: arguments stay in place, so `if ...; then', `cmd && ...' and
// backslash continuations keep their shape, and no external process is started.
// Package-owned files are never touched.
static NSString *ebSkipUpdateAlternatives(NSString *body, NSString *base) {
    static NSRegularExpression *pattern;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        pattern = [NSRegularExpression
            regularExpressionWithPattern:
                @"(^|[\\s;|&({!])((?:/var/jb)?/usr/(?:s?bin)/update-alternatives|update-alternatives)(?=[\\s;|&)]|$)"
            options:NSRegularExpressionAnchorsMatchLines error:nil];
    });
    NSRange all = NSMakeRange(0, body.length);
    NSUInteger hits = [pattern numberOfMatchesInString:body options:0 range:all];
    if (!hits) return body;
    EBLOG(@"%@: skipping %lu update-alternatives call(s) in the runtime copy", base, (unsigned long)hits);
    return [pattern stringByReplacingMatchesInString:body options:0 range:all withTemplate:@"$1true"];
}

// Maintainer scripts are package-owned. Do not rewrite them in place: copy the
// body to a scratch wrapper under the bindfs, prepend the environment and the
// SpringBoard-safe helpers, and run that. Re-running dpkg then always sees the
// original script, and a failed edit cannot corrupt the package database.
static char *ebWriteMaintScriptCopy(const char *realScript, const char *path) {
    const char *base = strrchr(path ?: "", '/');
    base = base ? base + 1 : (path ?: "maintscript");
    char dirMap[2048];
    // Keep the scratch copy inside the rootless guest tree. /var/lib/... is not a
    // bindfs prefix, so mapping it returned the device's real /var/lib and the
    // mkdir below failed with EPERM, silently disabling PATH, the stderr log and
    // the SpringBoard guards for every maintainer script.
    const char *dir = KGBindfsMapPath("/var/jb/var/lib/kagura/maintscripts", dirMap, sizeof(dirMap), 1);
    if (!dir) return NULL;
    {
        char parent[2048];
        snprintf(parent, sizeof(parent), "%s", dir);
        for (size_t i = 1; parent[i]; i++) {
            if (parent[i] != '/') continue;
            parent[i] = 0;
            if (mkdir(parent, 0755) != 0 && errno != EEXIST) {
                EBLOG(@"maintainer dir %s failed errno=%d", parent, errno);
                return NULL;
            }
            parent[i] = '/';
        }
        if (mkdir(parent, 0755) != 0 && errno != EEXIST) {
            EBLOG(@"maintainer dir %s failed errno=%d", parent, errno);
            return NULL;
        }
    }
    char logMap[2048];
    const char *logDir = KGBindfsMapPath("/var/jb/var/log", logMap, sizeof(logMap), 1);
    if (logDir) mkdir(logDir, 0755);
    NSData *data = [NSData dataWithContentsOfFile:@(realScript ?: "")];
    if (!data.length || data.length > 512 * 1024) return NULL;
    const uint8_t *magic = data.bytes;
    if (data.length >= 4 && (magic[0] == 0xCF || magic[0] == 0xCE ||
        (magic[0] == 0xCA && magic[1] == 0xFE) || (magic[0] == 0xFE && magic[1] == 0xED))) return NULL;
    NSString *body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!body) body = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
    if (!body.length) return NULL;
    NSMutableArray<NSString *> *lines = [[body componentsSeparatedByString:@"\n"] mutableCopy];
    if (lines.count && [lines[0] hasPrefix:@"#!"]) [lines removeObjectAtIndex:0];
    NSString *joined = [lines componentsJoinedByString:@"\n"];
    if ([@(base) containsString:@"gawk.postinst"] && [joined containsString:@"update-alternatives"]) {
        EBLOG(@"gawk.postinst keeps the existing update-alternatives workaround");
        joined = @"exit 0\n";
    }
    joined = ebSkipUpdateAlternatives(joined, @(base));
    NSString *prelude =
        @"#!/bin/sh\n"
         "export PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/usr/local/bin:/usr/bin:/bin\n"
         "exec 2>>/var/jb/var/log/kagura-postinst.log\n"
         "killall() { case \\\"$*\\\" in *securityd*|*SpringBoard*|*sbreload*|*respring*|*backboardd*|*launchd*) echo 'KAGURA: skipped system killall' >&2; return 0;; esac; command killall \\\"$@\\\" 2>/dev/null || return 0; }\n"
         "launchctl() { case \\\"$*\\\" in *SpringBoard*|*sbreload*|*respring*) return 0;; esac; command launchctl \\\"$@\\\" 2>/dev/null || return 0; }\n"
         "sbreload() { return 0; }\n"
         "respring() { return 0; }\n";
    NSString *wrapped = [prelude stringByAppendingString:joined];
    NSString *outPath = [@(dir) stringByAppendingPathComponent:@(base)];
    NSError *error = nil;
    if (![wrapped writeToFile:outPath atomically:YES encoding:NSUTF8StringEncoding error:&error]) {
        EBLOG(@"maintainer wrapper write failed for %@: %@", @(base), error.localizedDescription);
        return NULL;
    }
    chmod(outPath.fileSystemRepresentation, 0755);
    return strdup([[@"/var/jb/var/lib/kagura/maintscripts" stringByAppendingPathComponent:@(base)] UTF8String]);
}

// A rewrite belongs to one bridgeSpawn invocation, including while a recursive
// spawn borrows it. Preserve errno because cleanup also runs on error returns.
static void ebFreeSpawnArgv(char ***owned) {
    int savedErrno = errno;
    if (*owned) {
        for (size_t i = 0; (*owned)[i]; i++) free((*owned)[i]);
        free(*owned);
    }
    errno = savedErrno;
}

// ------------------------------------------------------------------------------------------
// Route Sileo's apt process to the persistent package worker. The worker has its
// own fd table, so the status/progress pipes Sileo created work there without the
// EXC_GUARD and EOF problems of the in-process bridge.
static pid_t finishForkChildWithoutExec(int code);

// Materialize the final descriptor state in the caller before it returns from
// posix_spawn. In particular, dup2(1, 2) must see any earlier action on fd 1,
// not the caller's original fd 1. Only the descriptors consumed by apt are
// transferred; unsupported file actions fail closed in the JIT path.
static BOOL ebJITRemoteFileActions(NSArray<NSValue *> *shadow,
                                   xpc_object_t fds, xpc_object_t targets,
                                   xpc_object_t closed) {
    NSMutableDictionary<NSNumber *, id> *state = [NSMutableDictionary dictionary];
    for (NSValue *value in shadow) {
        EBAction action;
        [value getValue:&action];
        if (action.type == 5) return NO; // remote cwd actions need explicit support
        if (action.fd < 0 || action.fd >= 64) {
            if (action.type == 3) continue; // closing an untransferred source
            return NO;
        }
        NSNumber *target = @(action.fd);
        if (action.type == 3) {
            state[target] = NSNull.null;
        } else if (action.type == 2) {
            id source = action.newfd >= 0 && action.newfd < 64 ? state[@(action.newfd)] : nil;
            if (source == NSNull.null || action.newfd < 0) return NO;
            if (!source) {
                xpc_object_t descriptor = xpc_fd_create(action.newfd);
                if (!descriptor) return NO;
                source = (id)descriptor;
            }
            state[target] = source;
        } else if (action.type == 1) {
            // Do not open or create guest paths in the Sileo process. /dev/null
            // is the only open action needed by the current spawn boundary.
            if (!action.path || strcmp(action.path, "/dev/null")) return NO;
            int descriptorFD = open("/dev/null", action.oflag, action.mode);
            if (descriptorFD < 0) return NO;
            xpc_object_t descriptor = xpc_fd_create(descriptorFD);
            close(descriptorFD);
            if (!descriptor) return NO;
            state[target] = (id)descriptor;
        } else if (action.type != 4) {
            return NO;
        }
    }
    const int forwarded[] = {0, 1, 2, 5, 6};
    for (size_t index = 0; index < sizeof(forwarded) / sizeof(forwarded[0]); index++) {
        int target = forwarded[index];
        id descriptor = state[@(target)];
        if (descriptor == NSNull.null) {
            xpc_array_set_int64(closed, XPC_ARRAY_APPEND, target);
            continue;
        }
        if (!descriptor) {
            int flags = fcntl(target, F_GETFD);
            if (flags < 0 || (flags & FD_CLOEXEC)) {
                xpc_array_set_int64(closed, XPC_ARRAY_APPEND, target);
                continue;
            }
            descriptor = (id)xpc_fd_create(target);
            if (!descriptor) return NO;
        }
        xpc_array_append_value(fds, (xpc_object_t)descriptor);
        xpc_array_set_int64(targets, XPC_ARRAY_APPEND, target);
    }
    return YES;
}

static int ebStartJITRemoteApt(const posix_spawn_file_actions_t *fa, char *const argv[],
                               char *const envp[], pid_t *asyncPid) {
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    xpc_object_t arguments = xpc_array_create(NULL, 0);
    xpc_object_t environment = xpc_array_create(NULL, 0);
    xpc_object_t fds = xpc_array_create(NULL, 0);
    xpc_object_t targets = xpc_array_create(NULL, 0);
    xpc_object_t closed = xpc_array_create(NULL, 0);
    if (!request || !arguments || !environment || !fds || !targets || !closed) return -1;
    for (size_t index = 0; argv && argv[index]; index++)
        xpc_array_set_string(arguments, XPC_ARRAY_APPEND, argv[index]);
    for (size_t index = 0; envp && envp[index]; index++)
        xpc_array_set_string(environment, XPC_ARRAY_APPEND, envp[index]);
    NSArray<NSValue *> *shadow = nil;
    if (fa) {
        pthread_mutex_lock(&g_faLock);
        NSValue *key = [NSValue valueWithPointer:(void *)fa];
        shadow = [g_faShadow[key] copy];
        [g_faShadow removeObjectForKey:key];
        pthread_mutex_unlock(&g_faLock);
    }
    BOOL validActions = (!fa || shadow) && ebJITRemoteFileActions(shadow, fds, targets, closed);
    for (NSValue *value in shadow) {
        EBAction action;
        [value getValue:&action];
        free(action.path);
    }
    if (!validActions) {
        EBLOG(@"JIT apt rejected unsupported or invalid file actions");
        return -1;
    }
    xpc_dictionary_set_value(request, "argv", arguments);
    xpc_dictionary_set_value(request, "env", environment);
    xpc_dictionary_set_value(request, "fds", fds);
    xpc_dictionary_set_value(request, "targets", targets);
    xpc_dictionary_set_value(request, "closedTargets", closed);
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd))) xpc_dictionary_set_string(request, "cwd", cwd);

    EBProc *proc = calloc(1, sizeof(*proc));
    if (!proc) return -1;
    proc->statusSourceFd = -1;
    proc->progressSourceFd = -1;
    pthread_mutex_init(&proc->lock, NULL);
    pthread_cond_init(&proc->cond, NULL);
    pthread_mutex_init(&proc->applyLock, NULL);
    pthread_cond_init(&proc->applyCond, NULL);
    EBProc *parent = tlsProc();
    proc->parentVpid = parent ? parent->vpid : -1;
    pthread_mutex_lock(&g_procsLock);
    proc->vpid = g_nextPid++;
    [g_procs addObject:[NSValue valueWithPointer:proc]];
    pthread_mutex_unlock(&g_procsLock);
    *asyncPid = proc->vpid;
    atomic_fetch_add_explicit(&g_activeProcCount, 1, memory_order_relaxed);
    // Sileo gets the virtual pid immediately. XPC owns copies of all source
    // descriptors before the caller can close its originals.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *service = KGJITWorkerClaimReady();
        mach_port_t port = MACH_PORT_NULL;
        int transport = -1;
        int status = 127;
        if (service && bootstrap_look_up(bootstrap_port, service.UTF8String, &port) == KERN_SUCCESS) {
            xpc_object_t pipe = KGPipeCreateFromPort(port, 0);
            if (pipe) {
                xpc_object_t reply = NULL;
                transport = KGPipeRoutine(pipe, request, &reply);
                xpc_object_t value = reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY ?
                    xpc_dictionary_get_value(reply, "status") : NULL;
                if (!transport && value && xpc_get_type(value) == XPC_TYPE_INT64) {
                    int workerStatus = (int)xpc_int64_get_value(value);
                    if (workerStatus >= 0 && workerStatus <= 255) status = workerStatus;
                }
            } else {
                KGJITWorkerReturnReady(service);
            }
            mach_port_deallocate(mach_task_self(), port);
        } else if (service) {
            KGJITWorkerReturnReady(service);
        }
        EBLOG(@"JIT apt async pid=%d status=%d transport=%d", proc->vpid, status, transport);
        finishProc(proc, (status & 0xff) << 8);
    });
    return 0;
}

static int ebRemoteAptWorker(const posix_spawn_file_actions_t *fa, char *const argv[],
                             char *const envp[], pid_t *asyncPid) {
    // Opt-in only: Sileo's APTWrapper does not reap the completed virtual pid the
    // way this proxy returns it, so the package action never reaches the queue.
    // Keep the worker transport available for the next spawn-shim step.
    BOOL jitRequested = KGRGetenv("KAGURA_SILEO_JIT") != NULL;
    if (!KGRGetenv("KAGURA_REMOTE_APT") && !jitRequested) return INT_MIN;
    if (KGRGetenv("KAGURA_REMOTE_PKG")) return INT_MIN;   // already inside the worker
    if (jitRequested) return ebStartJITRemoteApt(fa, argv, envp, asyncPid);
    static mach_port_t worker = MACH_PORT_NULL;
    static time_t retryAfter = 0;
    mach_port_t selectedWorker = worker;
    if (selectedWorker == MACH_PORT_NULL) {
        time_t now = time(NULL);
        if (now < retryAfter) return INT_MIN;
        for (int attempt = 0; attempt < 20; attempt++) {
            const char *serviceName = "group.jp.amania.kagura.pkg";
            if (bootstrap_look_up(bootstrap_port, serviceName, &selectedWorker) == KERN_SUCCESS)
                break;
            selectedWorker = MACH_PORT_NULL;
            usleep(100 * 1000);
        }
        if (selectedWorker == MACH_PORT_NULL) {
            retryAfter = now + 10;
            return INT_MIN;
        }
        worker = selectedWorker;
    }
    xpc_object_t pipe = KGPipeCreateFromPort(selectedWorker, 0);
    if (!pipe) return INT_MIN;
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    xpc_object_t argvArray = xpc_array_create(NULL, 0);
    for (size_t i = 0; argv && argv[i]; i++)
        xpc_array_set_string(argvArray, XPC_ARRAY_APPEND, argv[i]);
    xpc_object_t envArray = xpc_array_create(NULL, 0);
    for (size_t i = 0; envp && envp[i]; i++)
        xpc_array_set_string(envArray, XPC_ARRAY_APPEND, envp[i]);
    xpc_object_t fdsArray = xpc_array_create(NULL, 0);
    xpc_object_t targetsArray = xpc_array_create(NULL, 0);
    if (fa) {
        pthread_mutex_lock(&g_faLock);
        NSArray *shadow = [[g_faShadow objectForKey:[NSValue valueWithPointer:(void *)fa]] copy];
        pthread_mutex_unlock(&g_faLock);
        for (NSValue *value in shadow) {
            EBAction action;
            [value getValue:&action];
            if (action.type != 2) continue;
            if (action.fd != 0 && action.fd != 1 && action.fd != 2 &&
                action.fd != 5 && action.fd != 6) continue;
            xpc_object_t descriptor = xpc_fd_create(action.newfd);
            if (!descriptor) continue;
            xpc_array_append_value(fdsArray, descriptor);
            xpc_array_set_int64(targetsArray, XPC_ARRAY_APPEND, action.fd);
        }
    }
    xpc_dictionary_set_value(request, "argv", argvArray);
    xpc_dictionary_set_value(request, "env", envArray);
    xpc_dictionary_set_value(request, "fds", fdsArray);
    xpc_dictionary_set_value(request, "targets", targetsArray);
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd))) xpc_dictionary_set_string(request, "cwd", cwd);
    if (KGRGetenv("KAGURA_REMOTE_APT_ASYNC")) {
        EBProc *proc = calloc(1, sizeof(*proc));
        if (!proc) return -1;
        proc->statusSourceFd = -1;
        proc->progressSourceFd = -1;
        pthread_mutex_init(&proc->lock, NULL);
        pthread_cond_init(&proc->cond, NULL);
        pthread_mutex_init(&proc->applyLock, NULL);
        pthread_cond_init(&proc->applyCond, NULL);
        EBProc *parent = tlsProc();
        proc->parentVpid = parent ? parent->vpid : -1;
        pthread_mutex_lock(&g_procsLock);
        proc->vpid = g_nextPid++;
        [g_procs addObject:[NSValue valueWithPointer:proc]];
        pthread_mutex_unlock(&g_procsLock);
        *asyncPid = proc->vpid;
        atomic_fetch_add_explicit(&g_activeProcCount, 1, memory_order_relaxed);
        // Build the XPC request (including FD copies) before returning from
        // spawn: Sileo may close its source descriptors immediately afterwards.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            xpc_object_t asyncReply = NULL;
            int transport = KGPipeRoutine(pipe, request, &asyncReply);
            int status = 127;
            xpc_object_t statusValue = asyncReply && xpc_get_type(asyncReply) == XPC_TYPE_DICTIONARY
                ? xpc_dictionary_get_value(asyncReply, "status") : NULL;
            if (!transport && statusValue && xpc_get_type(statusValue) == XPC_TYPE_INT64) {
                int workerStatus = (int)xpc_dictionary_get_int64(asyncReply, "status");
                if (workerStatus >= 0 && workerStatus <= 255) status = workerStatus;
            }
            EBLOG(@"remote apt async pid=%d status=%d transport=%d", proc->vpid, status, transport);
            finishProc(proc, (status & 0xff) << 8);
        });
        return 0;
    }
    xpc_object_t reply = NULL;
    int error = KGPipeRoutine(pipe, request, &reply);
    if (error || !reply || xpc_get_type(reply) != XPC_TYPE_DICTIONARY) {
        EBLOG(@"remote apt worker failed error=%d", error);
        return -1;   // do not fall back: the worker may already have run the command
    }
    xpc_object_t statusValue = xpc_dictionary_get_value(reply, "status");
    if (!statusValue || xpc_get_type(statusValue) != XPC_TYPE_INT64) return -1;
    int status = (int)xpc_dictionary_get_int64(reply, "status");
    EBLOG(@"remote apt %s -> status=%d", (argv && argv[0]) ? argv[0] : "-", status);
    return status;
}

// Sileo's apt install path.
//
// Sileo downloads the packages it selected and then runs apt with --no-download. Its downloader
// can pick a different version (or skip a dependency) than apt's resolver, so apt aborts with
// "Unable to fetch some archives". KAGURA implements apt's http/https methods, but libapt starts
// them with a fork/exec whose pipe lifetime the in-process bridge cannot reproduce reliably.
// Prefetch the exact archives apt will ask for from the same list directory, then let apt install
// them from the cache.
// ------------------------------------------------------------------------------------------

static NSInteger ebVersionCompare(NSString *a, NSString *b) {
    // Good enough for Debian versions in a tweak repo: split digit and non-digit runs,
    // compare numbers numerically and text lexically. Epochs and revisions are ignored.
    NSUInteger ia = 0, ib = 0;
    while (ia < a.length || ib < b.length) {
        unichar ca = ia < a.length ? [a characterAtIndex:ia] : 0;
        unichar cb = ib < b.length ? [b characterAtIndex:ib] : 0;
        BOOL da = ca >= '0' && ca <= '9';
        BOOL db = cb >= '0' && cb <= '9';
        if (da && db) {
            unsigned long long va = 0, vb = 0;
            while (ia < a.length && [a characterAtIndex:ia] >= '0' && [a characterAtIndex:ia] <= '9')
                va = va * 10 + ([a characterAtIndex:ia++] - '0');
            while (ib < b.length && [b characterAtIndex:ib] >= '0' && [b characterAtIndex:ib] <= '9')
                vb = vb * 10 + ([b characterAtIndex:ib++] - '0');
            if (va != vb) return va < vb ? -1 : 1;
            continue;
        }
        if (da != db) return da ? 1 : -1;   // a digit sorts after a letter
        if (ca != cb) return ca < cb ? -1 : 1;
        ia++; ib++;
    }
    return 0;
}

static BOOL ebAptArchScores(NSString *arch, NSInteger *score) {
    if ([arch isEqualToString:@"iphoneos-arm64"]) { *score = 2; return YES; }
    if ([arch isEqualToString:@"iphoneos-arm"]) { *score = 1; return YES; }
    if ([arch isEqualToString:@"all"]) { *score = 1; return YES; }
    return NO;
}

static NSString *ebAptDependsName(NSString *alternative) {
    NSString *s = [alternative stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSRange paren = [s rangeOfString:@" ("];
    if (paren.location != NSNotFound) s = [s substringToIndex:paren.location];
    NSRange colon = [s rangeOfString:@":"];
    if (colon.location != NSNotFound) s = [s substringToIndex:colon.location];
    return [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static void ebAptCollectDependencies(NSString *name, NSDictionary<NSString *, NSDictionary *> *byName,
                                     NSMutableSet<NSString *> *installed, NSMutableSet<NSString *> *seen,
                                     NSMutableArray<NSDictionary *> *out) {
    if (!name.length || [seen containsObject:name] || [installed containsObject:name]) return;
    NSDictionary *stanza = byName[name];
    if (!stanza) return;
    [seen addObject:name];
    [out addObject:stanza];
    NSString *depends = stanza[@"Depends"];
    if (![depends isKindOfClass:NSString.class]) return;
    for (NSString *group in [depends componentsSeparatedByString:@","]) {
        for (NSString *alternative in [group componentsSeparatedByString:@"|"]) {
            NSString *dep = ebAptDependsName(alternative);
            if (dep.length && byName[dep]) {
                ebAptCollectDependencies(dep, byName, installed, seen, out);
                break;
            }
        }
    }
}

static void ebPrefetchAptArchives(char *const argv[]) {
    NSFileManager *fm = NSFileManager.defaultManager;
    const char *rootC = KGBindfsRoot();
    if (!rootC || !rootC[0]) return;
    NSString *root = @(rootC);
    // apt is pointed at sileolists but the appex redirects reads to the complete apt lists;
    // parse the directory apt actually resolves.
    NSString *listsDir = [root stringByAppendingPathComponent:@"var/jb/var/lib/apt/lists"];
    NSString *archivesDir = [root stringByAppendingPathComponent:@"var/jb/var/cache/apt/archives"];
    if (![fm fileExistsAtPath:listsDir]) return;

    NSMutableSet<NSString *> *installed = [NSMutableSet set];
    NSString *status = [NSString stringWithContentsOfFile:
        [root stringByAppendingPathComponent:@"var/jb/var/lib/dpkg/status"]
        encoding:NSUTF8StringEncoding error:nil];
    if (!status) status = [NSString stringWithContentsOfFile:
        [root stringByAppendingPathComponent:@"var/jb/var/lib/dpkg/status"]
        encoding:NSISOLatin1StringEncoding error:nil];
    for (NSString *stanza in [status componentsSeparatedByString:@"\n\n"]) {
        if (![stanza containsString:@"Status: install ok installed"]) continue;
        NSString *name = nil;
        for (NSString *line in [stanza componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Package: "]) {
                name = [line substringFromIndex:9];
                break;
            }
        }
        if (name.length) [installed addObject:name];
    }

    NSMutableDictionary<NSString *, NSDictionary *> *byName = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSMutableArray<NSDictionary *> *> *allByName =
        [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSString *> *repoHost = [NSMutableDictionary dictionary];
    for (NSString *file in [fm contentsOfDirectoryAtPath:listsDir error:nil]) {
        if (![file hasSuffix:@"_Packages"]) continue;
        NSString *host = file;
        NSRange dists = [file rangeOfString:@"_dists_"];
        NSRange flat = [file rangeOfString:@"_._"];
        if (dists.location != NSNotFound) host = [file substringToIndex:dists.location];
        else if (flat.location != NSNotFound) host = [file substringToIndex:flat.location];
        NSString *text = [NSString stringWithContentsOfFile:
            [listsDir stringByAppendingPathComponent:file]
            encoding:NSUTF8StringEncoding error:nil];
        if (!text) text = [NSString stringWithContentsOfFile:
            [listsDir stringByAppendingPathComponent:file]
            encoding:NSISOLatin1StringEncoding error:nil];
        if (!text.length) continue;
        for (NSString *stanza in [text componentsSeparatedByString:@"\n\n"]) {
            NSMutableDictionary *fields = [NSMutableDictionary dictionary];
            for (NSString *line in [stanza componentsSeparatedByString:@"\n"]) {
                NSRange colon = [line rangeOfString:@": "];
                if (colon.location == NSNotFound) continue;
                fields[[line substringToIndex:colon.location]] =
                    [line substringFromIndex:NSMaxRange(colon)];
            }
            NSString *name = fields[@"Package"];
            NSString *filename = fields[@"Filename"];
            if (!name.length || !filename.length) continue;
            NSInteger archScore = 0;
            if (!ebAptArchScores(fields[@"Architecture"] ?: @"", &archScore)) continue;
            if (!allByName[name]) allByName[name] = [NSMutableArray array];
            [allByName[name] addObject:fields];
            NSDictionary *old = byName[name];
            BOOL better = NO;
            if (!old) better = YES;
            else {
                NSInteger oldScore = 0;
                ebAptArchScores(old[@"Architecture"] ?: @"", &oldScore);
                NSInteger cmp = ebVersionCompare(fields[@"Version"] ?: @"", old[@"Version"] ?: @"");
                better = cmp > 0 || (cmp == 0 && archScore > oldScore);
            }
            if (better) {
                byName[name] = fields;
                repoHost[name] = host;
            }
        }
    }
    if (!byName.count) return;

    NSMutableArray<NSString *> *requested = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSString *> *pins = [NSMutableDictionary dictionary];
    BOOL sawInstall = NO;
    for (int i = 1; argv && argv[i]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "install")) { sawInstall = YES; continue; }
        if (!sawInstall || a[0] == '-') continue;
        NSString *spec = @(a);
        NSRange cut = [spec rangeOfCharacterFromSet:
            [NSCharacterSet characterSetWithCharactersInString:@"=/"]];
        NSString *name = cut.location == NSNotFound ? spec : [spec substringToIndex:cut.location];
        if (!name.length) continue;
        [requested addObject:name];
        // Sileo pins the selected version ("pkg=1.0.0"); apt installs exactly that,
        // so prefetch that stanza rather than the repository's newest version.
        if (cut.location != NSNotFound && [spec characterAtIndex:cut.location] == '=') {
            NSString *version = [spec substringFromIndex:cut.location + 1];
            if (version.length) pins[name] = version;
        }
    }
    if (!requested.count) return;

    [pins enumerateKeysAndObjectsUsingBlock:^(NSString *name, NSString *version, BOOL *stop) {
        NSDictionary *chosen = nil;
        NSInteger chosenScore = -1;
        for (NSDictionary *stanza in allByName[name]) {
            if (![stanza[@"Version"] isEqualToString:version]) continue;
            NSInteger score = 0;
            ebAptArchScores(stanza[@"Architecture"] ?: @"", &score);
            if (score > chosenScore) {
                chosen = stanza;
                chosenScore = score;
            }
        }
        if (chosen) byName[name] = chosen;
    }];

    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    NSMutableArray<NSDictionary *> *plan = [NSMutableArray array];
    for (NSString *name in requested)
        ebAptCollectDependencies(name, byName, installed, seen, plan);

    NSUInteger prefetched = 0, failed = 0;
    for (NSDictionary *stanza in plan) {
        NSString *name = stanza[@"Package"];
        NSString *filename = stanza[@"Filename"];
        NSString *dest = [archivesDir stringByAppendingPathComponent:filename.lastPathComponent];
        if (name.length && [installed containsObject:name]) continue;
        if ([fm fileExistsAtPath:dest]) continue;
        NSString *host = repoHost[name];
        if (!host.length || !filename.length) continue;
        NSString *address = [NSString stringWithFormat:@"https://%@/%@", host, filename];
        NSURL *url = [NSURL URLWithString:address];
        if (!url) { failed++; continue; }
        NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
        config.timeoutIntervalForRequest = 30;
        config.timeoutIntervalForResource = 90;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        __block NSData *data = nil;
        __block NSError *error = nil;
        [[session dataTaskWithURL:url completionHandler:
          ^(NSData *body, NSURLResponse *response, NSError *taskError) {
            data = body;
            error = taskError;
            dispatch_semaphore_signal(semaphore);
        }] resume];
        dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_SEC));
        [session invalidateAndCancel];
        if (data.length) {
            [fm createDirectoryAtPath:archivesDir withIntermediateDirectories:YES attributes:nil error:nil];
            if ([data writeToFile:dest atomically:YES]) {
                prefetched++;
                EBLOG(@"apt prefetch %@ (%lu bytes) -> %@", name, (unsigned long)data.length,
                      dest.lastPathComponent);
            } else {
                failed++;
            }
        } else {
            failed++;
            EBLOG(@"apt prefetch %@ failed: %@", name, error.localizedDescription ?: @"no data");
        }
    }
    if (prefetched || failed)
        EBLOG(@"apt prefetch: %lu fetched, %lu failed, plan=%lu", (unsigned long)prefetched,
              (unsigned long)failed, (unsigned long)plan.count);
}

// Source fd behind a dup2 action in this spawn (Sileo passes the status pipe as
// dup2(<write end>, 5)).
static int ebSpawnActionSource(const posix_spawn_file_actions_t *fa, int target) {
    if (!fa) return -1;
    int source = -1;
    pthread_mutex_lock(&g_faLock);
    NSArray<NSValue *> *shadow = [g_faShadow objectForKey:[NSValue valueWithPointer:(void *)fa]];
    for (NSValue *value in shadow) {
        EBAction action;
        [value getValue:&action];
        if (action.type == 2 && action.fd == target) { source = action.newfd; break; }
    }
    pthread_mutex_unlock(&g_faLock);
    return source;
}

// Exposed for the appex diagnostic probe: run the apt archive prefetch without apt.
void KGExecBridgePrefetchAptInstall(char *const argv[]) {
    ebPrefetchAptArchives(argv);
}

static int bridgeSpawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    char **ownedArgv __attribute__((cleanup(ebFreeSpawnArgv))) = NULL;
    int aptStatusSource = -1;
    int aptProgressSource = -1;
    if (path && strstr(path, "dpkg")) {
        ebRepairIdenticalDpkgDuplicates();
    }
    if (bridgeIsAptKeyVerify(path, argv)) {
        char *prefix[] = {(char *)"kagura-gpgv-verify"};
        char **rewritten = KGExecArgumentsPrepend(prefix, 1, argv, 3);
        if (!rewritten) return errno;
        int result = bridgeSpawn(pid, "/var/jb/usr/bin/kagura-gpgv-verify", fa, attr, rewritten, envp);
        int saved = errno; free(rewritten); errno = saved; return result;
    }
    if (bridgeIsDpkgArchQuery(path, argv)) {
        EBLOG(@"dpkg architecture query %s -> iphoneos-arm64", argv[1]);
        return bridgeSpawn(pid, "/kagura/dpkg-arch", fa, attr, argv, envp);
    }
    if (path && (strstr(path, "apt-get") || strstr(path, "dpkg"))) {
        NSMutableString *args = [NSMutableString string];
        for (int i = 0; argv && argv[i] && i < 64; i++)
            [args appendFormat:@" [%s]", argv[i] ?: ""];
        EBLOG(@"spawn argv %s:%@", path, args);
    }
    // Dpkg's status-fd is a pipe inherited from apt. In-process the fd table is
    // shared, but apt's reader runs in another guest slot and can deadlock with
    // dpkg's first status write. The install result is already delivered by dpkg's
    // exit status, so drop the status-fd arguments for the dpkg main run.
    if (path && argv && strstr(path, "dpkg")) {
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        if (!strcmp(base, "dpkg") || !strcmp(base, "dpkg-query")) {
            BOOL hasAdmin = NO;
            for (int i = 1; argv[i]; i++)
                if (!strncmp(argv[i], "--admindir", 10)) { hasAdmin = YES; break; }
            if (!hasAdmin) {
                char mapBuf[2048];
                const char *admin = KGBindfsMapPath("/var/jb/var/lib/dpkg", mapBuf,
                                                     sizeof(mapBuf), 1);
                char adminArg[2048];
                snprintf(adminArg, sizeof(adminArg), "--admindir=%s", admin);
                size_t count = 0;
                while (argv[count]) count++;
                char **rewritten = calloc(count + 2, sizeof(*rewritten));
                if (!rewritten) { if (pid) *pid = -1; errno = ENOMEM; return ENOMEM; }
                rewritten[0] = argv[0];
                // dpkg stops parsing options at --unpack/--install. Appending
                // admindir made it an archive operand instead of an option.
                rewritten[1] = adminArg;
                for (size_t i = 1; i < count; i++) rewritten[i + 1] = argv[i];
                EBLOG(@"dpkg admindir rewrite %s -> %s", argv[0] ?: "-", adminArg);
                int result = bridgeSpawn(pid, path, fa, attr, rewritten, envp);
                int savedErrno = errno;
                free(rewritten);
                errno = savedErrno;
                return result;
            }
        }
        BOOL hasStatusFd = NO;
        for (int i = 1; argv[i]; i++)
            if (KGExecArgumentIsOption(argv[i], "--status-fd")) { hasStatusFd = YES; break; }
        if (hasStatusFd && !KGRGetenv("KAGURA_REMOTE_PKG")) {
            char **rewritten = KGExecArgumentsWithoutOption(argv, "--status-fd");
            if (!rewritten) return errno;
            EBLOG(@"stripped dpkg --status-fd for in-process install");
            int result = bridgeSpawn(pid, path, fa, attr, rewritten, envp);
            int saved = errno; free(rewritten); errno = saved; return result;
        }
    }
    // Sileo asks apt for fd 5 progress and passes fd 6 through to dpkg. Apt's
    // PackageManagerProgressFd writes a status line before it forks dpkg; under the
    // in-process fd model that write can wedge before any dpkg status exists, and the
    // extra status pipe also kept Sileo's DispatchSource from seeing EOF. The install
    // itself does not need either fd, so drop the two options and let apt use normal
    // stdout progress. This is the in-process equivalent of a terminal session.
    if (path && argv && (strstr(path, "apt-get") || strcmp(path, "/var/jb/usr/bin/apt") == 0 ||
                         strcmp(path, "/usr/bin/apt") == 0)) {
        pid_t asyncPid = -1;
        int remote = ebRemoteAptWorker(fa, argv, envp, &asyncPid);
        if (remote != INT_MIN) {
            if (remote < 0) {
                if (pid) *pid = -1;
                errno = EIO;
                return EIO;
            }
            pid_t vpid = asyncPid >= 0 ? asyncPid : finishForkChildWithoutExec(remote);
            if (pid) *pid = vpid;
            return 0;
        }
    }
    if (path && argv && (strstr(path, "apt-get") || strcmp(path, "/var/jb/usr/bin/apt") == 0 ||
                         strcmp(path, "/usr/bin/apt") == 0)) {
        if (argv[1] && !strcmp(argv[1], "install")) ebPrefetchAptArchives(argv);
        // Sileo's status/progress write ends are left open by the skipped close
        // actions. Remember them so the guest's reap closes the last writer and
        // Sileo's reader gets EOF (without writing anything into the pipe).
        aptStatusSource = ebSpawnActionSource(fa, 5);
        aptProgressSource = ebSpawnActionSource(fa, 6);
        if (aptStatusSource > 2 || aptProgressSource > 2)
            EBLOG(@"apt status pipe sources status=%d progress=%d", aptStatusSource, aptProgressSource);
        // apt's libc++ file calls bypass the bindfs GOT rebinds. Rewrite absolute
        // /var/jb paths inside -o options to the physical bootstrap path before apt
        // sees them; otherwise -oDir::State::lists=/var/jb/... asks the kernel for a
        // path that only exists through our hooks.
        size_t argc = 0;
        while (argv[argc]) argc++;
        // Include space for the simulation override and the terminating NULL.
        ownedArgv = calloc(argc + 2, sizeof(*ownedArgv));
        if (!ownedArgv) {
            if (pid) *pid = -1;
            errno = ENOMEM;
            return ENOMEM;
        }
        size_t ap = 0;
        for (size_t i = 0; i < argc; i++) {
            const char *a = argv[i];
            // The status-fd stripping branch calls bridgeSpawn recursively with the
            // already-rewritten argv. Never translate a physical bindfs path again:
            // doing so produced .../Documents/bindfs/var/mobile/.../Documents/bindfs/...
            if (strstr(a, "/Documents/bindfs/")) {
                ownedArgv[ap] = strdup(a);
                if (!ownedArgv[ap++]) {
                    if (pid) *pid = -1;
                    errno = ENOMEM;
                    return ENOMEM;
                }
                continue;
            }
            const char *hit = strstr(a, "/var/jb/");
            if (!hit && !strncmp(a, "-o", 2)) {
                static const char *kAptFilePrefixes[] = {
                    "/var/lib/", "/var/cache/", "/var/log/", "/var/db/",
                    "/etc/", "/Library/", "/usr/bin/", "/bin/", NULL
                };
                for (int k = 0; kAptFilePrefixes[k] && !hit; k++)
                    hit = strstr(a, kAptFilePrefixes[k]);
            }
            if (hit && !strstr(a, "Dir::Bin::")) {
                char mapped[2048];
                int mapForce = strstr(a, "Dir::State::lists") ? 0 : 1;
                const char *physical = KGBindfsMapPath(hit, mapped, sizeof(mapped), mapForce);
                size_t prefix = (size_t)(hit - a);
                size_t length = strlen(physical);
                ownedArgv[ap] = malloc(prefix + length + 1);
                if (ownedArgv[ap]) {
                    memcpy(ownedArgv[ap], a, prefix);
                    memcpy(ownedArgv[ap] + prefix, physical, length + 1);
                    EBLOG(@"apt path rewrite [%s] -> [%s]", a, ownedArgv[ap]);
                }
            } else {
                ownedArgv[ap] = strdup(a);
            }
            if (!ownedArgv[ap]) {
                if (pid) *pid = -1;
                errno = ENOMEM;
                return ENOMEM;
            }
            ap++;
        }
        argv = ownedArgv;

        // apt-get is a dlopen'd singleton in this process. Sileo first runs a
        // simulation (-sqf) to build its install plan, then a real install. The
        // simulation flag/global survives into the second invocation, so apt
        // reports "1 reinstalled" without ever spawning dpkg. Explicitly disable
        // simulation for non-simulating commands.
        BOOL sim = NO, simOption = NO;
        for (int i = 1; argv[i]; i++) {
            if (!strcmp(argv[i], "--simulate")) sim = YES;
            else if (argv[i][0] == '-' && argv[i][1] == 's') sim = YES;
            else if (!strcmp(argv[i], "-oAPT::Get::Simulate=false")) simOption = YES;
        }
        if (!sim && !simOption) {
            ownedArgv[ap] = strdup("-oAPT::Get::Simulate=false");
            if (!ownedArgv[ap]) {
                if (pid) *pid = -1;
                errno = ENOMEM;
                return ENOMEM;
            }
            ap++;
        }

        BOOL strip = NO;
        if (!KGRGetenv("KAGURA_REMOTE_PKG")) {
            for (int i = 1; argv[i]; i++) {
                if (!strncmp(argv[i], "-oAPT::Status-Fd=", 17) ||
                    !strncmp(argv[i], "-oAPT::Keep-Fds", 15)) { strip = YES; break; }
            }
        }
        if (strip) {
            size_t n = ap ? 1 : 0;
            for (size_t i = 1; i < ap; i++) {
                if (!strncmp(argv[i], "-oAPT::Status-Fd=", 17) ||
                    !strncmp(argv[i], "-oAPT::Keep-Fds", 15)) {
                    free(ownedArgv[i]);
                    continue;
                }
                ownedArgv[n++] = ownedArgv[i];
            }
            ownedArgv[n] = NULL;
            EBLOG(@"stripped apt status-fd options for in-process install (%zu args)", n - 1);
            return bridgeSpawn(pid, path, fa, attr, ownedArgv, envp);
        }
    }
    NSString *key = [NSString stringWithUTF8String:path ?: "(null)"];
    // Isolated paths (dpkg family) take precedence: each spawn must get a fresh
    // dlopen'd copy, otherwise shared globals (fsys hash, pkg hash) leak across
    // sequential runs and corrupt them (observed: 'X1...' fsys nodes + status
    // "multiple non-coinstallable instances" on the 2nd dpkg -i in one process).
    NSString *isolatedSym = g_isolated ? [g_isolated objectForKey:key] : nil;
    // Diagnostic/rollback switch: the isolated epoch copies receive their fs GOT
    // rebinds late, so packages with symlinks can miss the path mapping. Running
    // the tool in the host image uses the hooks that are already installed.
    if (isolatedSym && KGRGetenv("KAGURA_NO_ISOLATED_TOOLS")) isolatedSym = nil;
    // dpkg-query is read-only and Sileo uses its output for the installed list.
    // Run it from the main KGTools image, whose bindfs GOT rebinds are installed;
    // the fresh epoch copy otherwise reads the unmapped /var/jb status path and
    // reports zero installed packages.
    if ([key containsString:@"dpkg-query"]) isolatedSym = nil;
    EBProc *p = NULL;   // filled by either spawn path below
    NSValue *fn = isolatedSym ? nil : [g_registered objectForKey:key];
    // Fallback: registered under the bindfs-absolute path.
    if (!isolatedSym && !fn) {
        // Bare-name fallback: dpkg spawns its helpers ("dpkg-query", "tar", ...) with a
        // bare command name. Resolve it against the registered bootstrap paths, and
        // against the isolated (per-epoch) registry as well.
        if (!strchr(path ?: "", '/')) {
            static const char *cands[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/", NULL };
            for (int i = 0; !fn && cands[i]; i++) {
                char cand[512]; snprintf(cand, sizeof(cand), "%s%s", cands[i], path ?: "");
                NSString *full = [NSString stringWithUTF8String:cand];
                fn = [g_registered objectForKey:full];
                if (!fn && g_isolated[full]) {
                    // Isolated-only tool (dpkg-query etc.): adopt the full path so the
                    // isolated branch below resolves its symbol and epoch image.
                    key = full;
                    isolatedSym = g_isolated[full];
                }
            }
        }
        const char *root = KGBindfsRoot();
        if (root && root[0] && strncmp(path ?: "", "/var/jb/", 8) == 0) {
            NSString *mapped = [NSString stringWithFormat:@"%s%s", root, path];
            fn = [g_registered objectForKey:mapped];
        }
    }
    if (!fn) {
        // Isolated guest: dlopen a dedicated per-slot copy of the tool dylib inside the
        // app bundle so the guest's globals start clean (the "conflicting actions" pollution
        // between dpkg and dpkg-query in one process is exactly what this cures).
        // NOTE: dlopen from the app data container is denied by the sandbox (code
        // signature invalid / EPERM), so plain copies to tmp do not work. Instead the
        // build step places KGToolsEpoch{1..N}.dylib copies in Frameworks/ and we
        // rotate among them; dlclose at reap lets the next guest re-dlopen that slot
        // as a fully fresh image, so N slots handle N concurrent guests.
        NSString *sym = isolatedSym;
        static int g_epochSlot = 0;
        enum { KG_EPOCH_N = 6 };
        if (sym && g_toolsPath) {
            int slot = (1 + ((++g_epochSlot) % KG_EPOCH_N));
            NSString *copy = [[[KGToolsFrameworkPath() stringByDeletingLastPathComponent]
                stringByDeletingLastPathComponent]
                stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"KGToolsEpoch%d.dylib", slot]];
            void *h = dlopen(copy.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
            const char *de = dlerror();
            if (!h) {
                EBLOG(@"guest dlopen %@ failed: %s", copy, de ?: "-");
                if (pid) *pid = -1;
                errno = ENOEXEC;
                return ENOEXEC;
            }
            void *mainFn = dlsym(h, sym.UTF8String);
            if (!mainFn) {
                EBLOG(@"guest symbol %@ missing", sym);
                dlclose(h);
                [[NSFileManager defaultManager] removeItemAtPath:copy error:nil];
                if (pid) *pid = -1;
                errno = ENOENT;
                return ENOENT;
            }
            // The fresh copy is a brand-new image: nothing has rebound its GOT yet. Without
            // this its exit()/fork()/posix_spawn would reach libc directly, and a guest's
            // exit() would take the whole app down instead of unwinding just the guest.
            KGExecBridgeRebindGuestImage(mainFn);
            // The epoch copy is a fresh image and has no bindfs GOT rebinds yet. Without
            // this, dpkg-query reads the literal /var/jb/var/lib/dpkg/status and reports
            // zero installed packages; dpkg itself can also stall before unpacking.
            {
                extern void KGBindfsRebindCNow(void);
                KGBindfsRebindCNow();
            }
            // the real posix_spawn returns before the child starts; the fresh copy's file must
            // stay until the guest exits, so keep it referenced and do not preload it away
            EBLOG(@"isolated guest %@ copy=%p (globals fresh)", key, copy);
            p = (EBProc *)calloc(1, sizeof(EBProc));
            if (p) { p->statusSourceFd = -1; p->progressSourceFd = -1; }
            EBProc *parentRunner = tlsProc();
            p->inheritsPackageIoLock = parentRunner &&
                (parentRunner->ownsPackageIoLock || parentRunner->inheritsPackageIoLock);
    p->stdioFd[0] = 0; p->stdioFd[1] = 1; p->stdioFd[2] = 2;
            p->stdioFd[0] = 0; p->stdioFd[1] = 1; p->stdioFd[2] = 2;
            p->vpid = g_nextPid++;
            { EBProc *parent = tlsProc(); p->parentVpid = parent ? parent->vpid : -1; }
            pthread_mutex_init(&p->lock, NULL);
            pthread_cond_init(&p->cond, NULL);
            pthread_mutex_init(&p->applyLock, NULL);
            pthread_cond_init(&p->applyCond, NULL);
            p->appliedFlag = 0;
            p->mainFn = mainFn;
            p->guestHandle = h;
            p->guestCopy = strdup(copy.fileSystemRepresentation);
            p->path = strdup(path ?: "");
            p->privateStdio = ebPathWantsPrivateStdio(path);
            int n = 0; while (argv && argv[n]) n++;
            p->argc = n;
            p->argv = (char **)calloc((size_t)n + 1, sizeof(char *));
            for (int i = 0; i < n; i++) p->argv[i] = strdup(argv[i] ?: "");
            {
                NSMutableString *args = [NSMutableString string];
                for (int i = 0; i < n; i++) [args appendFormat:@" [%s]", p->argv[i] ?: ""];
                EBLOG(@"isolated argv %@:%@", key, args);
            }
            p->envp = buildGuestEnv(envp);
            pthread_mutex_lock(&g_faLock);
            NSMutableArray<NSValue *> *shadow = [g_faShadow objectForKey:[NSValue valueWithPointer:(void *)fa]];
            if (shadow) { [g_faShadow removeObjectForKey:[NSValue valueWithPointer:(void *)fa]]; shadow = [shadow copy]; }
            pthread_mutex_unlock(&g_faLock);
            if (shadow.count) {
                p->nActions = (int)shadow.count;
                p->actions = (EBAction *)calloc((size_t)shadow.count, sizeof(EBAction));
                for (unsigned i = 0; i < shadow.count; i++) {
                    EBAction stored;
                    [shadow[i] getValue:&stored];
                    p->actions[i] = stored;
                }
            }
            pthread_mutex_lock(&g_procsLock);
            [g_procs addObject:[NSValue valueWithPointer:p]];
            pthread_mutex_unlock(&g_procsLock);
            atomic_fetch_add_explicit(&g_activeProcCount, 1, memory_order_relaxed);
            if (pthread_create(&p->thread, NULL, runnerMain, p) == 0) {
                p->hasThread = 1;
            } else {
                EBLOG(@"pthread_create failed for %@", key);
                pthread_mutex_lock(&g_procsLock);
                [g_procs removeObject:[NSValue valueWithPointer:p]];
                pthread_mutex_unlock(&g_procsLock);
                atomic_fetch_sub_explicit(&g_activeProcCount, 1, memory_order_relaxed);
                free(p->argv); free(p->envp); free(p->path); free(p->actions); free(p);
                if (pid) *pid = -1;
                errno = EAGAIN;
                return EAGAIN;
            }
            pthread_mutex_lock(&p->applyLock);
            while (!p->appliedFlag) pthread_cond_wait(&p->applyCond, &p->applyLock);
            pthread_mutex_unlock(&p->applyLock);
            EBLOG(@"spawn (isolated) %@ -> proc %d argc=%d actions=%d", key, p->vpid, p->argc, p->nActions);
            if (pid) *pid = p->vpid;
            return 0;
        }
        // Use the requested shell for Bash scripts; other scripts use the
        // bridge's POSIX shell. Both run through the SpringBoard-safe wrapper.
        if (path && ebIsMaintainerScript(path)) {
            // dpkg may hand us the guest-visible path; map it once for file
            // inspection. Keep the original path for the shell so its own
            // bindfs mapping still applies.
            char mappedScript[4096];
            const char *realScript = KGBindfsMapPath(path, mappedScript, sizeof(mappedScript), 0);
            if (!realScript) realScript = path;
            if (ebPathIsMachO(realScript)) {
                EBLOG(@"skipping compiled maintainer script %s", path);
                // A bare return 0 leaves dpkg without a child pid and looks like
                // a spawn failure. Spawn the registered `true` builtin so the
                // skipped script still has a successful child exit status.
                char *trueArgv[] = {(char *)"true", NULL};
                return bridgeSpawn(pid, "/var/jb/usr/bin/true", fa, attr, trueArgv, envp);
            }
            const char *shell = ebFallbackShell();
            if (ebMaintScriptRequestsBash(realScript)) {
                shell = ebRegisteredShell("/var/jb/bin/bash");
                if (!shell) {
                    EBLOG(@"Bash maintainer script requires unavailable interpreter: %s", path);
                    return ENOENT;
                }
            }
            char *wrappedGuest = ebWriteMaintScriptCopy(realScript, path);
            const char *guestPath = wrappedGuest ?: path;
            char mappedWrapper[4096];
            if (wrappedGuest && ebMaintScriptRequestsBash(realScript)) {
                const char *mapped = KGBindfsMapPath(wrappedGuest, mappedWrapper, sizeof(mappedWrapper), 0);
                if (!mapped) {
                    free(wrappedGuest);
                    return ENOENT;
                }
                guestPath = mapped;
            }
            EBLOG(@"maintainer wrapper %s -> %s", path, guestPath);
            char *prefix[] = {(char *)shell, (char *)guestPath};
            // dpkg calls the maintainer script with argv[0] = "postinst" (basename),
            // not the full path. minish treats argv[1] as the script to open.
            char **shArgv = KGExecArgumentsPrepend(prefix, 2, argv, 1);
            if (!shArgv) return errno;
            EBLOG(@"maintainer script %s -> %s script=%s", path, shell, guestPath);
            int result = bridgeSpawn(pid, shell, fa, attr, shArgv, envp);
            int saved = errno; free(shArgv); free(wrappedGuest); errno = saved; return result;
        }
        // Not converted (yet). If the caller exec'd a #!/bin/sh script (dpkg maintainer
        // scripts), rewrite to the registered interpreter and retry the lookup once.
        char *interpPath = NULL; char **interpArgv = NULL;
        if (shebangResolve(path, argv, &interpPath, &interpArgv)) {
            EBLOG(@"spawn shebang %s -> %s", path ?: "(null)", interpPath);
            return bridgeSpawn(pid, interpPath, fa, attr, interpArgv, envp);
        }
        // Terminal startup probes optional helpers (dircolors, tput, ...) that
        // the bundled busybox does not implement and the sandbox cannot spawn.
        // Bash aborts right after such a failure, so report "command not
        // found" the way a real missing utility does: an exit status of 127
        // with no output, never a silent success. Only names on this list are
        // affected; every other unknown path keeps the honest failure below.
        if (ebIsOptionalShellUtility(path)) {
            EBLOG(@"spawn %@ -> optional shell utility missing (status 127)", key);
            pthread_mutex_lock(&g_faLock);
            [g_faShadow removeObjectForKey:[NSValue valueWithPointer:(void *)fa]];
            pthread_mutex_unlock(&g_faLock);
            pid_t vpid = finishForkChildWithoutExec(127);
            if (pid) *pid = vpid;
            errno = ENOENT;
            return 0;
        }
        // honest fallback to the real spawn, which the sandbox denies.
        // Consume our shadow so a failed real spawn does not leak stale file actions
        // that a later spawn (whose fa lands at the same stack address) would inherit.
        pthread_mutex_lock(&g_faLock);
        [g_faShadow removeObjectForKey:[NSValue valueWithPointer:(void *)fa]];
        pthread_mutex_unlock(&g_faLock);
        errno = 0;
        posix_spawnattr_t fresh;
        posix_spawnattr_init(&fresh);   // drop any root-persona attributes from the caller
        int st = o_posix_spawn ? o_posix_spawn(pid, path, fa, &fresh, argv, envp) : -1;
        EBLOG(@"spawn %@ -> real (unregistered) st=%d errno=%d", key, st, errno);
        posix_spawnattr_destroy(&fresh);
        return st;
    }

    // Non-isolated registered guest: direct main pointer from the registry.
    p = (EBProc *)calloc(1, sizeof(EBProc));
    if (p) {
        p->statusSourceFd = aptStatusSource;
        aptStatusSource = -1;
        p->progressSourceFd = aptProgressSource;
        aptProgressSource = -1;
    }
    EBProc *parentRunner = tlsProc();
    p->inheritsPackageIoLock = parentRunner &&
        (parentRunner->ownsPackageIoLock || parentRunner->inheritsPackageIoLock);
    // No file actions means the guest inherits the caller's stdio. calloc leaves
    // these zero, which would redirect stdout/stderr to stdin for direct tools
    // such as gpgv and make their protocol output disappear.
    p->stdioFd[0] = 0; p->stdioFd[1] = 1; p->stdioFd[2] = 2;
    BOOL isPTYLogin = (atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0 &&
                       [key isEqualToString:@"/var/jb/usr/bin/login"]);
    p->vpid = isPTYLogin ? getpid() : g_nextPid++;
    { EBProc *parent = tlsProc(); p->parentVpid = parent ? parent->vpid : -1; }
    if (isPTYLogin)
        atomic_store_explicit(&g_fakePtyVirtualPid, p->vpid, memory_order_relaxed);
    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->cond, NULL);
    pthread_mutex_init(&p->applyLock, NULL);
    pthread_cond_init(&p->applyCond, NULL);
    p->appliedFlag = 0;
    p->mainFn = [fn pointerValue];
    p->path = strdup(path ?: "");
    p->privateStdio = ebPathWantsPrivateStdio(path);

    int n = 0; while (argv && argv[n]) n++;
    p->argc = n;
    p->argv = (char **)calloc((size_t)n + 1, sizeof(char *));
    for (int i = 0; i < n; i++) p->argv[i] = strdup(argv[i] ?: "");

    p->envp = buildGuestEnv(envp);

    // Shadow file actions recorded by our hooked builders.
    pthread_mutex_lock(&g_faLock);
    NSMutableArray<NSValue *> *shadow = [g_faShadow objectForKey:[NSValue valueWithPointer:(void *)fa]];
    if (shadow) { [g_faShadow removeObjectForKey:[NSValue valueWithPointer:(void *)fa]]; shadow = [shadow copy]; }
    pthread_mutex_unlock(&g_faLock);
    if (shadow.count) {
        p->nActions = (int)shadow.count;
        p->actions = (EBAction *)calloc((size_t)shadow.count, sizeof(EBAction));
        for (unsigned i = 0; i < shadow.count; i++) {
            EBAction stored;
            [shadow[i] getValue:&stored];
            p->actions[i] = stored;
        }
    }

    if (isolatedSym) {
        NSMutableString *args = [NSMutableString string];
        for (int i = 0; i < p->argc; i++) [args appendFormat:@" [%s]", p->argv[i] ?: ""];
        EBLOG(@"isolated argv %@:%@", key, args);
    }

    pthread_mutex_lock(&g_procsLock);
    [g_procs addObject:[NSValue valueWithPointer:p]];
    pthread_mutex_unlock(&g_procsLock);
    atomic_fetch_add_explicit(&g_activeProcCount, 1, memory_order_relaxed);

    if (pthread_create(&p->thread, NULL, runnerMain, p) == 0) {
        p->hasThread = 1;
        // NOT detached: the reaper joins before freeing, so the runner has fully exited
        // (including its last finishProc unlock) before mutexes are destroyed.
    } else {
        EBLOG(@"pthread_create failed for %@", key);
        pthread_mutex_lock(&g_procsLock);
        [g_procs removeObject:[NSValue valueWithPointer:p]];
        pthread_mutex_unlock(&g_procsLock);
        atomic_fetch_sub_explicit(&g_activeProcCount, 1, memory_order_relaxed);
        free(p->argv); free(p->envp); free(p->path); free(p->actions); free(p);
        if (pid) *pid = -1;
        errno = EAGAIN;
        return EAGAIN;
    }
    // Mirror real posix_spawn ordering: return only after the file actions are applied.
    pthread_mutex_lock(&p->applyLock);
    while (!p->appliedFlag) pthread_cond_wait(&p->applyCond, &p->applyLock);
    pthread_mutex_unlock(&p->applyLock);

    if (atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0)
        atomic_store_explicit(&g_fakePtySessionActive, 1, memory_order_relaxed);

    EBLOG(@"spawn %@ -> proc %d argc=%d actions=%d", key, p->vpid, p->argc, p->nActions);
    if (pid) *pid = p->vpid;
    return 0;
}

static int h_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                         const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    atomic_fetch_add_explicit(&g_posixSpawnHookHits, 1, memory_order_relaxed);
    // Opt-in tracer. NSLog writes to stderr, which is the guest PTY while a terminal
    // session is active, so it must never be unconditional (it corrupts terminal output).
    {
        int an = 0; while (argv && argv[an]) an++;
        if (KGEnvCompat("KAGURA_SPAWN_DEBUG"))
            NSLog(@"[spawndbg] posix_spawn path=%s argc=%d fa=%p", path ?: "(null)", an, fa);
        EBLOG(@"hit posix_spawn path=%s argc=%d", path ?: "(null)", an);
    }
    return bridgeSpawn(pid, path, fa, attr, argv, envp);
}
static int h_posix_spawnp(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                          const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    atomic_fetch_add_explicit(&g_posixSpawnpHookHits, 1, memory_order_relaxed);
    {
        int an = 0; while (argv && argv[an]) an++;
        if (KGEnvCompat("KAGURA_SPAWN_DEBUG"))
            NSLog(@"[spawndbg] posix_spawnp path=%s argc=%d", path ?: "(null)", an);
        EBLOG(@"hit posix_spawnp path=%s argc=%d", path ?: "(null)", an);
    }
    return bridgeSpawn(pid, path, fa, attr, argv, envp);
}

static void KGIgnoreSigpipe(void) {
    struct sigaction sa = {0};
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGPIPE, &sa, NULL);
}

static int h_openpty(int *amaster, int *aslave, char *name,
                     struct termios *termp, struct winsize *winp) {
    uint64_t hit = atomic_fetch_add_explicit(&g_openptyHookHits, 1, memory_order_relaxed) + 1;
    if (KGEnvCompat("KAGURA_TERMINAL_SHELL_DISABLED")) {
        EBLOG(@"terminal shell disabled for UI comparison (openpty returns ENOTSUP)");
        errno = ENOTSUP;
        return -1;
    }
    errno = 0;
    int result = o_openpty ? o_openpty(amaster, aslave, name, termp, winp) : -1;
    int savedErrno = errno;
    if (result != 0 && amaster && aslave &&
        (savedErrno == EPERM || savedErrno == ENOSYS || savedErrno == ENOTSUP)) {
        // iOS app sandboxes commonly deny opening /dev/ptmx, so NewTerm's openpty fails
        // before it ever reaches posix_spawn. A full-duplex local socket pair provides the
        // byte-stream contract the in-process terminal runner needs (master <-> slave).
        int pair[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0) {
            // PTY writes after the master closes return EIO; socketpair writes normally
            // raise SIGPIPE. A guest runs in this process, so ignore SIGPIPE once and let
            // the write return EPIPE instead of terminating KAGURA.
            pthread_once(&g_sigpipeOnce, KGIgnoreSigpipe);
            // Hand the guest the low numbers it expects, but keep a bridge-owned
            // duplicate of each end above every guest fd so neither end can be
            // closed or recycled underneath the running shell. fstat showed the
            // two endpoints disagreeing because fd 6 had already been reused.
            int masterKeep = fcntl(pair[0], F_DUPFD, 900);
            int slaveKeep  = fcntl(pair[1], F_DUPFD, 900);
            if (masterKeep < 0) masterKeep = pair[0];
            if (slaveKeep  < 0) slaveKeep  = pair[1];
            *amaster = pair[0];
            *aslave = pair[1];
            atomic_store_explicit(&g_fakePtyMaster, masterKeep, memory_order_relaxed);
            atomic_store_explicit(&g_fakePtySlave, slaveKeep, memory_order_relaxed);
            EBLOG(@"fake-pty anchors master=orig%d->keep%d slave=orig%d->keep%d",
                  pair[0], masterKeep, pair[1], slaveKeep);
            atomic_store_explicit(&g_fakePtySessionActive, 0, memory_order_relaxed);
            atomic_store_explicit(&g_fakePtyClosePending, 0, memory_order_relaxed);
            ebResetPtyTranslation();
            pthread_mutex_lock(&g_ptyWinsizeLock);
            if (winp && winp->ws_col > 0 && winp->ws_row > 0) {
                g_ptyWinsize = *winp;
                // NewTerm's generic default is 80x25; substitute a phone-fit width.
                if (winp->ws_col == 80 && winp->ws_row == 25) {
                    g_ptyWinsize.ws_col = 54;
                    g_ptyWinsize.ws_row = 24;
                }
            } else {
                g_ptyWinsize.ws_row = 24;
                g_ptyWinsize.ws_col = 54;
                g_ptyWinsize.ws_xpixel = 0;
                g_ptyWinsize.ws_ypixel = 0;
            }
            const char *colsEnv = KGEnvCompat("KAGURA_PTY_COLS");
            const char *rowsEnv = KGEnvCompat("KAGURA_PTY_ROWS");
            if (colsEnv && atoi(colsEnv) > 0) g_ptyWinsize.ws_col = (unsigned short)atoi(colsEnv);
            if (rowsEnv && atoi(rowsEnv) > 0) g_ptyWinsize.ws_row = (unsigned short)atoi(rowsEnv);
            pthread_mutex_unlock(&g_ptyWinsizeLock);
            if (name) name[0] = '\0';
            result = 0;
            savedErrno = 0;
            EBLOG(@"openpty sandbox fallback: socketpair master=%d slave=%d", pair[0], pair[1]);
        }
    }
    if (hit <= 24) {
        EBLOG(@"openpty hit=%llu result=%d errno=%d master=%d slave=%d name=%s win=%ux%u termp=%p",
              (unsigned long long)hit, result, savedErrno,
              amaster ? *amaster : -1, aslave ? *aslave : -1, name ?: "(null)",
              winp ? winp->ws_col : 0, winp ? winp->ws_row : 0, termp);
    }
    errno = savedErrno;
    return result;
}

// Opt-in: record the terminal queries the shell makes, so a missing prompt can
// be attributed to "not a tty" instead of guessed at.
static void ebPtyQueryLog(const char *what, int fd, int result);

static int h_isatty(int fd) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (master >= 0 && (fd == master || fd == slave)) {
        ebPtyQueryLog("isatty", fd, 1);
        return 1;
    }
    if (master >= 0 &&
        atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed) &&
        (fd == 0 || fd == 1 || fd == 2)) {
        ebPtyQueryLog("isatty", fd, 1);
        return 1;
    }
    return o_isatty ? o_isatty(fd) : 0;
}

// Opt-in: record the terminal queries the shell makes, so a missing prompt can
// be attributed to "not a tty" instead of guessed at.
static void ebPtyQueryLog(const char *what, int fd, int result) {
    static _Atomic int seen;
    int n = atomic_fetch_add(&seen, 1);
    if (n < 120) EBLOG(@"pty query %s fd=%d -> %d", what, fd, result);
}

static int h_ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    int isPty = (master >= 0 && (fd == master || fd == slave)) ||
                (master >= 0 &&
                 atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed) &&
                 (fd == 0 || fd == 1 || fd == 2));
    if (isPty && (request == TIOCGWINSZ || request == TIOCSWINSZ) &&
        KGEnvCompat("KAGURA_PTY_DEBUG")) {
        EBLOG(@"pty ioctl fd=%d req=%s isPty=%d arg=%p", fd,
              request == TIOCGWINSZ ? "TIOCGWINSZ" : "TIOCSWINSZ", isPty, arg);
    }
    if (isPty && arg && request == TIOCGWINSZ) {
        pthread_mutex_lock(&g_ptyWinsizeLock);
        *(struct winsize *)arg = g_ptyWinsize;
        pthread_mutex_unlock(&g_ptyWinsizeLock);
        return 0;
    }
    if (isPty && arg && request == TIOCSWINSZ) {
        pthread_mutex_lock(&g_ptyWinsizeLock);
        g_ptyWinsize = *(struct winsize *)arg;
        pthread_mutex_unlock(&g_ptyWinsizeLock);
        return 0;
    }
    // The sandbox fallback is a socketpair, not a tty: every termios request
    // would fail with ENOTTY. bash treats a failed tcgetattr as "not a
    // terminal" and runs non-interactively (no prompt, no line editing), so
    // answer as a minimal cooked-mode tty instead of forwarding to the kernel.
    if (isPty && arg && (request == TIOCGETA || request == TIOCSETA ||
                         request == TIOCSETAW || request == TIOCSETAF)) {
        ebPtyQueryLog(request == TIOCGETA ? "tcgetattr" : "tcsetattr", fd, 0);
        static struct termios ptyAttrs;
        static int attrsReady;
        if (request == TIOCGETA) {
            if (!attrsReady) {
                ptyAttrs.c_iflag = ICRNL | IXON;
                ptyAttrs.c_oflag = OPOST | ONLCR;
                ptyAttrs.c_cflag = CS8 | CREAD | CLOCAL;
                ptyAttrs.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | IEXTEN;
                ptyAttrs.c_cc[VEOF] = 4;
                ptyAttrs.c_cc[VERASE] = 127;
                ptyAttrs.c_cc[VINTR] = 3;
                ptyAttrs.c_cc[VKILL] = 21;
                ptyAttrs.c_cc[VQUIT] = 28;
                attrsReady = 1;
            }
            *(struct termios *)arg = ptyAttrs;
        } else {
            ptyAttrs = *(struct termios *)arg;
            attrsReady = 1;
        }
        return 0;
    }
    return o_ioctl ? o_ioctl(fd, request, arg) : -1;
}

// ------------------------------------------------------------------------------------------
// fork() emulation
//
// iOS denies real fork, but libapt-pkg's ExecFork() is built around it: the child branch only
// adjusts signal dispositions, marks inherited descriptors close-on-exec, then execs the method
// (or dpkg / gpgv). We run that child branch on the calling thread, capture the descriptors it
// dup2s onto stdin/stdout, and when it reaches exec we start the real program as an in-process
// "process" (bridgeSpawn) and resume the parent at the fork point with the child's pid.
//
// The parent's frame (the caller of fork) is untouched by the child branch, which only ever
// grows the stack downwards, so resuming with longjmp is safe as long as this function reads no
// stack slots after the jump — hence everything lives behind the thread-local pointer.
// ------------------------------------------------------------------------------------------
typedef struct {
    int active;
    int fd_in;      // private dup of the descriptor the child wired to stdin
    int fd_out;     // ... and to stdout
    int fd_err;     // ... and to stderr (apt captures dpkg's diagnostics this way)
    pid_t vpid;     // virtual pid handed back to the parent
    // A real fork hands the child a private copy-on-write stack. Our child branch runs on
    // the *same* stack, so everything it writes into the caller's frames (Worker::Start's
    // Args[] array holds a heap string pointer, ExecFork's saved registers, return
    // addresses) would be visible to the parent when we resume and can turn into a jump to
    // a non-executable heap page. Keep a copy of the frames above the fork point and put
    // them back before the parent continues.
    void *stkBase;
    size_t stkLen;
    void *stkCopy;
    jmp_buf jmp;
    // File descriptors the child redirected with dup2. The child shares the host fd
    // table, so apply the dup2 for real (bash builtins use fd 1 directly) and restore
    // the parent's descriptors when the child exits or execs.
    struct { int fd; int saved; } savedFds[16];
    int nSavedFds;
    // Source descriptors the child duplicated into 0/1/2 (e.g. a command-substitution
    // pipe). In a real fork the parent closes its own copy; in-process both branches
    // share the fd, so close the source at child exit or the parent's pipe reader never
    // sees EOF.
    int sourceFds[16];
    int nSourceFds;
    int session;    // child branch runs inside a virtual session: never touch real fds
    void (*dashLeave)(void);
    // Parent-owned bash unwind bookkeeping, restored when the parent resumes.
    unsigned char unwindBytes[KG_BASH_UNWIND_BYTES];
    int unwindSaved;
} EBChild;

static int h_fa_open(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode);
static __thread EBChild *g_child;
static _Atomic uint64_t g_forkHookHits = 0;

// Bash keeps its unwind-protect frames in two process globals: `uwcache`
// (a 24-byte freelist cache) and `unwind_frame_list` (the live chain head).
// add_unwind_protect prepends a freshly allocated node and discard_unwind_frame
// frees the node it pops, so in a real fork each process has its own chain.
// The inline child shares this heap and rewrites both globals; when the parent
// resumes it walks nodes the child already returned to the allocator and aborts
// inside malloc (discard_unwind_frame + 44). Save the pair on the way into the
// child and put it back when the parent resumes, exactly like the stack copy.

static void ebSaveUnwindFrames(EBChild *c) {
    c->unwindSaved = 0;
    if (!g_bashUnwindBase) return;
    memcpy(c->unwindBytes, (const void *)(g_bashUnwindBase + KG_BASH_UWCACHE_OFF),
           KG_BASH_UNWIND_BYTES);
    c->unwindSaved = 1;
}

static void ebRestoreUnwindFrames(EBChild *c) {
    if (!c->unwindSaved || !g_bashUnwindBase) return;
    memcpy((void *)(g_bashUnwindBase + KG_BASH_UWCACHE_OFF), c->unwindBytes,
           KG_BASH_UNWIND_BYTES);
    c->unwindSaved = 0;
}

// Bash frees the command string in its fork child, while the parent retains
// the same allocation in its job list. The inline child shares that heap.
// Only skip frees the *inline fork child itself* performs (g_child active on
// this thread); every other free, including bash's own parser and source
// machinery, must reach libc or the heap corrupts and malloc aborts.
static void h_bashFree(void *pointer) {
    if (!pointer) return;
    EBChild *c = g_child;
    // The inline fork child shares the parent's heap. Preserve parent-owned
    // allocations until the parent resumes.
    if (c && c->active) {
        static _Atomic int logged;
        if (atomic_fetch_add(&logged, 1) < 8)
            EBLOG(@"bash free in fork child skipped %p", pointer);
        return;
    }
    // Bash's unwind frames keep raw pointers whose owner may already have been
    // released by the emulated child's branch. free() on such a pointer aborts
    // inside malloc and takes the whole shell down. Only release blocks the
    // allocator still recognises; anything else cannot be reclaimed safely.
    malloc_zone_t *zone = malloc_zone_from_ptr(pointer);
    if (!zone || malloc_size(pointer) == 0) {
        static _Atomic int loggedStale;
        if (atomic_fetch_add(&loggedStale, 1) < 16)
            EBLOG(@"bash free skipped stale ptr=%p zone=%p size=%zu",
                  pointer, zone, malloc_size(pointer));
        return;
    }
    free(pointer);
}

// Bash frees the whole the_pipeline when a foreground pipeline finishes. In
// the emulated fork the child shares the parent's heap, so a child (or a
// child-driven job cleanup) freeing that chain makes the resuming parent walk
// freed memory and abort in malloc. While a child branch is active on this
// thread, keep the pipeline alive for the parent; the parent frees it once it
// resumes and stop_pipeline runs in its own context.
static void (*o_bashDiscardPipeline)(void *);
// Set while h_bashDiscardPipeline is inside the real discard_pipeline.
static _Atomic int g_inDiscardPipeline;
static void h_freeForPipeline(void *pointer) {
    if (!pointer) return;
    if (atomic_load_explicit(&g_inDiscardPipeline, memory_order_relaxed)) {
        static _Atomic int logged;
        if (atomic_fetch_add(&logged, 1) < 8)
            EBLOG(@"discard_pipeline free kept alive %p", pointer);
        return;
    }
    free(pointer);
}
static void h_bashDiscardPipeline(void *chain) {
    EBChild *c = g_child;
    if (c && c->active) {
        static _Atomic int logged;
        if (atomic_fetch_add(&logged, 1) < 8)
            EBLOG(@"discard_pipeline in fork child skipped %p", chain);
        return;
    }
    if (!o_bashDiscardPipeline) return;
    int outer = atomic_exchange_explicit(&g_inDiscardPipeline, 1, memory_order_relaxed);
    o_bashDiscardPipeline(chain);
    atomic_store_explicit(&g_inDiscardPipeline, outer, memory_order_relaxed);
}

// Session children started from this thread (dpkg's fork/exec). Kept per thread
// because the parent waits on the same thread that forked.
typedef struct {
    pid_t vpid;
    KGVirtualSessionJob *job;
    int status;
    int ready;
} KGSessionChild;
static _Thread_local KGSessionChild g_sessionKids[16];
static _Thread_local int g_sessionKidCount;
static _Atomic int g_nextSessionVpid = 900000;

static pid_t kgSessionNextVpid(void) { return (pid_t)atomic_fetch_add(&g_nextSessionVpid, 1); }
static int kgSessionAddJob(pid_t vpid, KGVirtualSessionJob *job) {
    if (g_sessionKidCount >= 16) { KGVirtualSessionJobWait(job, NULL); errno = EAGAIN; return -1; }
    g_sessionKids[g_sessionKidCount++] = (KGSessionChild){vpid, job, 0, 0};
    return 0;
}
static int kgSessionAddStatus(pid_t vpid, int status) {
    if (g_sessionKidCount >= 16) { errno = EAGAIN; return -1; }
    g_sessionKids[g_sessionKidCount++] = (KGSessionChild){vpid, NULL, status, 1};
    return 0;
}
static KGSessionChild *kgSessionFind(pid_t vpid, int *index) {
    for (int i = 0; i < g_sessionKidCount; i++)
        if (g_sessionKids[i].vpid == vpid) { if (index) *index = i; return &g_sessionKids[i]; }
    return NULL;
}
static void kgSessionRemove(int index) {
    if (index < 0 || index >= g_sessionKidCount) return;
    g_sessionKids[index] = g_sessionKids[--g_sessionKidCount];
}

// ExecFork takes its keep-fd std::set by value. Both branches destroy that
// temporary, but our child shares the parent's heap: deleting its tree nodes
// makes the resumed parent's destructor traverse freed memory (DPKG_COLORS was
// observed in the reused nodes). A child-side delete cannot reclaim shared
// allocations. Leave reclamation to the resumed parent, just as vfork requires.
static void (*o_aptDelete)(void *);
static void h_aptDelete(void *pointer) {
    if (g_child && g_child->active) return;
    if (o_aptDelete) o_aptDelete(pointer);
}

// Save the entire fork frame, including callee-saved registers below FP.
// Restore runs on a deeper stack frame; after it returns, never read a local
// from h_fork, because the restored snapshot replaces those local slots.
static void ebStackSave(EBChild *c, const void *frame) {
    c->stkBase = NULL; c->stkLen = 0; c->stkCopy = NULL;
    uintptr_t top = (uintptr_t)pthread_get_stackaddr_np(pthread_self());
    uintptr_t lo = ((uintptr_t)frame & ~(uintptr_t)15u);
    if (top <= lo) return;
    size_t len = (size_t)(top - lo);
    if (len > (8u << 20)) return;
    void *copy = malloc(len);
    if (!copy) { EBLOG(@"fork: stack snapshot alloc failed (%zu bytes)", len); return; }
    memcpy(copy, (void *)lo, len);
    c->stkBase = (void *)lo;
    c->stkLen = len;
    c->stkCopy = copy;
}

static void ebStackRestore(EBChild *c) {
    if (!c->stkCopy) return;
    memcpy(c->stkBase, c->stkCopy, c->stkLen);
    free(c->stkCopy);
    c->stkCopy = NULL;
    c->stkBase = NULL;
    c->stkLen = 0;
}

static EBChild *ebChildSlot(void) {
    EBChild *c = g_child;
    if (!c) {
        c = (EBChild *)calloc(1, sizeof(EBChild));
        c->fd_in = c->fd_out = c->fd_err = -1;
        g_child = c;
    }
    return c;
}

// A forked child that exits without exec (bash subshells, command substitution,
// pipeline builtins) still needs to be visible to the parent as a reaped child with
// its exit status. Create a finished virtual process record; waitpid() consumes it.
static void closeForkChildFds(EBChild *c) {
    if (!c) return;
    if (c->fd_in > 2) { close(c->fd_in); c->fd_in = -1; }
    if (c->fd_out > 2) { close(c->fd_out); c->fd_out = -1; }
    if (c->fd_err > 2) { close(c->fd_err); c->fd_err = -1; }
    for (int i = 0; i < c->nSourceFds; i++) {
        if (c->sourceFds[i] > 2) close(c->sourceFds[i]);
    }
    c->nSourceFds = 0;
}

static void restoreChildFds(EBChild *c) {
    if (!c) return;
    for (int i = 0; i < c->nSavedFds; i++) {
        int src = c->savedFds[i].saved;
        int dst = c->savedFds[i].fd;
        if (src >= 0) {
            // dup2 from a descriptor another path already closed raises
            // EXC_GUARD (GUARD_TYPE_USER) and kills the whole process. Only
            // restore when the saved descriptor is still valid.
            if (dst < 0 || fcntl(src, F_GETFD) < 0) {
                EBLOG(@"restoreChildFds skip saved=%d dst=%d (closed)", src, dst);
                if (src > 2) close(src);
                continue;
            }
            if (o_dup2) o_dup2(src, dst);
            else dup2(src, dst);
            close(src);
        } else if (c->savedFds[i].fd >= 0) {
            close(c->savedFds[i].fd);
        }
    }
    c->nSavedFds = 0;
}

static pid_t finishForkChildWithoutExec(int code) {
    EBProc *q = (EBProc *)calloc(1, sizeof(EBProc));
    if (q) { q->statusSourceFd = -1; q->progressSourceFd = -1; }
    if (!q) return -1;
    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->cond, NULL);
    pthread_mutex_init(&q->applyLock, NULL);
    pthread_cond_init(&q->applyCond, NULL);
    q->vpid = g_nextPid++;
    { EBProc *parent = tlsProc(); q->parentVpid = parent ? parent->vpid : -1; }
    q->done = 1;
    q->status = (code & 0xff) << 8;
    pthread_mutex_lock(&g_procsLock);
    [g_procs addObject:[NSValue valueWithPointer:q]];
    pthread_mutex_unlock(&g_procsLock);
    signalVirtualProcSources(q->vpid);
    EBLOG(@"fork child finished without exec status=%d pid=%d", code, q->vpid);
    return q->vpid;
}

// The child branch shares the parent's descriptor table, so its dup2(pipe, 1) did
// not actually redirect the parent's fd 1. Map 0/1/2 to the child's private dups
// for reads/writes so builtins in a pipeline write into the pipe.
static inline int ebChildFd(int fd) {
    EBChild *c = g_child;
    if (!c || !c->active) return fd;
    if (fd == 0 && c->fd_in >= 0) return c->fd_in;
    if (fd == 1 && c->fd_out >= 0) return c->fd_out;
    if (fd == 2 && c->fd_err >= 0) return c->fd_err;
    return fd;
}

// Start the program the child branch exec'd. The descriptors the child dup2'd onto 0/1 become
// the new process's stdin/stdout through /dev/fd, so the method speaks the usual fd 0/1 protocol
// without ever touching this process's real stdin/stdout.
static EBProc *findProc(pid_t pid);

static int ebStartForkChild(EBChild *c, const char *path, char *const argv[],
                            char *const envp[], pid_t *out) {
    EBLOG(@"forkChild: start %s in=%d out=%d err=%d", path ?: "-", c->fd_in, c->fd_out, c->fd_err);
    // The child's stdin/stdout/stderr become duplicates of the descriptors the child branch
    // dup2'd. /dev/fd/N is not usable here (the sandbox answers ENOENT), so the actions are
    // plain dup2s; bridgeSpawn applies them before returning and saves the old fds for restore.
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    // apt spawns dpkg with its own lock/status pipes but without explicit stdio
    // actions. In-process dpkg then inherits apt's pipe ends, and its nested
    // dpkg-deb/zstd fork can block on stdin. Give dpkg inert stdin, but inherit
    // the parent's private output descriptors so installation errors reach Sileo.
    BOOL isolateDpkg = path && strstr(path, "dpkg") != NULL;
    EBProc *parent = tlsProc();
    if (c->fd_in >= 0) KGExecBridgeFaAddDup2(&fa, c->fd_in, 0);
    else if (isolateDpkg) KGExecBridgeFaAddOpen(&fa, 0, "/dev/null", O_RDONLY, 0);
    if (c->fd_out >= 0) KGExecBridgeFaAddDup2(&fa, c->fd_out, 1);
    else if (isolateDpkg) KGExecBridgeFaAddDup2(&fa, parent ? parent->stdioFd[1] : 1, 1);
    if (c->fd_err >= 0) KGExecBridgeFaAddDup2(&fa, c->fd_err, 2);
    else if (isolateDpkg) KGExecBridgeFaAddDup2(&fa, parent ? parent->stdioFd[2] : 2, 2);
    pid_t pid = -1;
    int r;
    if (KGRGetenv("KAGURA_FORK_NOSPAWN")) {
        // Diagnostic: exercise the fork/resume path without starting the exec'd program.
        EBLOG(@"forkChild: NOSPAWN, not starting %s", path ?: "-");
        pid = 600001;
        r = 0;
    } else {
        r = bridgeSpawn(&pid, path, &fa, NULL, argv, envp ? envp : environ);
    }
    EBLOG(@"forkChild: bridged %s pid=%d r=%d errno=%d", path ?: "-", pid, r, errno);
    if (r != 0 && errno == 0) errno = ENOENT; // never report a stale errno to fork()
    KGExecBridgeFaDestroy(&fa);
    // The spawned proc holds its own private dups (ebAdoptStdio), so the child's temporary
    // dup2 sources are no longer referenced by anyone: a real exec would have closed them.
    if (c->fd_in > 2) { close(c->fd_in); c->fd_in = -1; }
    if (c->fd_out > 2) { close(c->fd_out); c->fd_out = -1; }
    if (c->fd_err > 2) { close(c->fd_err); c->fd_err = -1; }
    if (out) *out = pid;
    return r;
}

static pid_t h_fork(void) {
    ebInstallCrashTrace();
    atomic_fetch_add_explicit(&g_forkHookHits, 1, memory_order_relaxed);
    {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"fork: enter proc=%p from %s+%ld", tlsProc(),
              di.dli_fname ? (strrchr(di.dli_fname, '/') ? strrchr(di.dli_fname, '/') + 1 : di.dli_fname) : "?",
              di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
    }
    EBProc *p = tlsProc();
    EBChild *c = ebChildSlot();
    if (c->active) { EBLOG(@"fork: nested child (proc %d)", p ? p->vpid : -1); errno = EAGAIN; return -1; }
    // Session runs have no legacy EBProc; the session child path handles exec and
    // wait itself, so fork emulation is still available there. Tool-owned worker
    // threads (apt's acquire/solver threads) have no proc record at all: the child
    // branch still runs inline and execs through the legacy bridge, which is what
    // apt's ExecFork expects.
    int sessionMode = KGVirtualSessionTLSIsActive();
    if (!o_fork || (!sessionMode && p && !p->jmpArmed)) {
        EBLOG(@"fork: no emulation (proc=%p armed=%d o_fork=%p)", p, p ? p->jmpArmed : -1, (void *)o_fork);
        errno = EPERM;
        return -1;
    }

    c->vpid = -1;
    c->fd_in = c->fd_out = c->fd_err = -1;
    c->session = 0;
    volatile char stackMarker = 0;
    if (setjmp(c->jmp) == 0) {
        c->active = 1;
        c->session = KGVirtualSessionTLSIsActive();
        uintptr_t stackPointer;
        __asm__ volatile("mov %0, sp" : "=r"(stackPointer));
        ebStackSave(c, (const void *)stackPointer);
        ebSaveUnwindFrames(c);
        // Tell dash's forkchild() that this child shares the parent's globals, so
        // it leaves the parent's input stack, traps and job control alone.
        void (*enter)(void) = p && p->guestHandle ? dlsym(p->guestHandle, "dash_emulated_child_enter") : g_dashChildEnter;
        c->dashLeave = p && p->guestHandle ? dlsym(p->guestHandle, "dash_emulated_child_leave") : g_dashChildLeave;
        if (enter) enter();
        return 0;
    }
    // Resumed by the exec/_exit of the child branch: everything below is stack-independent.
    {
        EBChild *cc = g_child;
        // Leave before anything else can fork again from this thread.
        if (cc->dashLeave) cc->dashLeave();
        cc->dashLeave = NULL;
        cc->active = 0;
        // Undo the child branch's writes to the caller's frames and fd table before the
        // parent reads them.
        restoreChildFds(cc);
        // The child may have popped or added unwind frames through the shared
        // globals; the resuming parent needs its own chain back before any
        // later discard_unwind_frame walks it.
        ebRestoreUnwindFrames(cc);
        EBLOG(@"fork: restoring parent stack for pid %d", cc->vpid);
        ebStackRestore(cc);
        return g_child->vpid;
    }
}

// vfork is rebound directly to h_fork. A forwarding function adds a frame
// between setjmp and the guest caller; the guest can overwrite that returned
// frame before longjmp resumes the emulated parent.

static int h_dup2(int oldfd, int newfd) {
    EBChild *c = g_child;
    if (c && c->active) {
        if (oldfd == newfd) return newfd;
        int source = ebChildFd(oldfd);
        if (c->session) {
            // Session children own a private descriptor table: record the wiring
            // and let the spawn translate it into virtual descriptors.
            if (newfd == 0) c->fd_in = source;
            else if (newfd == 1) c->fd_out = source;
            else if (newfd == 2) c->fd_err = source;
            return newfd;
        }
        int d = dup(source);
        if (d < 0) return -1;
        if (source > 2) {
            BOOL known = NO;
            for (int i = 0; i < c->nSourceFds; i++)
                if (c->sourceFds[i] == source) { known = YES; break; }
            if (!known && c->nSourceFds < 16) c->sourceFds[c->nSourceFds++] = source;
        }
        // apt's fork child only prepares descriptors for exec. Publishing its
        // redirects on the process-wide 0/1/2 races the parent and other threads:
        // apt's own output can enter the acquire method's protocol pipe. Keep
        // these redirects private and pass the duplicates to bridgeSpawn.
        EBProc *parent = tlsProc();
        const char *base = parent && parent->path ? strrchr(parent->path, '/') : NULL;
        base = base ? base + 1 : (parent ? parent->path : NULL);
        if (base && (!strcmp(base, "apt-get") || !strcmp(base, "apt")) && newfd >= 0 && newfd <= 2) {
            int *slot = newfd == 0 ? &c->fd_in : (newfd == 1 ? &c->fd_out : &c->fd_err);
            if (*slot >= 0) close(*slot);
            *slot = d;
            EBLOG(@"dup2(apt child private): %d -> %d (dup=%d)", oldfd, newfd, d);
            return newfd;
        }
        // Apply the redirection for real for the child branch: bash builtins call
        // write(1)/read(0) through libc internals that do not go through our GOT
        // hooks. Save the parent's descriptor so it can be put back on resume.
        BOOL already = NO;
        for (int i = 0; i < c->nSavedFds; i++)
            if (c->savedFds[i].fd == newfd) { already = YES; break; }
        if (!already && c->nSavedFds < 16) {
            int saved = dup(newfd);
            c->savedFds[c->nSavedFds].fd = newfd;
            c->savedFds[c->nSavedFds].saved = saved;
            c->nSavedFds++;
        }
        int rv = o_dup2 ? o_dup2(ebChildFd(oldfd), newfd) : dup2(ebChildFd(oldfd), newfd);
        EBLOG(@"dup2(child): %d -> %d (dup=%d) rv=%d", oldfd, newfd, d, rv);
        if (newfd == 0) {
            if (c->fd_in >= 0) close(c->fd_in);
            c->fd_in = d;
        } else if (newfd == 1) {
            if (c->fd_out >= 0) close(c->fd_out);
            c->fd_out = d;
        } else if (newfd == 2) {
            if (c->fd_err >= 0) close(c->fd_err);
            c->fd_err = d;
        } else {
            close(d);
        }
        return rv;
    }
    return o_dup2 ? o_dup2(oldfd, newfd) : -1;
}

static int g_ioTrace = -1;
static inline int ebIoTrace(void) {
    int v = g_ioTrace;
    if (v < 0) { v = KGRGetenv("KAGURA_EBLOG_IO") ? 1 : 0; g_ioTrace = v; }
    return v;
}

static int h_fcntl(int fd, int cmd, ...) {
    EBChild *c = g_child;
    if (c && c->active) {
        // ExecFork marks every inherited descriptor close-on-exec in the child; in-process
        // there is no exec, and touching the real descriptor flags would leak to the host.
        if (cmd == F_GETFD) return 0;
        if (cmd == F_SETFD) return 0;
    }
    va_list ap;
    va_start(ap, cmd);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    int r = o_fcntl ? o_fcntl(fd, cmd, arg) : -1;
    if (ebIoTrace()) EBLOG(@"io fcntl(%d, %d) -> %d errno=%d", fd, cmd, r, errno);
    return r;
}

static int h_close(int fd) {
    EBChild *c = g_child;
    if (c && c->active) return 0;   // the child's descriptor table is not the host's
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    int slaveCfg = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    // NewTerm closes its copy of the slave right after the spawn, exactly like a
    // real terminal does once the child owns it. In this process the descriptor
    // table is shared with the shell runner, so that close frees the *only*
    // slave endpoint: fd 6 is then reused by unrelated files and the shell ends
    // up reading something that is not the terminal. Keep it while a virtual
    // shell is attached, and release it when the session ends.
    if (fd == slaveCfg && slaveCfg >= 0 &&
        atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) {
        EBLOG(@"defer fake-pty slave close fd=%d while shell is attached", fd);
        return 0;
    }
    if (fd == master && master >= 0) {
        // The parent closes its PTY master immediately after the virtual spawn returns.
        // Unlike fork/posix_spawn, the shell runner shares this FD table, so that close
        // would give the new shell EOF before NewTerm can attach its read source.
        if (atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) {
            atomic_store_explicit(&g_fakePtyClosePending, 1, memory_order_relaxed);
            EBLOG(@"defer fake-pty master close fd=%d until virtual shell exits", fd);
            return 0;
        }
    }
    int result = o_close ? o_close(fd) : close(fd);
    if (ebIoTrace()) EBLOG(@"io close(%d) -> %d errno=%d", fd, result, errno);
    int savedErrno = errno;
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (fd == master || fd == slave) {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"fake-pty close fd=%d result=%d errno=%d side=%s from=%s+%ld", fd, result,
              savedErrno, fd == master ? "master" : "slave",
              di.dli_fname ? (strrchr(di.dli_fname, '/') ? strrchr(di.dli_fname, '/') + 1 : di.dli_fname) : "?",
              di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
    }
    errno = savedErrno;
    return result;
}

// ------------------------------------------------------------------------------------------
// Fake-PTY line discipline. A socketpair has no tty semantics: CR is not a line terminator,
// typed input is not echoed, and LF is not translated to CRLF. The in-process shell shares
// the process fd table (fd0/1/2 were dup2'ed onto the slave), so emulate the missing
// discipline at the read boundary:
//   read(0):     '\r' -> '\n' (so line-based readers see a line end), then echo the received
//                bytes back through the slave so they appear in NewTerm's display.
//   read(master): '\n' -> "\r\n" (ONLCR) so the terminal cursor returns to column 0. Done on
//                the master read, not write(1/2), because stdio output bypasses the write GOT.
// Raw syscall helper for entry-patched wrappers (Darwin: carry set => x0 = errno).
static ssize_t eb_syscall(long num, long a0, long a1, long a2) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x16 __asm__("x16") = num;
    long carry = 0;
    __asm__ volatile("svc #0x80\n\tcset %w0, cs"
                     : "+r"(x0), "=r"(carry)
                     : "r"(x1), "r"(x2), "r"(x16)
                     : "memory", "cc");
    if (carry) { extern int *__error(void); *__error() = (int)x0; return -1; }
    return (ssize_t)x0;
}

// ONLCR for the fake PTY master. Reading at most nbyte/2 raw bytes guarantees the CRLF
// expansion fits in the caller's buffer, so no translated bytes are ever left behind
// waiting for another dispatch-source event.
static NSString *ebPtyDebugString(const char *bytes, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n + 16];
    for (size_t i = 0; i < n && i < 256; i++) {
        unsigned char c = (unsigned char)bytes[i];
        if (c == '\r') [s appendString:@"\\r"];
        else if (c == '\n') [s appendString:@"\\n"];
        else if (c == '\t') [s appendString:@"\\t"];
        else if (c == '\\') [s appendString:@"\\\\"];
        else if (c >= 32 && c < 127) [s appendFormat:@"%c", c];
        else [s appendFormat:@"\\x%02x", c];
    }
    if (n > 256) [s appendFormat:@"...(%zu)", n];
    return s;
}

static ssize_t ebPtyMasterRead(int fd, void *buf, size_t nbyte,
                               ssize_t (*rawRead)(int, void *, size_t)) {
    if (!buf || nbyte == 0) return 0;
    if (!rawRead) { errno = EBADF; return -1; }

    pthread_mutex_lock(&g_ptyTranslateLock);
    char *out = (char *)buf;

    if (atomic_load_explicit(&g_ptyPendingLF, memory_order_relaxed)) {
        atomic_store_explicit(&g_ptyPendingLF, 0, memory_order_relaxed);
        atomic_store_explicit(&g_ptyPrevCR, 0, memory_order_relaxed);
        out[0] = '\n';
        pthread_mutex_unlock(&g_ptyTranslateLock);
        return 1;
    }

    // Read into a separate buffer. Expanding in place would overwrite the bytes that have
    // not been examined yet (a CRLF pair grows by one byte and shifts every following byte).
    size_t want = nbyte / 2;
    if (want == 0) want = 1;
    if (want > 4096) want = 4096;
    char raw[4096];
    ssize_t got = rawRead(fd, raw, want);
    if (got <= 0) {
        pthread_mutex_unlock(&g_ptyTranslateLock);
        return got;
    }

    if (KGEnvCompat("KAGURA_PTY_DEBUG")) {
        static _Atomic int dbgRaw;
        int d = atomic_fetch_add_explicit(&dbgRaw, 1, memory_order_relaxed);
        if (d < 80) EBLOG(@"pty raw[%d] fd=%d n=%zd: %@", d, fd, got,
                           ebPtyDebugString(raw, (size_t)got));
    }

    size_t k = 0;
    for (ssize_t i = 0; i < got; i++) {
        char c = raw[i];
        if (c == '\n' &&
            !atomic_load_explicit(&g_ptyPrevCR, memory_order_relaxed)) {
            if (nbyte == 1) {             // cannot fit CRLF in a one-byte caller buffer
                atomic_store_explicit(&g_ptyPendingLF, 1, memory_order_relaxed);
                atomic_store_explicit(&g_ptyPrevCR, 0, memory_order_relaxed);
                out[0] = '\r';
                if (KGEnvCompat("KAGURA_PTY_DEBUG"))
                    EBLOG(@"pty out (1-byte split): \\r then \\n");
                pthread_mutex_unlock(&g_ptyTranslateLock);
                return 1;
            }
            out[k++] = '\r';
        }
        out[k++] = c;
        atomic_store_explicit(&g_ptyPrevCR, c == '\r', memory_order_relaxed);
    }
    if (KGEnvCompat("KAGURA_PTY_DEBUG")) {
        static _Atomic int dbgOut;
        int d = atomic_fetch_add_explicit(&dbgOut, 1, memory_order_relaxed);
        if (d < 80) EBLOG(@"pty out[%d] n=%zu: %@", d, k,
                           ebPtyDebugString(out, k));
    }
    pthread_mutex_unlock(&g_ptyTranslateLock);
    return (ssize_t)k;
}

// Input side of the fake PTY: CR -> LF for line-based readers, then echo the received
// bytes back through the slave so they appear in the terminal.
static ssize_t ebPtyInputTranslate(int fd, void *buf, size_t nbyte,
                                   ssize_t (*rawRead)(int, void *, size_t),
                                   ssize_t (*rawWrite)(int, const void *, size_t)) {
    // The shell's terminal input can be fd 0 (the dup the launcher made) or the
    // surviving slave descriptor itself, depending on which of them bash kept
    // for its input chain. Both reach the same socketpair endpoint.
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    // A terminal session's input is whichever descriptor carries the slave end.
    // bash may keep a duplicate of it at any number, so compare the descriptor's
    // identity with the configured endpoints instead of assuming fd 0.
    int isShellInput = (fd == 0 || (slave >= 0 && fd == slave));
    if (!isShellInput && slave >= 0 && master >= 0 &&
        atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) {
        struct stat a, b;
        if (fstat(fd, &a) == 0 && fstat(slave, &b) == 0 &&
            a.st_dev == b.st_dev && a.st_ino == b.st_ino)
            isShellInput = 1;
    }
    if (isShellInput) {
        ebPtyQueryLog("read-enter", fd, (int)nbyte);
        // Kernel-level identity of the descriptor the shell is actually blocked
        // on, so a mismatched peer becomes visible instead of inferred.
        static _Atomic int loggedIdent;
        if (atomic_fetch_add(&loggedIdent, 1) < 24) {
            struct stat st, s0, sS;
            int ok = fstat(fd, &st) == 0;
            int ok0 = fstat(0, &s0) == 0;
            int okS = slave >= 0 && fstat(slave, &sS) == 0;
            EBLOG(@"pty read target fd=%d slaveCfg=%d ok=%d ino=%llu | stdin ok=%d ino=%llu | slave ok=%d ino=%llu",
                  fd, slave, ok,
                  ok ? (unsigned long long)st.st_ino : 0ULL,
                  ok0, ok0 ? (unsigned long long)s0.st_ino : 0ULL,
                  okS, okS ? (unsigned long long)sS.st_ino : 0ULL);
        }
    }
    ssize_t got = rawRead(fd, buf, nbyte);
    if (isShellInput) {
        static _Atomic int seenRet;
        int n = atomic_fetch_add(&seenRet, 1);
        if (n < 40) {
            char preview[200]; size_t o = 0;
            const unsigned char *b = (const unsigned char *)buf;
            for (ssize_t i = 0; i < got && o + 8 < sizeof(preview); i++) {
                unsigned char ch = b[i];
                if (ch == '\n') { preview[o++] = '\\'; preview[o++] = 'n'; }
                else if (ch == '\r') { preview[o++] = '\\'; preview[o++] = 'r'; }
                else if (ch >= 32 && ch < 127) preview[o++] = (char)ch;
                else o += (size_t)snprintf(preview + o, sizeof(preview) - o, "\\x%02x", ch);
            }
            preview[o] = 0;
            int type = -1, interactiveShell = -1, forced = -1;
            if (g_bashUnwindBase) {
                type = *(int *)(g_bashUnwindBase + 0xa70d8);
                interactiveShell = *(int *)(g_bashUnwindBase + 0xa7c08);
                forced = *(int *)(g_bashUnwindBase + 0xa6e60);
            }
            EBLOG(@"pty read-return fd=%d got=%zd errno=%d bash_input.type=%d interactive_shell=%d forced=%d data=%s",
                  fd, got, errno, type, interactiveShell, forced, preview);
        }
    }
    if (got <= 0 || !isShellInput) return got;
    if (!atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) return got;
    char *bytes = (char *)buf;
    for (ssize_t i = 0; i < got; i++) if (bytes[i] == '\r') bytes[i] = '\n';
    // fd 0 is the shell's dup of the full-duplex slave socket. The original
    // openpty slave descriptor is closed by NewTerm after spawning and may
    // already have been reused for an unrelated file.
    {
        char *echo = (char *)malloc((size_t)got * 2 + 2);
        if (echo) {
            size_t k = 0;
            for (ssize_t i = 0; i < got; i++) {
                if (bytes[i] == '\n' && (i == 0 || bytes[i - 1] != '\r')) echo[k++] = '\r';
                echo[k++] = bytes[i];
            }
            if (rawWrite) rawWrite(fd, echo, k);
            free(echo);
        }
    }
    return got;
}

static ssize_t ebRawReadSyscall(int fd, void *buf, size_t nbyte) {
    return eb_syscall(3 /* SYS_read */, fd, (long)buf, (long)nbyte);
}
static ssize_t ebRawWriteSyscall(int fd, const void *buf, size_t nbyte) {
    return eb_syscall(4 /* SYS_write */, fd, (long)buf, (long)nbyte);
}

static ssize_t h_read_nocancel(int fd, void *buf, size_t nbyte) {
    fd = ebChildFd(fd);
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master >= 0 && fd == master)
        return ebPtyMasterRead(fd, buf, nbyte, ebRawReadSyscall);
    return ebPtyInputTranslate(fd, buf, nbyte, ebRawReadSyscall, ebRawWriteSyscall);
}

static ssize_t h_write_nocancel(int fd, const void *buf, size_t nbyte) {
    return eb_syscall(4 /* SYS_write */, ebChildFd(fd), (long)buf, (long)nbyte);
}

static ssize_t h_read(int fd, void *buf, size_t nbyte) {
    static _Atomic int seenAll;
    if ((int)atomic_fetch_add(&seenAll, 1) < 40) {
        struct stat st, sm, ss, s0;
        int s = fstat(fd, &st);
        int mOK = fstat(atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed), &sm) == 0;
        int sOK = fstat(atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed), &ss) == 0;
        int zOK = fstat(0, &s0) == 0;
        if (s == 0)
            EBLOG(@"read ident fd=%d ino=%llu | master=%d same=%d | slave=%d same=%d | stdin same=%d",
                  fd, (unsigned long long)st.st_ino,
                  mOK ? (int)sm.st_ino : -1,
                  mOK && sm.st_ino == st.st_ino && sm.st_dev == st.st_dev,
                  sOK ? (int)ss.st_ino : -1,
                  sOK && ss.st_ino == st.st_ino && ss.st_dev == st.st_dev,
                  zOK && s0.st_ino == st.st_ino && s0.st_dev == st.st_dev);
        EBLOG(@"read hook fd=%d nbyte=%zu pty=%d slave=%d st=%d ino=%llu rdev=%llu",
              fd, nbyte,
              atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed),
              atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed),
              s, s == 0 ? (unsigned long long)st.st_ino : 0ULL,
              s == 0 ? (unsigned long long)st.st_rdev : 0ULL);
    }
    fd = ebChildFd(fd);
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master >= 0 && fd == master)
        return ebPtyMasterRead(fd, buf, nbyte, o_read ? o_read : read);
    // Inside a terminal session, a descriptor that is neither the master nor a
    // plain pipe is the shell's input chain reading its own terminal. bash keeps
    // that number (6/7 here) from the spawn and it no longer refers to the
    // socketpair, so reading it never yields typed input. Read the pinned slave
    // instead: that is the only queue NewTerm's keystrokes land in.
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (slave >= 0 && fd != slave && fd >= 0 && fd != master &&
        atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) {
        // Everything the shell reads that is neither the master nor a socketpair
        // peer would block forever: bash keeps the number its spawn used and that
        // number now belongs to an unrelated file. Serve such reads from the
        // pinned slave so the terminal has exactly one input queue.
        struct stat a, b;
        BOOL isPeer = NO;
        if (fstat(fd, &a) == 0 && fstat(slave, &b) == 0)
            isPeer = (a.st_dev == b.st_dev && a.st_ino == b.st_ino);
        if (!isPeer) {
            static _Atomic int loggedRoute;
            if (atomic_fetch_add(&loggedRoute, 1) < 16)
                EBLOG(@"pty route read fd=%d -> slave=%d", fd, slave);
            ssize_t rr = ebPtyInputTranslate(slave, buf, nbyte,
                                             o_read ? o_read : read,
                                             o_write ? o_write : write);
            if (rr >= 0 || errno != EBADF) return rr;
        }
    }
    ssize_t r = ebPtyInputTranslate(fd, buf, nbyte,
                                    o_read ? o_read : read,
                                    o_write ? o_write : write);
    if (ebIoTrace()) {
        EBLOG(@"io read(%d, %zu) -> %zd errno=%d", fd, nbyte, r, errno);
        // A short read on a control pipe is either a complete small message or the first half
        // of one; without the bytes a truncated message looks identical to a deadlock.
        if (r > 0 && r < 512 && fd >= 0 && fd < 32) {
            char prev[400]; size_t o = 0;
            const unsigned char *b = (const unsigned char *)buf;
            for (ssize_t i = 0; i < r && o < sizeof(prev) - 8; i++) {
                unsigned char ch = b[i];
                if (ch == '\n') { prev[o++] = '\\'; prev[o++] = 'n'; }
                else if (ch == '\r') { prev[o++] = '\\'; prev[o++] = 'r'; }
                else if (ch >= 32 && ch < 127) prev[o++] = (char)ch;
                else o += (size_t)snprintf(prev + o, sizeof(prev) - o, "\\x%02x", ch);
            }
            prev[o] = 0;
            EBLOG(@"io readbuf(%d) = %s", fd, prev);
        }
    }
    return r;
}

// Output translation now happens on the master read (see ebPtyMasterRead), so direct
// write(2) calls pass through untouched. This keeps a CRLF split across two writes
// from being expanded twice.
static ssize_t h_write(int fd, const void *buf, size_t nbyte) {
    int wfd = ebChildFd(fd);
    ssize_t r = o_write ? o_write(wfd, buf, nbyte) : write(wfd, buf, nbyte);
    // Diagnostic capture for Sileo's apt/dpkg hierarchy: their stdout/stderr go into
    // pipes consumed by Sileo, so without a copy the actual "unable to find" reason is
    // invisible. Only fd 1/2 are captured: dpkg also writes package payloads through
    // write(), and mirroring those made the log binary and multi-megabyte.
    {
        EBProc *p = tlsProc();
        if ((fd == 1 || fd == 2) && p && p->path &&
            (strcasestr(p->path, "apt") || strcasestr(p->path, "dpkg") ||
             strcasestr(p->path, "sileo"))) {
            static int teeFd = -1;
            static size_t teeTotal = 0;
            if (teeTotal < 1000000) {
                if (teeFd < 0) {
                    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-apt-run.log"];
                    teeFd = open(path.fileSystemRepresentation,
                                 O_WRONLY | O_CREAT | O_TRUNC, 0644);
                }
                if (teeFd >= 0) {
                    if (o_write) o_write(teeFd, buf, nbyte);
                    else write(teeFd, buf, nbyte);
                    teeTotal += nbyte;
                }
            }
        }
    }
    if (ebIoTrace()) EBLOG(@"io write(%d, %zu) -> %zd errno=%d", fd, nbyte, r, errno);
    return r;
}

static EBProc *findProc(pid_t pid);

// Real posix_spawn applies the file actions before returning. Our in-process
// runners apply them asynchronously on the runner thread, so a parent that goes
// straight to reading the (action-created) temp file would race and see it
// missing/empty. Guests that need that ordering wait here.
void KGExecBridgeWaitProcApplied(pid_t pid) {
    EBProc *p = findProc(pid);
    if (!p) return;
    pthread_mutex_lock(&p->applyLock);
    while (!p->appliedFlag)
        pthread_cond_wait(&p->applyCond, &p->applyLock);
    pthread_mutex_unlock(&p->applyLock);
}

static EBProc *findProc(pid_t pid) {
    pthread_mutex_lock(&g_procsLock);
    EBProc *found = NULL;
    for (NSValue *v in g_procs) {
        EBProc *p = (EBProc *)[v pointerValue];
        if (p->vpid == pid) { found = p; break; }
    }
    pthread_mutex_unlock(&g_procsLock);
    return found;
}

static void signalVirtualProcSources(pid_t pid) {
    NSNumber *key = @(pid);
    pthread_mutex_lock(&g_virtualProcSourcesLock);
    NSArray *sources = [g_virtualProcSources[key] copy];
    [g_virtualProcSources removeObjectForKey:key];
    pthread_mutex_unlock(&g_virtualProcSourcesLock);
    for (id sourceObject in sources) {
        dispatch_source_merge_data((dispatch_source_t)sourceObject, NOTE_EXIT);
    }
}

// NewTerm uses DispatchSource.makeProcessSource(pid, .exit) to observe its shell.
// A virtual pid is not in the kernel process table, so a real PROC source reports it as
// already gone even while the runner thread is alive. Replace only sources for registered
// virtual pids with DATA_ADD sources and emit NOTE_EXIT from finishProc().
static dispatch_source_t h_dispatch_source_create(dispatch_source_type_t type,
                                                    uintptr_t handle, unsigned long mask,
                                                    dispatch_queue_t queue) {
    if (type == DISPATCH_SOURCE_TYPE_PROC && handle <= INT_MAX) {
        EBProc *p = findProc((pid_t)handle);
        if (p) {
            dispatch_source_t source = o_dispatch_source_create
                ? o_dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, queue) : NULL;
            if (!source) return NULL;
            NSNumber *key = @((pid_t)handle);
            pthread_mutex_lock(&g_virtualProcSourcesLock);
            NSMutableArray *sources = g_virtualProcSources[key];
            if (!sources) {
                sources = [NSMutableArray array];
                g_virtualProcSources[key] = sources;
            }
            [sources addObject:(id)source];
            pthread_mutex_unlock(&g_virtualProcSourcesLock);
            atomic_fetch_add_explicit(&g_virtualProcSourceHooks, 1, memory_order_relaxed);
            EBLOG(@"virtual PROC source pid=%d mask=%#lx mapped to DATA_ADD", (int)handle, mask);
            pthread_mutex_lock(&p->lock);
            int alreadyDone = p->done;
            pthread_mutex_unlock(&p->lock);
            if (alreadyDone) dispatch_source_merge_data(source, NOTE_EXIT);
            return source;
        }
    }
    return o_dispatch_source_create
        ? o_dispatch_source_create(type, handle, mask, queue) : NULL;
}

static void freeProc(EBProc *p) {
    if (!p || p->freed) return;
    p->freed = 1;
    if (p->hasThread) {
        pthread_join(p->thread, NULL);
        p->hasThread = 0;
    }
    pthread_mutex_destroy(&p->applyLock);
    pthread_cond_destroy(&p->applyCond);
    pthread_mutex_destroy(&p->lock);
    pthread_cond_destroy(&p->cond);
    EBLOG(@"reap %d argc=%d nActions=%d", p->vpid, p->argc, p->nActions);
    // NOTE: p->argv[i] may point into a dylib (not heap) in some paths; free only
    // the container arrays and the struct to avoid "pointer not allocated" crashes.
    // Individual strings are leaked (bounded by number of spawns) — acceptable for now.
    free(p->argv); p->argv = NULL;
    if (p->envp) {
        free(p->envp); p->envp = NULL;
    }
    free(p->path); p->path = NULL;
    if (p->actions) {
        for (int i = 0; i < p->nActions; i++) { free(p->actions[i].path); p->actions[i].path = NULL; }
        free(p->actions); p->actions = NULL;
    }
    if (p->statusSourceFd >= 0) { close(p->statusSourceFd); p->statusSourceFd = -1; }
    if (p->progressSourceFd >= 0) { close(p->progressSourceFd); p->progressSourceFd = -1; }
    free(p->guestCopy); p->guestCopy = NULL;
    if (p->guestHandle) { dlclose(p->guestHandle); p->guestHandle = NULL; }
    EBLOG(@"free p %p done", (void*)p);
    free(p);
}

static void removeAndFreeProc(EBProc *p) {
    if (!p) return;
    pthread_mutex_lock(&g_procsLock);
    NSValue *v = [NSValue valueWithPointer:p];
    BOOL was = [g_procs containsObject:v];
    if (was) [g_procs removeObject:v];
    pthread_mutex_unlock(&g_procsLock);
    if (was && !p->freed) freeProc(p);
}

// Returns 1 if the status was consumed, 0 if WNOHANG found nothing.
static int waitStatus(EBProc *p, int *status, int options) {
    pthread_mutex_lock(&p->lock);
    if (!p->done && (options & WNOHANG)) { pthread_mutex_unlock(&p->lock); if (status) *status = 0; return 0; }
    while (!p->done) pthread_cond_wait(&p->cond, &p->lock);
    int st = p->status;
    p->reaped = 1;
    pthread_mutex_unlock(&p->lock);
    if (status) *status = st;
    return 1;
}

static pid_t h_waitpid(pid_t pid, int *status, int options) {
    if (KGVirtualSessionTLSIsActive() && g_sessionKidCount > 0) {
        // Children started by this session run are virtual jobs, not EBProc
        // records; a missing pid is ECHILD rather than a real-host wait.
        if (pid > 0) {
            int index = -1;
            KGSessionChild *child = kgSessionFind(pid, &index);
            if (!child) goto legacy_wait; // may be a legacy child started above
            if (!child->ready) {
                if (options & WNOHANG) {
                    if (KGVirtualSessionJobPoll(child->job, &child->status, 1) == 1) {
                        if (status) *status = 0;
                        return 0;
                    }
                    child->ready = 1;
                } else {
                    int value = 0;
                    KGVirtualSessionJobWait(child->job, &value);
                    child->job = NULL;
                    child->status = value;
                    child->ready = 1;
                }
            }
            if (status) *status = child->status;
            kgSessionRemove(index);
            return pid;
        }
        if (pid == -1) {
            for (int i = 0; i < g_sessionKidCount; i++) {
                KGSessionChild *child = &g_sessionKids[i];
                if (child->ready) {
                    if (child->job) { KGVirtualSessionJobWait(child->job, NULL); child->job = NULL; }
                    if (status) *status = child->status;
                    pid_t result = child->vpid;
                    kgSessionRemove(i);
                    return result;
                }
                if (KGVirtualSessionJobPoll(child->job, &child->status, 1) == 0) {
                    KGVirtualSessionJobWait(child->job, NULL);
                    child->job = NULL;
                    child->ready = 1;
                    if (status) *status = child->status;
                    pid_t result = child->vpid;
                    kgSessionRemove(i);
                    return result;
                }
            }
            if (options & WNOHANG) { if (status) *status = 0; return 0; }
            KGSessionChild *child = &g_sessionKids[0];
            int value = 0;
            KGVirtualSessionJobWait(child->job, &value);
            child->job = NULL;
            child->status = value;
            if (status) *status = value;
            pid_t result = child->vpid;
            kgSessionRemove(0);
            return result;
        }
        errno = EINVAL;
        return -1;
    }
legacy_wait:
    uint64_t hit = atomic_fetch_add_explicit(&g_waitpidHookHits, 1, memory_order_relaxed) + 1;
    if (hit <= 32)
        EBLOG(@"hit waitpid count=%llu pid=%d options=%#x virtual=%d",
              (unsigned long long)hit, (int)pid, options, pid > 0 && findProc(pid) != NULL);
    if (pid > 0) {
        EBProc *p = findProc(pid);
        if (p) {
            if (p->reaped) { errno = ECHILD; return -1; }
            ebArmHangDump();
            if (!waitStatus(p, status, options)) return 0;
            removeAndFreeProc(p);
            return pid;
        }
    } else if (pid == -1) {
        ebArmHangDump();
        // A guest calling waitpid(-1) must never select its own runner. A shell
        // (bash in particular) forks a child and calls waitpid(-1) before the
        // child has finished; including the caller in this scan made the shell
        // wait for itself forever. That is what stalled dpkg's maintainer
        // scripts at the first mkdir/chmod and made `dpkg --configure -a` hang.
        //
        // Any-child semantics: return whichever child finished first, not the
        // arbitrary candidate that was running when the scan happened. Without
        // this a later `waitpid(-1)` (pipelines, command substitution) could
        // block on a still-running sibling while another child was reapable.
        EBProc *self = tlsProc();
        for (;;) {
            EBProc *chosen = NULL;
            int children = 0;
            pthread_mutex_lock(&g_procsLock);
            for (NSValue *v in g_procs) {
                EBProc *q = (EBProc *)[v pointerValue];
                if (q == self || q->reaped) continue;
                if (self && q->parentVpid != self->vpid) continue;
                children++;
                if (q->done) { chosen = q; break; }
            }
            pthread_mutex_unlock(&g_procsLock);
            if (chosen) {
                // Re-resolve by pid: another waiter may have reaped and freed
                // the record between the scan and this point.
                pid_t chosenPid = chosen->vpid;
                EBProc *current = findProc(chosenPid);
                if (current != chosen) continue;
                int consumed = waitStatus(chosen, status, options);
                if (!consumed) return 0;        // reaped by another waiter meanwhile
                pid_t resultPid = chosen->vpid;
                removeAndFreeProc(chosen);
                return resultPid;
            }
            if (!children) break;               // only real OS children are left
            if (options & WNOHANG) { if (status) *status = 0; return 0; }
            // Arm the wait before re-checking so a finish between scan and
            // sleep cannot be lost. finishProc broadcasts after setting `done`.
            pthread_mutex_lock(&g_procExitLock);
            int finished = 0;
            pthread_mutex_lock(&g_procsLock);
            for (NSValue *v in g_procs) {
                EBProc *q = (EBProc *)[v pointerValue];
                if (q == self || q->reaped) continue;
                if (self && q->parentVpid != self->vpid) continue;
                if (q->done) { finished = 1; break; }
            }
            pthread_mutex_unlock(&g_procsLock);
            if (!finished) pthread_cond_wait(&g_procExitCond, &g_procExitLock);
            pthread_mutex_unlock(&g_procExitLock);
        }
    }
    return o_waitpid ? o_waitpid(pid, status, options) : -1;
}

static pid_t h_wait(int *status) { return h_waitpid(-1, status, 0); }

static int h_kill(pid_t pid, int sig) {
    if (KGVirtualSessionTLSIsActive() && kgSessionFind(pid, NULL)) {
        // Native session mains cannot be signalled safely.
        errno = ENOTSUP;
        return -1;
    }
    pid_t ptyPid = atomic_load_explicit(&g_fakePtyVirtualPid, memory_order_relaxed);
    if (pid == ptyPid && ptyPid > 0 && findProc(ptyPid)) {
        EBLOG(@"virtual shell kill pid=%d signal=%d", (int)pid, sig);
        if (sig == 0) return 0;
        // NewTerm's process source watches this real host PID. Never send a signal to the
        // host; close the PTY master so the in-process shell reads EOF and exits naturally.
        atomic_store_explicit(&g_fakePtySessionActive, 0, memory_order_relaxed);
        int master = atomic_exchange_explicit(&g_fakePtyMaster, -1, memory_order_relaxed);
        if (master >= 0 && o_close) o_close(master);
        return 0;
    }
    if (pid > 0 && findProc(pid)) {
        if (sig == 0) return 0;
        // A virtual pid must never be sent to the host kernel: it might refer
        // to an unrelated process. Remote cancellation is not implemented.
        errno = ENOTSUP;
        return -1;
    }
    return o_kill ? o_kill(pid, sig) : -1;
}

static void guestFinishFromHook(EBProc *p, int status) {
    p->status = status;             // the runner publishes exactly once after the unwind
    // The longjmp skips the C runtime's atexit flush: stdio streams with pending output
    // (dash's redirected stdout etc.) would lose their buffers. Flush everything now.
    fflush(NULL);
    // C++ streams keep their own buffers, which only the static destructors would flush.
    // apt-get writes its results through std::cout, so flush the standard streams by hand.
    {
        static void (*flushFn)(void *);
        static void *coutObj, *cerrObj;
        static int looked;
        if (!looked) {
            looked = 1;
            coutObj = dlsym(RTLD_DEFAULT, "_ZNSt3__14coutE");
            cerrObj = dlsym(RTLD_DEFAULT, "_ZNSt3__14cerrE");
            flushFn = (void (*)(void *))dlsym(
                RTLD_DEFAULT, "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE5flushEv");
        }
        if (flushFn) {
            if (coutObj) flushFn(coutObj);
            if (cerrObj) flushFn(cerrObj);
        }
    }
    longjmp(p->jmp, 3);
}

static void h_exit(int code) {
    EBChild *ch = g_child;
    if (ch && ch->active) {
        // _exit/exit from the forked child branch (ExecFork's exec failure path): the parent
        // must see a child that failed to start, exactly like a failed exec.
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        // Validate the recorded site: the child's exit must come from bash's
        // command-not-found branch, not from whatever symbol happens to live
        // near this offset in a different build.
        Dl_info di1 = {0};
        void *ra1 = __builtin_return_address(1);
        dladdr(ra1, &di1);
        EBLOG(@"fork child exit(%d) errno=%d raw=%p from %s+%ld caller=%s+%ld", code, errno, ra,
              di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L,
              di1.dli_fname ?: "?", di1.dli_fbase ? (long)((char *)ra1 - (char *)di1.dli_fbase) : -1L);
        // A 127 exit from shell_execve's "command not found" branch carries the
        // unresolved command in x21 (the disassembly moves x21 into the
        // printable_filename argument right before the message), not x20.
        if (code == 127) {
            const char *cmd = NULL;
            __asm__ volatile("mov %0, x21" : "=r"(cmd));
            // The child caller frame identifies which branch exited 127:
            // shell_execve's command-not-found site or the handler path.
            EBLOG(@"fork child exit127 callerOffset=%#lx",
                  di1.dli_fbase ? (unsigned long)((char *)ra1 - (char *)di1.dli_fbase) : 0UL);
            // shell_execve reads the command_not_found_handle global before it
            // exits 127. When that variable holds a handler the branch should
            // run it; the value decides whether the 127 path is expected.
            Dl_info bd = {0};
            if (di1.dli_fbase && dladdr((void *)g_bashMain, &bd) &&
                bd.dli_fbase == di1.dli_fbase) {
                void *handler = *(void **)((uintptr_t)bd.dli_fbase + 0xa6c40);
                EBLOG(@"bash command_not_found_handle=%p", handler);
            }
            if (cmd && (uintptr_t)cmd > 0x1000) {
                char copy[256];
                size_t n = 0;
                while (n + 1 < sizeof(copy) && cmd[n]) { copy[n] = cmd[n]; n++; }
                copy[n] = 0;
                EBLOG(@"fork child exit127 command=%s", copy);
            } else {
                EBLOG(@"fork child exit127 command=<none> ptr=%p", cmd);
            }
        }
        // The child is a thread, not a process: it shares stdio buffers with the parent.
        // Flush them into the child's redirected fds before tearing the redirection down.
        fflush(NULL);
        if (ch->session) {
            // No virtual process was started; publish a completed child with this
            // exit code so the parent's waitpid still observes it.
            pid_t vpid = kgSessionNextVpid();
            if (kgSessionAddStatus(vpid, (code & 0xff) << 8) < 0) vpid = -1;
            ch->vpid = vpid;
            ch->active = 0;
            longjmp(ch->jmp, 1);
        }
        closeForkChildFds(ch);
        restoreChildFds(ch);
        ch->vpid = finishForkChildWithoutExec(code);
        ch->active = 0;
        longjmp(ch->jmp, 1);
    }
    // A tool running inside a session ends only its own run; the host must live.
    if (KGVirtualSessionTLSExit(code)) return;
    EBProc *p = tlsProc();
    {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"exit(%d) tls=%p from %s+%ld", code, p,
              di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
    }
    // Never let an in-process guest's exit terminate KAGURA. This applies even when the
    // runner's jmpArmed flag was cleared by a nested fork bookkeeping path; otherwise a
    // bash builtin/subshell that calls exit takes the whole app down.
    if (!p) {
        EBLOG(@"HOST exit(%d) with no TLS proc; searching for an active guest", code);
        pthread_mutex_lock(&g_procsLock);
        for (NSValue *v in g_procs) {
            EBProc *q = (EBProc *)[v pointerValue];
            if (!q->done) { p = q; break; }
        }
        pthread_mutex_unlock(&g_procsLock);
    }
    if (p) {
        if (!p->jmpArmed) EBLOG(@"guest exit with jmpArmed=0: forcing unwind proc=%d", p->vpid);
        // Record who asked the shell to exit and the symbol that contains the
        // return address: +91976 is shell_execve's 127 site, other offsets are
        // ordinary logout paths.
        {
            Dl_info cd = {0};
            void *crt = __builtin_return_address(0);
            dladdr(crt, &cd);
            EBLOG(@"shell proc %d exit code=%d armed=%d from %s+%ld", p->vpid, code,
                  p->jmpArmed, cd.dli_fname ?: "?",
                  cd.dli_fbase ? (long)((char *)crt - (char *)cd.dli_fbase) : -1L);
        }
        guestFinishFromHook(p, code << 8);
        return;
    }
    EBLOG(@"HOST exit(%d) with no active guest (thread_main=%d)", code, pthread_main_np());
    {
        extern int KGGuestUIHandleExit(int code);
        if (KGGuestUIHandleExit(code)) return;
    }
    // A tool's stray exit() on a worker thread must not terminate KAGURA. Only
    // the real main thread may end the process.
    if (!pthread_main_np()) pthread_exit((void *)(intptr_t)code);
    {
        void (*dumpThreads)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "dump_threads_pc");
        if (dumpThreads) dumpThreads(); // main thread is about to end the process
    }
    if (o_exit) o_exit(code);
    _exit(code);
}
static void h__exit(int code) {
    EBChild *ch = g_child;
    if (ch && ch->active) {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"fork child _exit(%d) errno=%d from %s+%ld", code, errno,
              di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
        fflush(NULL);
        closeForkChildFds(ch);
        restoreChildFds(ch);
        ch->vpid = finishForkChildWithoutExec(code);
        ch->active = 0;
        longjmp(ch->jmp, 1);
    }
    EBProc *p = tlsProc();
    {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"_exit(%d) tls=%p from %s+%ld", code, p,
              di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
    }
    if (!p) {
        EBLOG(@"_exit(%d) with no TLS proc; searching for an active guest", code);
        pthread_mutex_lock(&g_procsLock);
        for (NSValue *v in g_procs) {
            EBProc *q = (EBProc *)[v pointerValue];
            if (!q->done) { p = q; break; }
        }
        pthread_mutex_unlock(&g_procsLock);
    }
    if (p) {
        if (!p->jmpArmed) EBLOG(@"_exit with jmpArmed=0: forcing unwind proc=%d", p->vpid);
        guestFinishFromHook(p, code << 8);
        return;
    }
    EBLOG(@"_exit(%d) with no active guest (thread_main=%d)", code, pthread_main_np());
    {
        extern int KGGuestUIHandleExit(int code);
        if (KGGuestUIHandleExit(code)) return;
    }
    if (!pthread_main_np()) pthread_exit((void *)(intptr_t)code);
    if (o__exit) o__exit(code);
}

// Lifecycle hooks for per-image error reporters. Tracking them lets the abort
// site name the exact message text that made the shell give up.
void KGExecBridgeTraceReportedError(const char *format, const char *extra);
static _Thread_local char g_lastReportedError[512];

void KGExecBridgeTraceReportedError(const char *format, const char *extra) {
    if (!format) format = "(null)";
    if (extra) snprintf(g_lastReportedError, sizeof(g_lastReportedError), "%s [%s]", format, extra);
    else snprintf(g_lastReportedError, sizeof(g_lastReportedError), "%s", format);
}

// Wrap bash's error reporters so the message that precedes an abort is kept.
// The wrappers only observe; the original reports through the same path.
static void (*o_bashProgrammingError)(const char *, ...);
static void h_bashProgrammingError(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    char buf[384] = "";
    if (format) vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    KGExecBridgeTraceReportedError("programming_error", buf);
    Dl_info di = {0};
    void *ra = __builtin_return_address(0);
    dladdr(ra, &di);
    EBLOG(@"bash programming_error: %s caller=%s+%ld", buf,
          di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
}
static void (*o_bashInternalError)(const char *, ...);
static void h_bashInternalError(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    char buf[384] = "";
    if (format) vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    KGExecBridgeTraceReportedError("internal_error", buf);
    Dl_info di = {0};
    void *ra = __builtin_return_address(0);
    dladdr(ra, &di);
    EBLOG(@"bash internal_error: %s caller=%s+%ld", buf,
          di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L);
}

static void h_abort(void) {
    EBProc *p = tlsProc();
    {
        Dl_info di = {0};
        void *ra = __builtin_return_address(0);
        dladdr(ra, &di);
        EBLOG(@"abort() tls=%p from %s+%ld lastError=%s", p,
              di.dli_fname ?: "?", di.dli_fbase ? (long)((char *)ra - (char *)di.dli_fbase) : -1L,
              g_lastReportedError[0] ? g_lastReportedError : "(none)");
    }
    if (p && p->jmpArmed) {
        EBLOG(@"guest abort -> proc %d", p->vpid);
        guestFinishFromHook(p, (SIGABRT << 8) | 0x80);
    }
    {
        extern int KGGuestUIHandleExit(int code);
        if (KGGuestUIHandleExit(128 + SIGABRT)) return;
    }
    if (o_abort) o_abort();
}

static char *h_getenv(const char *name) {
    EBProc *p = tlsProc();
    if (p && name) {
        size_t nl = strlen(name);
        for (char **e = p->envp; *e; e++) {
            if (strncmp(*e, name, nl) == 0 && (*e)[nl] == '=') return *e + nl + 1;
        }
    }
    return o_getenv ? o_getenv(name) : NULL;
}

// If `path` is a script with a #! line, build argv for its registered interpreter.
// Returns 1 and fills *interpPath / *outArgv when rewritten, 0 otherwise.
static int shebangResolve(const char *path, char *const argv[], char **interpPath, char ***outArgv) {
    if (!path || strchr(path, '/') == NULL) return 0;
    // This runs in the host image, whose open() is not bindfs-hooked.
    char mapped[2048];
    const char *physical = KGBindfsMapPath(path, mapped, sizeof(mapped), 0);
    int fd = open(physical, O_RDONLY);
    if (fd < 0) return 0;
    char hdr[2] = {0, 0};
    ssize_t r = read(fd, hdr, 2);
    if (r != 2 || hdr[0] != '#' || hdr[1] != '!') { close(fd); return 0; }
    char line[1024] = ""; r = read(fd, line, sizeof(line) - 1);
    close(fd);
    if (r <= 0) return 0;
    line[r] = 0;
    char *nl = strchr(line, '\n'); if (nl) *nl = 0;
    char *interp = line; while (*interp == ' ' || *interp == '\t') interp++;
    char *arg = NULL;
    char *sp = strchr(interp, ' ');
    if (sp) { *sp = 0; arg = sp + 1; while (*arg == ' ' || *arg == '\t') arg++; if (!*arg) arg = NULL; }
    if (!interp[0] || interp[0] != '/') return 0;
    // registered?
    if (![g_registered objectForKey:[NSString stringWithUTF8String:interp]]) return 0;
    // Scripts (dpkg maintainer scripts etc.) need real POSIX sh semantics: minish does not
    // implement `case` and friends. Rewrite a #!/bin/sh shebang to the registered dash.
    const char *shReplacement = g_dashEntry ? "/var/jb/usr/bin/dash"
                               : (g_bashMain ? "/var/jb/bin/bash" : NULL);
    if (strcmp(interp, "/bin/sh") == 0 || strcmp(interp, "/var/jb/bin/sh") == 0 ||
        strcmp(interp, "/usr/bin/sh") == 0) {
        if (shReplacement &&
            [g_registered objectForKey:[NSString stringWithUTF8String:shReplacement]])
            interp = (char *)shReplacement; else arg = NULL;
    }
    int na = 0; while (argv && argv[na]) na++;
    char **nargv = (char **)calloc((size_t)na + 3, sizeof(char *));
    int k = 0;
    nargv[k++] = strdup(interp);
    if (arg) nargv[k++] = strdup(arg);
    nargv[k++] = strdup(path);
    for (int i = 1; i < na; i++) nargv[k++] = strdup(argv[i] ?: "");
    *interpPath = strdup(interp);
    *outArgv = nargv;
    EBLOG(@"shebang %s -> %s %s", path, interp, arg ?: "");
    return 1;
}

static int h_execve(const char *path, char *const argv[], char *const envp[]) {
    EBChild *ch = g_child;
    EBLOG(@"execve enter path=%s argv0=%s child=%d", path ?: "(null)",
          (argv && argv[0]) ? argv[0] : "(null)", ch ? ch->active : -1);
    if (ch && ch->active) {        if (ch->session) {
            // Session child: start the tool in its own virtual table with the
            // descriptors the child branch wired, then resume the parent.
            KGVirtualSessionJob *job = NULL;
            int r = KGVirtualSessionSpawnWithNativeStdio(argv, ch->fd_in, ch->fd_out, ch->fd_err, &job);
            pid_t vpid = -1;
            if (r == 0 && job) {
                vpid = kgSessionNextVpid();
                if (kgSessionAddJob(vpid, job) < 0) { vpid = -1; }
            } else if (r < 0 && (errno == ENOENT || errno == ENOTSUP)) {
                // Not session-capable (apt method helpers, tar, ...): use the
                // legacy in-process child, keeping the parent's wait semantics.
                int legacy = ebStartForkChild(ch, path, argv, envp, &vpid);
                if (legacy != 0 || vpid <= 0) vpid = -1;
            }
            EBLOG(@"session child exec %s -> vpid %d (r=%d errno=%d)", path ?: "-", vpid, r, errno);
            if (vpid <= 0) {
                // Same rule as the legacy path: a failed child looks like a
                // child that exited 127, never like a failed fork.
                vpid = kgSessionNextVpid();
                if (kgSessionAddStatus(vpid, 127 << 8) < 0) vpid = -1;
            }
            ch->vpid = vpid;
            fflush(NULL);
            ch->active = 0;
            longjmp(ch->jmp, 1);
        }
        pid_t pid = -1;
        int r = ebStartForkChild(ch, path, argv, envp, &pid);
        EBLOG(@"fork child exec %s argv0=%s -> pid %d (r=%d errno=%d)", path ?: "-",
              (argv && argv[0]) ? argv[0] : "-", pid, r, errno);
        if (r == 0 && pid > 0) {
            ch->vpid = pid;
        } else {
            // A real fork would have run the child into a failed exec and exited
            // 127 there; the parent must see a child that failed, not a failed
            // fork (dash's forkshell() aborts the whole shell on a negative pid).
            ch->vpid = finishForkChildWithoutExec(127);
        }
        fflush(NULL);
        closeForkChildFds(ch);
        restoreChildFds(ch);
        ch->active = 0;
        longjmp(ch->jmp, 1);
    }
    if (KGVirtualSessionTLSIsActive()) {
        // Some dpkg builds call execvp() from the parent instead of a fork child.
        // Emulate exec by running the replacement to completion and ending this
        // run with its status; the old program must never continue.
        KGVirtualSessionJob *job = NULL;
        int spawned = KGVirtualSessionSpawnWithNativeStdio(argv, -1, -1, -1, &job);
        if (spawned < 0) return -1;
        int status = 0;
        KGVirtualSessionJobWait(job, &status);
        fflush(NULL);
        (void)KGVirtualSessionTLSExit((status >> 8) & 0xff);
        return -1; // no run armed (should not happen inside a session)
    }
    EBProc *p = tlsProc();
    NSValue *fn = path ? [g_registered objectForKey:[NSString stringWithUTF8String:path]] : nil;
    if (!fn) {
        // Bare-name fallback (scripts exec bare command names too).
        if (!strchr(path ?: "", '/')) {
            static const char *cands[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/", NULL };
            for (int i = 0; !fn && cands[i]; i++) {
                char cand[512]; snprintf(cand, sizeof(cand), "%s%s", cands[i], path ?: "");
                fn = [g_registered objectForKey:[NSString stringWithUTF8String:cand]];
            }
        }
    }
    char *interpPath = NULL;
    char **newArgv = NULL;
    if (!fn && shebangResolve(path, argv, &interpPath, &newArgv)) {
        path = interpPath;
        argv = newArgv;
        fn = [g_registered objectForKey:[NSString stringWithUTF8String:path]];
    }
    if (p && fn && p->jmpArmed) {
        // exec semantics: the current program never returns; the new main re-enters the
        // runner loop in this thread. fd actions applied so far are preserved (exec keeps fds).
        // NOTE: the previous argv/envp arrays are NOT freed here — freeProc at reap time frees
        // exactly one argv/envp set, and the swap happens underneath a live record. The pre-exec
        // arrays are small and bounded by the number of execs per guest process.
        int na = 0; while (argv && argv[na]) na++;
        char **nargv = (char **)calloc((size_t)na + 1, sizeof(char *));
        for (int i = 0; i < na; i++) nargv[i] = strdup(argv[i] ?: "");
        int ne = 0; while (envp && envp[ne]) ne++;
        char **nenvp = (char **)calloc((size_t)ne + 1, sizeof(char *));
        for (int i = 0; i < ne; i++) nenvp[i] = strdup(envp[i] ?: "");
        p->argv = nargv; p->argc = na; p->envp = nenvp;
        p->mainFn = [fn pointerValue];
        p->path = strdup(path);
        EBLOG(@"exec %s -> re-enter proc %d nargv=%p", path ?: "(null)", p->vpid, nargv);
        longjmp(p->jmp, 2);
    }
    return o_execve ? o_execve(path, argv, envp) : -1;
}

static int h_execvp(const char *file, char *const argv[]) {
    return h_execve(file, argv, environ);
}

// libiosexec (linked by the bootstrap's apt) routes exec through ie_execv/ie_execvp; those are
// what libapt-pkg actually imports, so they need the same treatment as the plain names.
static int h_execv(const char *path, char *const argv[]) {
    return h_execve(path, argv, environ);
}
static int h_ie_execv(const char *path, char *const argv[]) {
    return h_execve(path, argv, environ);
}
static int h_ie_execvp(const char *file, char *const argv[]) {
    return h_execve(file, argv, environ);
}
// bash links libiosexec and calls ie_execve directly (not execve), so without
// this binding bash's fork child falls through to the real exec, gets EPERM
// from the sandbox, and exits 127 before any tool runs.
static int h_ie_execve(const char *path, char *const argv[], char *const envp[]) {
    EBLOG(@"ie_execve enter path=%s", path ?: "(null)");
    return h_execve(path, argv, envp);
}

// Instruction-level trampoline for bash's "command not found" exit
// (bash+0x16744, the `_exit(127)` call). The argument at that point is the
// exit code, while the command name lives in x20. Breakpointing just after the
// call site lets the handler read the still-live x20 and record the name.
static void (*g_bashNotFoundOriginal)(int);
static void h_bashNotFoundExitTrampoline(int code) {
    // Read before anything can clobber the callee-saved register.
    const char *p = NULL;
    __asm__ volatile("mov %0, x20" : "=r"(p));
    if (p && (uintptr_t)p > 0x1000) {
        char copy[256];
        size_t n = 0;
        while (n + 1 < sizeof(copy) && p[n]) { copy[n] = p[n]; n++; }
        copy[n] = 0;
        EBLOG(@"bash not-found name=%s code=%d", copy, code);
    } else {
        EBLOG(@"bash not-found name=<none> code=%d", code);
    }
    if (g_bashNotFoundOriginal) g_bashNotFoundOriginal(code);
}

static int (*o_shellExecve)(const char *, char *const[], char *const[]);
// The exit site at bash+0x16748 is reached only after the shell failed to
// resolve a command; x20 still holds that command path. Reading it here names
// the missing tool instead of inferring it from nearby symbols.
static int (*o_exitForNotFound)(int);
static int h_exitForNotFound(int code) {
    // The caller entered us from the site; x20 is callee-saved, so it still
    // holds the site's value. Read it before any other call can clobber it.
    const char *p = NULL;
    __asm__ volatile("mov %0, x20" : "=r"(p));
    if (p && (uintptr_t)p > 0x1000) {
        char copy[256];
        size_t n = 0;
        while (n + 1 < sizeof(copy) && p[n]) { copy[n] = p[n]; n++; }
        copy[n] = 0;
        EBLOG(@"bash not-found name=%s", copy);
    } else {
        EBLOG(@"bash not-found name=<none>");
    }
    return code;
}

// Bash entry instrumentation: records that main() was entered and its argv, so
// a shell that never reaches initialisation is distinguishable from one that
// initialises but never reads.
static int (*o_bashMainEntry)(int, char **, char **);
static int h_bashMainTrace(int argc, char **argv, char **envp) {
    char joined[160] = "";
    for (int i = 0; argv && argv[i] && i < 4; i++) {
        if (i) strlcat(joined, " ", sizeof(joined));
        strlcat(joined, argv[i], sizeof(joined));
    }
    EBLOG(@"bash main entered argc=%d argv=[%s]", argc, joined);
    int r = o_bashMainEntry ? o_bashMainEntry(argc, argv, envp) : 127;
    EBLOG(@"bash main returned %d", r);
    return r;
}

// main() calls check_dev_tty and set_default_locale before anything else that
// touches the environment; logging them shows how far start-up really got.
static void (*o_checkDevTty)(void);
static void h_checkDevTtyTrace(void) {
    static _Atomic int seen;
    if (atomic_fetch_add(&seen, 1) < 4) EBLOG(@"bash check_dev_tty entered");
    if (o_checkDevTty) o_checkDevTty();
    EBLOG(@"bash check_dev_tty returned");
}
static void (*o_setDefaultLocale)(void);
static void h_setDefaultLocaleTrace(void) {
    static _Atomic int seen;
    if (atomic_fetch_add(&seen, 1) < 4) EBLOG(@"bash set_default_locale entered");
    if (o_setDefaultLocale) o_setDefaultLocale();
    static _Atomic int seen2;
    if (atomic_fetch_add(&seen2, 1) < 4) EBLOG(@"bash set_default_locale returned");
}

// Finer-grained start-up probes: main() runs initialize_traps, initialize_signals,
// then initialize_shell_variables. Logging each one shows which step never runs.
static void (*o_initializeSignals)(void);
static void h_initializeSignalsTrace(void) {
    static _Atomic int seen;
    if (atomic_fetch_add(&seen, 1) < 4) EBLOG(@"bash initialize_signals entered");
    if (o_initializeSignals) o_initializeSignals();
}
static void (*o_initializeTraps)(void);
static void h_initializeTrapsTrace(void) {
    static _Atomic int seen;
    if (atomic_fetch_add(&seen, 1) < 4) EBLOG(@"bash initialize_traps entered");
    if (o_initializeTraps) o_initializeTraps();
}

// Snapshot bash's mode globals as soon as shell initialisation runs: this is the
// first point after main decides -i, before any command is read.
static int (*o_initializeShellVariables)(int, char **);
static int h_initializeShellVariablesTrace(int argc, char **argv) {
    if (g_bashUnwindBase) {
        int interactiveShell = *(int *)(g_bashUnwindBase + 0xa7c08);
        int forced = *(int *)(g_bashUnwindBase + 0xa6e60);
        int inputType = *(int *)(g_bashUnwindBase + 0xa70d8);
        EBLOG(@"bash init: interactive_shell=%d forced=%d bash_input.type=%d isatty0=%d",
              interactiveShell, forced, inputType,
              o_isatty ? o_isatty(0) : -1);
    }
    return o_initializeShellVariables ? o_initializeShellVariables(argc, argv) : 0;
}

// Observe bash's interactive input loop. If reader_loop never runs, the shell
// never entered interactive reading and any delivered bytes just sit in the
// buffer; that distinguishes a mode problem from a parse problem.
static void (*o_readerLoop)(void);
static void h_readerLoopTrace(void) {
    static _Atomic int seen;
    if (atomic_fetch_add(&seen, 1) < 4) EBLOG(@"bash reader_loop entered");
    if (o_readerLoop) o_readerLoop();
}
static int (*o_readCommand)(void);
static int h_readCommandTrace(void) {
    static _Atomic int seen;
    int n = atomic_fetch_add(&seen, 1);
    int r = o_readCommand ? o_readCommand() : -1;
    if (n < 8) EBLOG(@"bash read_command#%d -> %d", n, r);
    return r;
}

// Observe bash's parse entry point. A line that is read but never parsed shows
// up as a missing call here, which separates "input never arrived" from
// "arrived but not interpreted".
static int (*o_parseAndExecute)(char *, int);
static int h_parseAndExecuteTrace(char *code, int flags) {
    static _Atomic int seen;
    int n = atomic_fetch_add(&seen, 1);
    if (n < 20 && code) {
        char line[160];
        size_t i = 0;
        for (; i + 1 < sizeof(line) && code[i] && code[i] != '\n'; i++) line[i] = code[i];
        line[i] = 0;
        EBLOG(@"bash parse_and_execute#%d flags=%d line=%s", n, flags, line);
    }
    return o_parseAndExecute ? o_parseAndExecute(code, flags) : 0;
}

static int h_shellExecveTrace(const char *file, char *const argv[], char *const envp[]) {
    EBLOG(@"bash shell_execve file=%s argv0=%s", file ?: "(null)",
          (argv && argv[0]) ? argv[0] : "(null)");
    // The command-not-found branch at +0x11468 exits 127 without returning
    // here. Record the resolved path first so a failing name is never lost:
    // if this line is followed by a 127 exit with no "returned" line, the
    // name logged here is the command bash could not run.
    int r = o_shellExecve ? o_shellExecve(file, argv, envp) : -1;
    EBLOG(@"bash shell_execve returned %d errno=%d", r, errno);
    return r;
}

// Trace-only wrapper around bash's search_for_command: records the command name
// the shell resolves for its PATH lookup, so a startup "command not found"
// names the missing tool instead of being inferred.
static char *(*o_searchForCommand)(const char *, int);
static char *h_searchForCommandTrace(const char *name, int flags) {
    char *r = o_searchForCommand ? o_searchForCommand(name, flags) : NULL;
    EBLOG(@"bash search_for_command %s -> %s", name ?: "(null)", r ?: "NOT FOUND");
    return r;
}

// The bash error reporters are wrapped next to h_abort (h_bashInternalError /
// h_bashProgrammingError); this is the internal_error entry used by the
// loader, kept here so the declaration stays close to the spawn helpers.

// Shadow-recording builders (always call the real ones too, so unregistered spawns with the
// same actions still behave correctly).
static int h_fa_open(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode) {
    faShadowAppend(a, (EBAction){ .type = 1, .fd = fd, .oflag = oflag, .mode = mode,
                                  .path = strdup(path ?: "") });
    return 0;
}
static int h_fa_dup2(posix_spawn_file_actions_t *a, int newfd, int target) {
    uint64_t hit = atomic_fetch_add_explicit(&g_faDup2HookHits, 1, memory_order_relaxed) + 1;
    if (hit <= 24) EBLOG(@"hit spawn_file_actions_adddup2 count=%llu actions=%p from=%d to=%d",
                         (unsigned long long)hit, a, newfd, target);
    faShadowAppend(a, (EBAction){ .type = 2, .fd = target, .newfd = newfd });
    return 0;
}
static int h_fa_close(posix_spawn_file_actions_t *a, int fd) {
    faShadowAppend(a, (EBAction){ .type = 3, .fd = fd });
    return 0;
}
static int h_fa_chdir(posix_spawn_file_actions_t *a, const char *path) {
    faShadowAppend(a, (EBAction){ .type = 5, .path = strdup(path ?: "") });
    return 0;
}

typedef int (*EBToolMainFn)(int, char **, char **);

// Names the bundled busybox build actually implements. Anything else must not
// be forwarded to it: busybox answers an unknown applet with exit 127, which
// aborts a login shell's startup before it can print a prompt.
static BOOL ebBusyboxHasApplet(const char *name);

// Optional helpers a login shell probes during startup. Absence of one must
// not stop the shell, so they report a missing-command status (127) instead of
// reaching the sandboxed spawn. Every other path keeps the honest failure.
static BOOL ebIsOptionalShellUtility(const char *path) {
    static const char *names[] = {
        "dircolors", "tput", "clear", "reset", "tset", "stty", "less", NULL
    };
    if (!path) return NO;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (!base[0]) return NO;
    for (int i = 0; names[i]; i++)
        if (!strcmp(names[i], base)) return YES;
    return NO;
}

static BOOL ebBusyboxHasApplet(const char *name) {
    static const char *applets[] = {
        "tr", "cat", "grep", "head", "tail", "wc", "sort", "uniq", "cut",
        "seq", "sed", "tee", "find", "xargs", "basename", "dirname",
        "expr", "cmp", "diff", "du", "od", "ps", "pwd", "readlink",
        "mktemp", "hostname", "which", "tar", "gzip", "md5_sha1_sum",
        "ls", "true", "false", "echo", "uname", "id", "whoami", "env", NULL
    };
    if (!name || !name[0]) return NO;
    for (int i = 0; applets[i]; i++)
        if (!strcmp(applets[i], name)) return YES;
    return NO;
}

// NewTerm launches login with platform-specific flags that are not shell-script paths.
// minish's normal argv parser treats argv[1] as a script, exits 127, and NewTerm reports
// that the terminal shell quit. Normalize login/zsh invocations to an interactive argv.
// Opt-in terminal input probe (KAGURA_NEWTERM_PROBE=1): a few seconds after the
// interactive shell starts, type one harmless command into the fake PTY. The
// command creates a marker file, which proves the terminal accepts input and
// runs commands. The probe never runs on a normal launch.
static void ebScheduleNewTermProbe(void) {
    if (!KGEnvCompat("KAGURA_NEWTERM_PROBE")) return;
    static _Atomic int armed;
    if (atomic_exchange(&armed, 1)) return;
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"kagura-newterm-probe-%d.txt", getpid()]];
    [NSFileManager.defaultManager removeItemAtPath:path error:nil];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
        int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
        // Which inode does each end of the socketpair refer to, and which inode
        // does the shell's own fd 0 point at? A mismatch explains input that is
        // written to one end and never seen by the other.
        struct stat stM, stS, st0;
        int mOK = master >= 0 && fstat(master, &stM) == 0;
        int sOK = slave >= 0 && fstat(slave, &stS) == 0;
        int zOK = fstat(0, &st0) == 0;
        EBLOG(@"newterm probe: master fd=%d ino=%llu | slave fd=%d ino=%llu | stdin ino=%llu",
              master, mOK ? (unsigned long long)stM.st_ino : 0ULL,
              slave, sOK ? (unsigned long long)stS.st_ino : 0ULL,
              zOK ? (unsigned long long)st0.st_ino : 0ULL);
        // Opt-in: the shell never reached read(0) in the last runs, so record
        // where its thread is before typing anything.
        EBLOG(@"newterm probe: dumping shell threads before input");
        ebDumpThreadsPC();
        // bash_input.fd / shell_tty show which descriptor the shell treats as
        // its terminal. They must match the PTY slave the launcher duplicated.
        if (g_bashUnwindBase) {
            int *bashInput = (int *)(g_bashUnwindBase + 0xa70d8);
            int *shellTty = (int *)(g_bashUnwindBase + 0xa4364);
            int *interactiveShell = (int *)(g_bashUnwindBase + 0xa7c08);
        int *forcedInteractive = (int *)(g_bashUnwindBase + 0xa6e60);
        int *shellInitialized = (int *)(g_bashUnwindBase + 0xa7bc8);
        int *readlineInit = (int *)(g_bashUnwindBase + 0xa78c4);
        EBLOG(@"newterm probe: bash_input.type=%d fd=%d shell_tty=%d slave=%d master=%d",
                  bashInput[0], bashInput[1], *shellTty,
                  atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed), master);
        EBLOG(@"newterm probe: interactive_shell=%d forced=%d shell_init=%d readline_init=%d",
                  *interactiveShell, *forcedInteractive, *shellInitialized, *readlineInit);
        }
        if (master < 0) {
            EBLOG(@"newterm probe: no pty master");
            return;
        }
        // The shell reads the slave endpoint. Anything written to the master is
        // delivered to that peer, so write there and let the shell's own read
        // report it; a master-side peek would race the shell for the same byte.
        NSString *command = [NSString stringWithFormat:
            @"printf KAGURA_NEWTERM_OK > '%@'; echo probe-done\n", path];
        ssize_t written = write(master, command.UTF8String, strlen(command.UTF8String));
        char wbuf[16];
        snprintf(wbuf, sizeof(wbuf), "write=%zd", written);
        EBLOG(@"newterm probe input=%s path=%@", wbuf, path);
        // A socketpair peer pair shares one (dev,ino) on both ends. Print them
        // again after the write so a reused/mismatched endpoint is visible.
        struct stat a, b;
        EBLOG(@"newterm probe pairs: master=%d(ino=%llu) slave=%d(ino=%llu)",
              master, fstat(master, &a) == 0 ? (unsigned long long)a.st_ino : 0ULL,
              atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed),
              (atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed) >= 0 &&
               fstat(atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed), &b) == 0)
                  ? (unsigned long long)b.st_ino : 0ULL);
    });
}

static int ebLoginShellEntry(int argc, char **argv, char **envp) {
    EBLOG(@"login shell normalized argc=%d argv1=%s", argc,
          (argc > 1 && argv && argv[1]) ? argv[1] : "(none)");
    if (!g_loginShellTarget) return 127;
    ebScheduleNewTermProbe();
    // bash resolves its terminal once at startup. Point that descriptor at the
    // pinned slave endpoint so the bytes NewTerm writes to the master are read
    // from the same socketpair, instead of a low number the spawn has recycled.
    {
        int slaveKeep = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
        if (slaveKeep >= 0) {
            // bash may keep its terminal descriptor at 0 while the readline input
            // chain holds the number the spawn reused (observed 6 and 7, which no
            // longer refer to the socketpair). Rebind every plausible slot the
            // shell might read from to the pinned slave so the terminal has one
            // input queue regardless of which number bash kept.
            // Only the stdio slots belong to the terminal. Rewriting every low
            // number would clobber pipes the shell holds for command substitution.
            for (int fd = 0; fd <= 2; fd++)
                dup2(slaveKeep, fd);
            // bash resolves its terminal once and keeps that number in its input
            // chain. The spawn's dup2 source (originally 6) is reused by other
            // files as soon as the spawn returns, so bash can end up reading an
            // unrelated descriptor. Ask bash which number it kept and re-point
            // exactly that slot instead of guessing.
            if (g_bashUnwindBase) {
                int *bashInputFd = (int *)(g_bashUnwindBase + 0xa70d8 + 0x10);
                int *shellTty = (int *)(g_bashUnwindBase + 0xa4364);
                int before = *bashInputFd;
                int ttyBefore = *shellTty;
                if (before >= 0 && before < 64 && before != slaveKeep) {
                    dup2(slaveKeep, before);
                    EBLOG(@"bash_input.fd %d repointed to slave %d", before, slaveKeep);
                }
                if (ttyBefore >= 0 && ttyBefore < 64 && ttyBefore != slaveKeep) {
                    dup2(slaveKeep, ttyBefore);
                    EBLOG(@"shell_tty %d repointed to slave %d", ttyBefore, slaveKeep);
                }
                EBLOG(@"bash input slots: bash_input.fd=%d shell_tty=%d slave=%d",
                      before, ttyBefore, slaveKeep);
            }
            // bash's input chain can keep reading from the number its spawn dup2
            // source had (6/7 here) even though bash_input.fd says 0. Those slots
            // now point at unrelated files, so bind them to the terminal as well;
            // anything above 8 is a real pipe the shell needs untouched.
            for (int fd = 3; fd <= 16; fd++) {
                int other = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
                if (fd == slaveKeep || fd == other) continue;
                dup2(slaveKeep, fd);
            }
            int pin = dup2(slaveKeep, 0);
            EBLOG(@"login shell stdin -> pinned slave fd=%d (dup2=%d errno=%d)",
                  slaveKeep, pin, errno);
        }
    }
    // Interactive mode is selected explicitly: this process's stdin is a
    // socketpair, not a tty, so isatty()-driven detection would keep bash
    // non-interactive. KAGURA_NEWTERM_NO_FORCE_I=1 restores the plain login
    // invocation so both variants can be compared under identical conditions.
    // Host-side switch. getenv is itself rebound to h_getenv (guest envp) while a
    // guest runs, so use the saved original to read the host environment.
    const char *noForce = NULL;
    {
        extern char **environ;
        const char *want = "KAGURA_NEWTERM_NO_FORCE_I=";
        size_t wl = strlen(want);
        for (char **e = environ; e && *e; e++)
            if (!strncmp(*e, want, wl)) { noForce = *e + wl; break; }
    }
    BOOL forceInteractive = (noForce == NULL || noForce[0] == 0);
    EBLOG(@"login shell mode resolve: KAGURA_NEWTERM_NO_FORCE_I=%s -> force=%d",
          noForce ?: "(unset)", (int)forceInteractive);
    char *interactiveArgv[] = { (char *)"bash", (char *)"-i", NULL };
    char *loginArgv[] = { (char *)"-sh", NULL };
    char **shellArgv = forceInteractive ? interactiveArgv : loginArgv;
    int shellArgc = forceInteractive ? 3 : 1;
    {
        char joined[128] = "";
        for (int i = 0; shellArgv[i] && i < 4; i++) {
            if (i) strlcat(joined, " ", sizeof(joined));
            strlcat(joined, shellArgv[i], sizeof(joined));
        }
        EBLOG(@"login shell mode=%s argv=[%s]", forceInteractive ? "-i" : "login", joined);
    }
    clearerr(stdin); clearerr(stdout); clearerr(stderr);
    if (!KGEnvCompat("KAGURA_NEWTERM_PROBE"))
        return ((EBToolMainFn)g_loginShellTarget)(shellArgc, shellArgv, envp);
    // Opt-in diagnostic: an interactive shell that returns before the terminal
    // closes means bash exited on its own (EOF, startup failure). Record the
    // exit status so "no prompt" can be attributed rather than guessed.
    int status = ((EBToolMainFn)g_loginShellTarget)(shellArgc, shellArgv, envp);
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    EBLOG(@"login shell returned status=%d pty_master=%d", status, master);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"kagura-newterm-shell-%d.txt", getpid()]];
    [[NSString stringWithFormat:@"status=%d pty=%d\n", status, master]
        writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return status;
}

static int ebZshShellEntry(int argc, char **argv, char **envp) {
    EBLOG(@"zsh shell normalized argc=%d argv1=%s", argc,
          (argc > 1 && argv && argv[1]) ? argv[1] : "(none)");
    if (!g_zshShellTarget) return 127;
    char *shellArgv[] = { (char *)"-sh", NULL };
    clearerr(stdin); clearerr(stdout); clearerr(stderr);
    return ((EBToolMainFn)g_zshShellTarget)(1, shellArgv, envp);
}

// ------------------------------------------------------------------------------------------
// Install
// ------------------------------------------------------------------------------------------

// Load the bundled tool framework. Declared here so onceInit can call it (implementation
// is after the hooks section).
static void KGExecBridgeLoadBundledTools(void);

static void onceInit(void) {
    // Cross-image guard: the bridge is also compiled into KGTools (and its epoch copies).
    // When an epoch copy re-runs its own onceInit, the litehook hooks (which live in the
    // FIRST copy) are already armed, and re-arming would swap hooks to a copy whose
    // symbols may not be safe to strip-rebind twice. Registration tables belong to the
    // first copy only. The env marker is shared process-wide, so any later copy sees it.
    if (getenv("KG_EB_INIT_DONE")) {
        EBLOG(@"bridge init skipped (second copy; first copy owns hooks)");
        return;
    }
    g_procs = [NSMutableArray array];
    g_registered = [NSMutableDictionary dictionary];
    g_isolated = [NSMutableDictionary dictionary];
    g_faShadow = [NSMutableDictionary dictionary];
    g_virtualProcSources = [NSMutableDictionary dictionary];
    pthread_key_create(&g_tlsProc, NULL);
    // Rebind THE SPAWN FAMILY on the current process image set in case a previous bridge
    // copy already registered (covers hosts whose hooks got un-armed by epoch copies).

    o_posix_spawn  = (void *)dlsym(RTLD_DEFAULT, "posix_spawn");
    o_posix_spawnp = (void *)dlsym(RTLD_DEFAULT, "posix_spawnp");
    o_openpty      = (void *)dlsym(RTLD_DEFAULT, "openpty");
    o_close        = (void *)dlsym(RTLD_DEFAULT, "close");
    o_isatty       = (void *)dlsym(RTLD_DEFAULT, "isatty");
    o_ioctl        = (void *)dlsym(RTLD_DEFAULT, "ioctl");
    o_read         = (void *)dlsym(RTLD_DEFAULT, "read");
    o_write        = (void *)dlsym(RTLD_DEFAULT, "write");
    o_read_nocancel  = (void *)dlsym(RTLD_DEFAULT, "__read_nocancel");
    o_write_nocancel = (void *)dlsym(RTLD_DEFAULT, "__write_nocancel");
    o_dispatch_source_create = (void *)dlsym(RTLD_DEFAULT, "dispatch_source_create");
    o_waitpid      = (void *)dlsym(RTLD_DEFAULT, "waitpid");
    o_wait         = (void *)dlsym(RTLD_DEFAULT, "wait");
    o_kill         = (void *)dlsym(RTLD_DEFAULT, "kill");
    o_exit         = (void *)dlsym(RTLD_DEFAULT, "exit");
    o__exit        = (void *)dlsym(RTLD_DEFAULT, "_exit");
    o_abort        = (void *)dlsym(RTLD_DEFAULT, "abort");
    o_getenv       = (char *(*)(const char *))dlsym(RTLD_DEFAULT, "getenv");
    o_execve       = (void *)dlsym(RTLD_DEFAULT, "execve");
    o_execvp       = (void *)dlsym(RTLD_DEFAULT, "execvp");
    o_fork         = (void *)dlsym(RTLD_DEFAULT, "fork");
    o_vfork        = (void *)dlsym(RTLD_DEFAULT, "vfork");
    o_dup2         = (void *)dlsym(RTLD_DEFAULT, "dup2");
    o_fcntl        = (void *)dlsym(RTLD_DEFAULT, "fcntl");

    void *faOpen  = (void *)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addopen");
    void *faDup2  = (void *)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_adddup2");
    void *faClose = (void *)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addclose");
    void *faChdir = (void *)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addchdir_np");
    g_originalFaDup2 = faDup2;

    EBLOG(@"spawn symbols: posix_spawn=%p posix_spawnp=%p openpty=%p close=%p addchdir_np=%p",
          o_posix_spawn, o_posix_spawnp, o_openpty, o_close, faChdir);
    EBLOG(@"io symbols: read=%p write=%p read_nocancel=%p write_nocancel=%p",
          o_read, o_write, o_read_nocancel, o_write_nocancel);

    litehook_rebind_symbol(NULL, (void *)posix_spawn, (void *)h_posix_spawn, NULL);
    if (o_posix_spawnp && (void *)o_posix_spawnp != (void *)posix_spawn)
        litehook_rebind_symbol(NULL, (void *)o_posix_spawnp, (void *)h_posix_spawnp, NULL);
    if (o_openpty) litehook_rebind_symbol(NULL, (void *)o_openpty, (void *)h_openpty, NULL);
    if (o_close) litehook_rebind_symbol(NULL, (void *)o_close, (void *)h_close, NULL);
    if (o_isatty) litehook_rebind_symbol(NULL, (void *)o_isatty, (void *)h_isatty, NULL);
    if (o_ioctl) litehook_rebind_symbol(NULL, (void *)o_ioctl, (void *)h_ioctl, NULL);
    if (o_read)  litehook_rebind_symbol(NULL, (void *)o_read,  (void *)h_read,  NULL);
    if (o_write) litehook_rebind_symbol(NULL, (void *)o_write, (void *)h_write, NULL);
    if (o_read_nocancel && o_read_nocancel != o_read)
        litehook_rebind_symbol(NULL, (void *)o_read_nocancel, (void *)h_read, NULL);
    if (o_write_nocancel && o_write_nocancel != o_write)
        litehook_rebind_symbol(NULL, (void *)o_write_nocancel, (void *)h_write, NULL);
    litehook_rebind_symbol(NULL, (void *)waitpid, (void *)h_waitpid, NULL);
    if (o_kill) litehook_rebind_symbol(NULL, (void *)o_kill, (void *)h_kill, NULL);
    if (o_dispatch_source_create)
        litehook_rebind_symbol(NULL, (void *)o_dispatch_source_create,
                               (void *)h_dispatch_source_create, NULL);
    if (o_wait) litehook_rebind_symbol(NULL, (void *)o_wait, (void *)h_wait, NULL);
    litehook_rebind_symbol(NULL, (void *)exit, (void *)h_exit, NULL);
    litehook_rebind_symbol(NULL, (void *)_exit, (void *)h__exit, NULL);
    litehook_rebind_symbol(NULL, (void *)abort, (void *)h_abort, NULL);
    litehook_rebind_symbol(NULL, (void *)getenv, (void *)h_getenv, NULL);
    litehook_rebind_symbol(NULL, (void *)execve, (void *)h_execve, NULL);
    litehook_rebind_symbol(NULL, (void *)execvp, (void *)h_execvp, NULL);
    litehook_rebind_symbol(NULL, (void *)execv, (void *)h_execv, NULL);
    if (o_fork)  litehook_rebind_symbol(NULL, (void *)o_fork, (void *)h_fork, NULL);
    if (o_vfork) litehook_rebind_symbol(NULL, (void *)o_vfork, (void *)h_fork, NULL);
    if (o_dup2)  litehook_rebind_symbol(NULL, (void *)o_dup2, (void *)h_dup2, NULL);
    if (o_fcntl) litehook_rebind_symbol(NULL, (void *)o_fcntl, (void *)h_fcntl, NULL);
    if (faOpen)  litehook_rebind_symbol(NULL, faOpen,  (void *)h_fa_open,  NULL);
    if (faDup2)  litehook_rebind_symbol(NULL, faDup2,  (void *)h_fa_dup2,  NULL);
    if (faClose) litehook_rebind_symbol(NULL, faClose, (void *)h_fa_close, NULL);
    if (faChdir) {
        litehook_rebind_symbol(NULL, faChdir, (void *)h_fa_chdir, NULL);
    } else {
        EBLOG(@"posix_spawn_file_actions_addchdir_np NOT PRESENT on this OS");
    }

    // Post-load: rebind spawn family on the GUEST image too. NewTerm's Process() calls the
    // parent before our shim has a chance to see it; the earlier KGExecBridgeStart only
    // rebinds images loaded up to that point. (Called after invokeAppMain / guest bundle
    // dlopen completes.)
    if (KGRGetenv("KAGURA_SPAWN_PROBE")) {
        typedef int (*SP_t)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const[], char *const[]);
        extern void *KGSym(const char *name);
        SP_t ps = (SP_t)KGSym("posix_spawn");
        if (ps) {
            litehook_rebind_symbol(NULL, (void *)ps, (void *)h_posix_spawn, NULL);
        }
    }
    KGExecBridgeLoadBundledTools();
    setenv("KG_EB_INIT_DONE", "1", 1);
    {
        char marker[96];
        snprintf(marker, sizeof(marker), "SESSION MARKER pid=%d (early=1)", getpid());
        EBLOG(@"%@", @(marker));
    }
    EBLOG(@"exec bridge installed (spawn/waitpid/wait/exit/_exit/abort/getenv/execve/execvp/fa)");
}

void KGExecBridgeStart(void) { pthread_once(&g_once, onceInit); }

// Diagnostic + fix: after a guest image is loaded, explicitly rebind the spawn family
// inside THAT image and report how many of its GOT entries actually referenced
// posix_spawn. The global add-image callback should already have covered this, but the
// NewTerm shell spawn was never observed hitting the hook — this both repairs and
// measures it. Pass any code address belonging to the guest (e.g. its delegate class).
static long ebCountPtrInImage(const struct mach_header_64 *mh, const void *target,
                              uint32_t *sectionCount, uint64_t *slotCount) {
    if (!mh || mh->magic != MH_MAGIC_64) return -1;
    target = ptrauth_strip(target, ptrauth_key_function_pointer);
    long hits = 0;
    uint32_t seenSections = 0;
    uint64_t seenSlots = 0;
    const struct load_command *lc = (const struct load_command *)((uintptr_t)mh + sizeof(*mh));
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sec = (const struct section_64 *)((uintptr_t)seg + sizeof(*seg));
        for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
            uint32_t type = sec->flags & SECTION_TYPE;
            char segname[sizeof(sec->segname) + 1] = {0};
            char sectname[sizeof(sec->sectname) + 1] = {0};
            strlcpy(segname, sec->segname, sizeof(segname));
            strlcpy(sectname, sec->sectname, sizeof(sectname));
            bool pointerSection = type == S_NON_LAZY_SYMBOL_POINTERS || type == S_LAZY_SYMBOL_POINTERS ||
                                  !strcmp(sectname, "__got") || !strcmp(sectname, "__auth_got") ||
                                  !strcmp(sectname, "__la_symbol_ptr") || !strcmp(sectname, "__nl_symbol_ptr");
            if (!pointerSection) continue;
            unsigned long actualSize = 0;
            const void **slots = (const void **)getsectiondata(mh, segname, sectname, &actualSize);
            seenSections++;
            if (!slots) continue;
            uint64_t nslots = actualSize / sizeof(void *);
            seenSlots += nslots;
            bool auth = !strcmp(sectname, "__auth_got");
            for (uint64_t n = 0; n < nslots; n++) {
                void *value = (void *)slots[n];
                if (auth) value = ptrauth_auth_function(value, ptrauth_key_function_pointer, &slots[n]);
                value = ptrauth_strip(value, ptrauth_key_function_pointer);
                if (value == target) hits++;
            }
        }
    }
    if (sectionCount) *sectionCount = seenSections;
    if (slotCount) *slotCount = seenSlots;
    return hits;
}

// Shared-cache GOT slots can carry an authentication/discriminator encoding that defeats
// litehook's pointer-identity match (observed for dispatch_source_create inside
// libswiftDispatch.dylib: dlsym's address and the slot's stripped value disagree). Resolve
// the slot by the symbol dyld actually bound to it, using the slot's own dladdr name.
extern kern_return_t litehook_unprotect(vm_address_t addr, vm_size_t size);
static long ebRebindByNameInImage(const struct mach_header_64 *mh, const char *nameSuffix,
                                  void *replacement, BOOL exact) {
    if (!mh || mh->magic != MH_MAGIC_64) return -1;
    long patched = 0;
    const struct load_command *lc = (const struct load_command *)((uintptr_t)mh + sizeof(*mh));
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sec = (const struct section_64 *)((uintptr_t)seg + sizeof(*seg));
        for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
            uint32_t type = sec->flags & SECTION_TYPE;
            char segname[sizeof(sec->segname) + 1] = {0};
            char sectname[sizeof(sec->sectname) + 1] = {0};
            strlcpy(segname, sec->segname, sizeof(segname));
            strlcpy(sectname, sec->sectname, sizeof(sectname));
            bool pointerSection = type == S_NON_LAZY_SYMBOL_POINTERS || type == S_LAZY_SYMBOL_POINTERS ||
                                  !strcmp(sectname, "__got") || !strcmp(sectname, "__auth_got") ||
                                  !strcmp(sectname, "__la_symbol_ptr") || !strcmp(sectname, "__nl_symbol_ptr");
            if (!pointerSection) continue;
            unsigned long actualSize = 0;
            void **slots = (void **)getsectiondata(mh, segname, sectname, &actualSize);
            if (!slots) continue;
            bool auth = !strcmp(sectname, "__auth_got");
            for (uint64_t n = 0; n < actualSize / sizeof(void *); n++) {
                void *raw = slots[n];
                if (!raw) continue;
                void *value = raw;
                if (auth)
                    value = ptrauth_strip(ptrauth_auth_function(raw, ptrauth_key_function_pointer, &slots[n]),
                                          ptrauth_key_function_pointer);
                value = ptrauth_strip(value, ptrauth_key_function_pointer);
                Dl_info di = {0};
                if (dladdr(value, &di) == 0 || !di.dli_sname) continue;
                if (exact ? strcmp(di.dli_sname, nameSuffix) != 0
                          : strstr(di.dli_sname, nameSuffix) == NULL) continue;
                if (litehook_unprotect((vm_address_t)&slots[n], sizeof(void *)) != KERN_SUCCESS) continue;
                if (auth)
                    slots[n] = ptrauth_auth_and_resign(replacement, ptrauth_key_function_pointer, 0,
                                                       ptrauth_key_process_independent_code, &slots[n]);
                else
                    slots[n] = ptrauth_strip(replacement, ptrauth_key_function_pointer);
                patched++;
            }
        }
    }
    return patched;
}

// Diagnostic: locate every GOT slot in the process that references `target`, under all
// plausible pointer encodings (auth fp / auth asia / raw). Tells us which image actually
// calls a shared-cache function when pointer-identity matching comes up empty.
static void ebFindRefs(void *target, const char *label) {
    void *st = ptrauth_strip(target, ptrauth_key_function_pointer);
    uint32_t nimg = _dyld_image_count();
    int found = 0;
    for (uint32_t i = 0; i < nimg; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        const struct load_command *lc = (const struct load_command *)((uintptr_t)mh + sizeof(*mh));
        for (uint32_t q = 0; q < mh->ncmds; q++, lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize)) {
            if (lc->cmd != LC_SEGMENT_64) continue;
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            const struct section_64 *sc = (const struct section_64 *)((uintptr_t)sg + sizeof(*sg));
            for (uint32_t t = 0; t < sg->nsects; t++, sc++) {
                uint32_t ty = sc->flags & SECTION_TYPE;
                char sn[17] = {0};
                strlcpy(sn, sc->sectname, sizeof(sn));
                bool ps = ty == S_NON_LAZY_SYMBOL_POINTERS || ty == S_LAZY_SYMBOL_POINTERS ||
                          !strcmp(sn, "__got") || !strcmp(sn, "__auth_got") ||
                          !strcmp(sn, "__la_symbol_ptr") || !strcmp(sn, "__nl_symbol_ptr");
                if (!ps) continue;
                unsigned long sz = 0;
                void **sl = (void **)getsectiondata(mh, sc->segname, sn, &sz);
                if (!sl) continue;
                for (uint64_t n = 0; n < sz / sizeof(void *); n++) {
                    void *rv = sl[n];
                    if (!rv) continue;
                    void *a = ptrauth_strip(ptrauth_auth_function(rv, ptrauth_key_function_pointer, &sl[n]), ptrauth_key_function_pointer);
                    void *b = ptrauth_strip(ptrauth_auth_function(rv, ptrauth_key_asia, &sl[n]), ptrauth_key_asia);
                    void *c = ptrauth_strip(rv, ptrauth_key_function_pointer);
                    if (a == st || b == st || c == st) {
                        EBLOG(@"%s ref image[%u]=%s %s,%s idx=%llu", label, i,
                              _dyld_get_image_name(i), sc->segname, sn, (unsigned long long)n);
                        found++;
                        if (found > 8) return;
                    }
                }
            }
        }
    }
    if (!found) EBLOG(@"%s ref: NOT FOUND", label);
}

// ------------------------------------------------------------------------------------------
// Diagnostics: catch the death of an in-process guest when neither exit/_exit/abort fires
// (a signal from a system image, or a clean exit taken through an unhooked path).
// ------------------------------------------------------------------------------------------

static int g_diagFd = -1;

static void sbhDiagSignal(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    char buf[192];
    int n = snprintf(buf, sizeof(buf), "\n*** KAGURA SIGNAL %d addr=%p ***\n",
                     sig, info ? info->si_addr : NULL);
    if (g_diagFd >= 0) { ssize_t i1 = write(g_diagFd, buf, (size_t)n); (void)i1; }
    void *bt[64];
    int f = backtrace(bt, 64);
    if (g_diagFd >= 0) backtrace_symbols_fd(bt, f, g_diagFd);
    signal(sig, SIG_DFL);
    raise(sig);
}

static void sbhDiagAtExit(void) {
    if (g_diagFd >= 0) {
        const char *m = "\n*** KAGURA ATEXIT ***\n";
        ssize_t i1 = write(g_diagFd, m, strlen(m));
        (void)i1;
    }
}

void KGExecBridgeInstallCrashHandlers(void) {
    if (g_diagFd >= 0) return;
    const char *root = KGBindfsRoot();
    char p[1024];
    if (root && root[0]) snprintf(p, sizeof(p), "%s/diag.txt", root);
    else snprintf(p, sizeof(p), "/tmp/sbhost_diag.txt");
    char mp[1400];
    const char *q = KGBindfsMapPath(p, mp, sizeof(mp), 1);
    g_diagFd = open(q, O_WRONLY | O_CREAT | O_APPEND, 0666);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sbhDiagSignal;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);
    sigaction(SIGSYS, &sa, NULL);
    atexit(sbhDiagAtExit);
    EBLOG(@"crash handlers installed fd=%d path=%s", g_diagFd, q);

    // Heartbeat: if the app vanishes with no signal and no atexit, the last beat tells us
    // whether it was a memory kill (rss climbing), a CPU/hang kill (many beats), or an
    // external SIGKILL right after a specific action.
    if (KGRGetenv("KAGURA_HEARTBEAT")) {
        static int started = 0;
        if (!started) {
            started = 1;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                for (int i = 0;; i++) {
                    struct mach_task_basic_info info;
                    mach_msg_type_number_t cnt = MACH_TASK_BASIC_INFO_COUNT;
                    uint64_t rssMB = 0, virtMB = 0;
                    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                                  (task_info_t)&info, &cnt) == KERN_SUCCESS) {
                        rssMB = info.resident_size >> 20;
                        virtMB = info.virtual_size >> 20;
                    }
                    EBLOG(@"hb t=%d rss=%lluMB virt=%lluMB", i,
                          (unsigned long long)rssMB, (unsigned long long)virtMB);
                    if (i >= 1 && i <= 6) {
                        extern void KGBindfsRebindCNow(void);
                        KGBindfsRebindCNow();
                    }
                    sleep(1);
                }
            });
        }
    }
}

// Re-apply the process-control hooks to EVERY already-loaded image. Images dlopen'd after
// the initial global rebind (Sileo and its Swift/system dependencies) never received them
// because iOS does not reliably deliver the dyld add-image callback.
static void ebRebindAllImages(const void *replacee, const void *replacement) {
    Dl_info ri = {0};
    if (!replacee || !replacement || dladdr(replacement, &ri) == 0) return;
    uint32_t nimg = _dyld_image_count();
    for (uint32_t i = 0; i < nimg; i++) {
        const mach_header_u *mh = (const mach_header_u *)_dyld_get_image_header(i);
        if (!mh) continue;
        if ((const void *)mh == ri.dli_fbase) continue;     // never hook our own host image
        litehook_rebind_symbol(mh, (void *)replacee, (void *)replacement, NULL);
    }
}

void KGExecBridgeRebindAllNow(void) {
    KGExecBridgeStart();
    ebRebindAllImages((void *)exit, (void *)h_exit);
    ebRebindAllImages((void *)_exit, (void *)h__exit);
    ebRebindAllImages((void *)abort, (void *)h_abort);
    ebRebindAllImages((void *)posix_spawn, (void *)h_posix_spawn);
    ebRebindAllImages((void *)waitpid, (void *)h_waitpid);
    ebRebindAllImages((void *)kill, (void *)h_kill);
    if (o_vfork) ebRebindAllImages((void *)o_vfork, (void *)h_fork);
    EBLOG(@"rebind-all-now done images=%u", (unsigned)_dyld_image_count());
}

void *KGExecBridgeDebugHook(const char *name) {
    if (!name) return NULL;
    if (!strcmp(name, "fork")) return (void *)h_fork;
    if (!strcmp(name, "vfork")) return (void *)h_fork;
    if (!strcmp(name, "ie_execv")) return (void *)h_ie_execv;
    if (!strcmp(name, "ie_execvp")) return (void *)h_ie_execvp;
    if (!strcmp(name, "execve")) return (void *)h_execve;
    if (!strcmp(name, "dup2")) return (void *)h_dup2;
    return NULL;
}

void KGExecBridgeRebindGuestImage(void *anyAddrInGuest) {
    KGExecBridgeStart();
    Dl_info di = {};
    if (!anyAddrInGuest || dladdr(anyAddrInGuest, &di) == 0 || !di.dli_fname) {
        EBLOG(@"guest rebind: no image for addr %p", anyAddrInGuest);
        return;
    }
    const char *bn = strrchr(di.dli_fname, '/'); bn = bn ? bn + 1 : di.dli_fname;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)di.dli_fbase;
    // Limit this ownership rule to apt's C++ image, not arbitrary guest apps or
    // the system allocator. Once the child execs, its actual tool runs in its own
    // runner and g_child is inactive, so ordinary deallocation is unchanged.
    if (!strcmp(bn, "libapt-pkg.6.0.dylib")) {
        if (!o_aptDelete) o_aptDelete = (void (*)(void *))dlsym(RTLD_DEFAULT, "_ZdlPv");
        if (o_aptDelete)
            litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_aptDelete,
                                   (void *)h_aptDelete, NULL);
    }
    // NOTE: bash's own `free` is deliberately NOT rebound. An earlier attempt
    // hooked it to protect the parent's job strings from the inline fork child,
    // but bash also frees parser/unwind state through the same slot, and the
    // skipped frees corrupted the heap (malloc abort in discard_unwind_frame).
    uint32_t postSections = 0;
    uint64_t postSlots = 0;
    long forkPre = o_fork ? ebCountPtrInImage(mh, (void *)o_fork, NULL, NULL) : -1;
    long dup2Pre = o_dup2 ? ebCountPtrInImage(mh, (void *)o_dup2, NULL, NULL) : -1;
    long pre = ebCountPtrInImage(mh, (void *)posix_spawn, NULL, NULL);
    long preHook = ebCountPtrInImage(mh, (void *)h_posix_spawn, NULL, NULL);
    long faOriginalBefore = g_originalFaDup2
        ? ebCountPtrInImage(mh, g_originalFaDup2, NULL, NULL) : -1;
    long faHookBefore = ebCountPtrInImage(mh, (void *)h_fa_dup2, NULL, NULL);
    long openptyOriginalBefore = o_openpty
        ? ebCountPtrInImage(mh, (void *)o_openpty, NULL, NULL) : -1;
    long openptyHookBefore = ebCountPtrInImage(mh, (void *)h_openpty, NULL, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)posix_spawn, (void *)h_posix_spawn, NULL);
    if (o_posix_spawnp && (void *)o_posix_spawnp != (void *)posix_spawn)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_posix_spawnp, (void *)h_posix_spawnp, NULL);
    if (g_originalFaDup2)
        litehook_rebind_symbol((const mach_header_u *)mh, g_originalFaDup2, (void *)h_fa_dup2, NULL);
    if (o_openpty)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_openpty, (void *)h_openpty, NULL);
    if (o_isatty)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_isatty, (void *)h_isatty, NULL);
    if (o_ioctl)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_ioctl, (void *)h_ioctl, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)waitpid, (void *)h_waitpid, NULL);
    if (o_kill) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_kill, (void *)h_kill, NULL);
    if (o_read)  litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_read,  (void *)h_read,  NULL);
    {
        long hooked = ebCountPtrInImage(mh, (void *)h_read, NULL, NULL);
        long original = o_read ? ebCountPtrInImage(mh, (void *)o_read, NULL, NULL) : -1;
        EBLOG(@"guest read rebind hooked=%ld original=%ld", hooked, original);
    }
    if (o_write) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_write, (void *)h_write, NULL);
    if (o_read_nocancel && o_read_nocancel != o_read)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_read_nocancel, (void *)h_read, NULL);
    if (o_write_nocancel && o_write_nocancel != o_write)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_write_nocancel, (void *)h_write, NULL);
    if (o_dispatch_source_create)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_dispatch_source_create,
                               (void *)h_dispatch_source_create, NULL);
    // Legacy app-delegate guests (Sileo) are dlopen'd after KGExecBridgeStart, and the
    // dyld add-image callback does not reliably patch dlopen'd images on this OS. Re-apply
    // the process-control hooks here so exit/abort do not take the host down and wait/getenv
    // see the virtual process. h_dispatch_source_create above is the one that matters for
    // Sileo: it waits on a DISPATCH_SOURCE_TYPE_PROC semaphore for its dpkg child.
    {
        // Only the host executable defines this (the appex links this bridge
        // without main.m), so look it up at runtime.
        static void (*rebindImage)(void *);
        static int lookedUp = 0;
        if (!lookedUp) { lookedUp = 1; rebindImage = dlsym(RTLD_DEFAULT, "KGBindfsRebindImageNow"); }
        if (rebindImage) rebindImage((void *)mh);
    }
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)exit, (void *)h_exit, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)_exit, (void *)h__exit, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)abort, (void *)h_abort, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)getenv, (void *)h_getenv, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)execve, (void *)h_execve, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)execvp, (void *)h_execvp, NULL);
    litehook_rebind_symbol((const mach_header_u *)mh, (void *)execv, (void *)h_execv, NULL);
    if (o_fork)  litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_fork, (void *)h_fork, NULL);
    if (o_vfork) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_vfork, (void *)h_fork, NULL);
    if (o_dup2)  litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_dup2, (void *)h_dup2, NULL);
    if (o_fcntl) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_fcntl, (void *)h_fcntl, NULL);
    {
        // libiosexec is what the bootstrap's apt imports for exec.
        void *iev = dlsym(RTLD_DEFAULT, "ie_execv");
        void *ievp = dlsym(RTLD_DEFAULT, "ie_execvp");
        void *ieve = dlsym(RTLD_DEFAULT, "ie_execve");
        if (iev)  litehook_rebind_symbol((const mach_header_u *)mh, iev, (void *)h_ie_execv, NULL);
        if (ievp) litehook_rebind_symbol((const mach_header_u *)mh, ievp, (void *)h_ie_execvp, NULL);
        if (ieve) litehook_rebind_symbol((const mach_header_u *)mh, ieve, (void *)h_ie_execve, NULL);
        EBLOG(@"guest rebind image=%s forkPre=%ld/%ld forkPost=%ld dup2Post=%ld ie_execv=%p ie_execve=%p",
              bn, forkPre, dup2Pre,
              ebCountPtrInImage(mh, (void *)h_fork, NULL, NULL),
              ebCountPtrInImage(mh, (void *)h_dup2, NULL, NULL), iev, ieve);
    }
    if (o_wait)  litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_wait,  (void *)h_wait,  NULL);
    if (o_close) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_close, (void *)h_close, NULL);

    // Dispatch's Swift overlay may issue the process-source request from a framework image,
    // not from the NewTerm executable. Verify/repair all already-loaded call sites now.
    // The guest's Swift runtime may pull the overlay in lazily, so make it resident first.
    if (o_dispatch_source_create) {
        void *sw = dlopen("/usr/lib/swift/libswiftDispatch.dylib", RTLD_NOW | RTLD_GLOBAL);
        EBLOG(@"dispatch-source: o=%p hook=%p swiftDispatch=%p images=%u",
              (void *)o_dispatch_source_create, (void *)h_dispatch_source_create,
              sw, (unsigned)_dyld_image_count());
        ebFindRefs((void *)o_dispatch_source_create, "dsc");
        uint32_t nimg = _dyld_image_count();
        for (uint32_t i = 0; i < nimg; i++) {
            const char *p = _dyld_get_image_name(i);
            if (!p) continue;
            if (!strstr(p, "Dispatch") && !strstr(p, "Sileo") && !strstr(p, "dispatch")) continue;
            const struct mach_header_64 *m = (const struct mach_header_64 *)_dyld_get_image_header(i);
            long r = ebCountPtrInImage(m, (void *)o_dispatch_source_create, NULL, NULL);
            long byName = ebRebindByNameInImage(m, "dispatch_source_create",
                                                (void *)h_dispatch_source_create, NO);
            long h = ebCountPtrInImage(m, (void *)h_dispatch_source_create, NULL, NULL);
            EBLOG(@"dispatch-source image[%u]=%s original=%ld by-name=%ld hook=%ld", i, p, r, byName, h);
            if (strstr(p, "libswiftDispatch") || strstr(p, "/libdispatch.dylib")) {
                const struct load_command *l2 = (const struct load_command *)((uintptr_t)m + sizeof(*m));
                for (uint32_t q = 0; q < m->ncmds; q++, l2 = (const struct load_command *)((uintptr_t)l2 + l2->cmdsize)) {
                    if (l2->cmd != LC_SEGMENT_64) continue;
                    const struct segment_command_64 *sg = (const struct segment_command_64 *)l2;
                    const struct section_64 *sc = (const struct section_64 *)((uintptr_t)sg + sizeof(*sg));
                    for (uint32_t t = 0; t < sg->nsects; t++, sc++) {
                        uint32_t ty = sc->flags & SECTION_TYPE;
                        char sn[17] = {0};
                        strlcpy(sn, sc->sectname, sizeof(sn));
                        bool ps = ty == S_NON_LAZY_SYMBOL_POINTERS || ty == S_LAZY_SYMBOL_POINTERS ||
                                  !strcmp(sn, "__got") || !strcmp(sn, "__auth_got") ||
                                  !strcmp(sn, "__la_symbol_ptr") || !strcmp(sn, "__nl_symbol_ptr");
                        if (!ps) continue;
                        unsigned long sz = 0;
                        void **sl = (void **)getsectiondata(m, sc->segname, sn, &sz);
                        EBLOG(@"  swd %s,%s type=%#x size=%lu ptr=%p", sc->segname, sn, ty, sz, sl);
                        if (sl && sz >= 3 * sizeof(void *))
                            EBLOG(@"    first3 = %p %p %p", sl[0], sl[1], sl[2]);
                        if (!sl) continue;
                        int shown = 0;
                        for (uint64_t z = 0; z < sz / sizeof(void *) && shown < 10; z++) {
                            void *rv = sl[z];
                            if (!rv) continue;
                            Dl_info d1 = {0}, d2 = {0}, d3 = {0};
                            void *v1 = ptrauth_strip(ptrauth_auth_function(rv, ptrauth_key_function_pointer, &sl[z]), ptrauth_key_function_pointer);
                            void *v2 = ptrauth_strip(ptrauth_auth_function(rv, ptrauth_key_asia, &sl[z]), ptrauth_key_asia);
                            void *v3 = ptrauth_strip(rv, ptrauth_key_function_pointer);
                            dladdr(v1, &d1); dladdr(v2, &d2); dladdr(v3, &d3);
                            EBLOG(@"    [%llu] raw=%p fp=%p(%s) asia=%p(%s) raw4=%p(%s)", z, rv, v1,
                                  d1.dli_sname ?: "-", v2, d2.dli_sname ?: "-", v3, d3.dli_sname ?: "-");
                            shown++;
                        }
                    }
                }
            }
        }
    }
    if (o_dispatch_source_create) {
        Dl_info hookInfo = {};
        const mach_header_u *hookHeader = NULL;
        if (dladdr((void *)h_dispatch_source_create, &hookInfo) && hookInfo.dli_fbase)
            hookHeader = (const mach_header_u *)hookInfo.dli_fbase;
        uint32_t images = _dyld_image_count();
        for (uint32_t i = 0; i < images; i++) {
            const mach_header_u *image = (const mach_header_u *)_dyld_get_image_header(i);
            if (!image || image == hookHeader) continue;
            long originalRefs = ebCountPtrInImage((const struct mach_header_64 *)image,
                                                  (void *)o_dispatch_source_create, NULL, NULL);
            litehook_rebind_symbol(image, (void *)o_dispatch_source_create,
                                   (void *)h_dispatch_source_create, NULL);
            long hookedRefs = ebCountPtrInImage((const struct mach_header_64 *)image,
                                                 (void *)h_dispatch_source_create, NULL, NULL);
            if (originalRefs > 0 || hookedRefs > 0) {
                const char *path = _dyld_get_image_name(i);
                const char *base = path ? strrchr(path, '/') : NULL;
                EBLOG(@"dispatch source rebind: image=%s original=%ld hook=%ld",
                      base ? base + 1 : (path ?: "?"), originalRefs, hookedRefs);
            }
        }
    }
    long post = ebCountPtrInImage(mh, (void *)h_posix_spawn, &postSections, &postSlots);
    long faHookAfter = ebCountPtrInImage(mh, (void *)h_fa_dup2, NULL, NULL);
    long openptyHookAfter = ebCountPtrInImage(mh, (void *)h_openpty, NULL, NULL);
    litehook_rebind_stats_t stats;
    litehook_get_rebind_stats(&stats);
    EBLOG(@"guest rebind: image=%s header=%p original-before=%ld hook-before=%ld hook-after=%ld sections=%u slots=%llu",
          bn, mh, pre, preHook, post, postSections, (unsigned long long)postSlots);
    EBLOG(@"guest file-actions rebind: adddup2-original-before=%ld hook-before=%ld hook-after=%ld hits=%llu",
          faOriginalBefore, faHookBefore, faHookAfter,
          (unsigned long long)atomic_load_explicit(&g_faDup2HookHits, memory_order_relaxed));
    EBLOG(@"guest openpty rebind: original-before=%ld hook-before=%ld hook-after=%ld hits=%llu",
          openptyOriginalBefore, openptyHookBefore, openptyHookAfter,
          (unsigned long long)atomic_load_explicit(&g_openptyHookHits, memory_order_relaxed));
    EBLOG(@"rebind stats: attempts=%llu source-miss=%llu registered=%llu callbacks=%llu applied=%llu matches=%llu writes=%llu unprotect-failures=%llu spawn-hits=%llu spawnp-hits=%llu waitpid-hits=%llu proc-source-hooks=%llu",
          (unsigned long long)stats.attempts, (unsigned long long)stats.sourceHeaderMisses,
          (unsigned long long)stats.registered, (unsigned long long)stats.addImageCallbacks,
          (unsigned long long)stats.rebindApplications, (unsigned long long)stats.sectionMatches,
          (unsigned long long)stats.writes, (unsigned long long)stats.unprotectFailures,
          (unsigned long long)atomic_load_explicit(&g_posixSpawnHookHits, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_posixSpawnpHookHits, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_waitpidHookHits, memory_order_relaxed),
          (unsigned long long)atomic_load_explicit(&g_virtualProcSourceHooks, memory_order_relaxed));

    // Resolve the callback's fixed-size records only after returning from dyld.
    litehook_rebind_event_t events[2048];
    uint64_t totalEvents = 0;
    uint32_t eventCount = litehook_copy_rebind_events(events, 2048, &totalEvents);
    uint32_t guestSpawnEvents = 0;
    for (uint32_t i = 0; i < eventCount; i++) {
        if (events[i].imageHeader == (const mach_header_u *)mh &&
            (events[i].replacement == (void *)h_posix_spawn || events[i].replacement == (void *)h_posix_spawnp))
            guestSpawnEvents++;
    }
    EBLOG(@"add-image records: total=%llu retained=%u matching-guest-spawn=%u",
          (unsigned long long)totalEvents, eventCount, guestSpawnEvents);
    KGScheduleSpawnHookCountSamples();
}

void KGExecBridgeGetSpawnHookCounts(uint64_t *spawn, uint64_t *spawnp) {
    if (spawn) *spawn = atomic_load_explicit(&g_posixSpawnHookHits, memory_order_relaxed);
    if (spawnp) *spawnp = atomic_load_explicit(&g_posixSpawnpHookHits, memory_order_relaxed);
}

static void KGScheduleSpawnHookCountSamples(void) {
    static const int delays[] = {5, 15, 30, 60};
    for (NSUInteger i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        int delay = delays[i];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            uint64_t spawn = 0, spawnp = 0;
            KGExecBridgeGetSpawnHookCounts(&spawn, &spawnp);
            EBLOG(@"spawn hook sample t=%ds posix_spawn=%llu posix_spawnp=%llu",
                  delay, (unsigned long long)spawn, (unsigned long long)spawnp);
        });
    }
}

void KGExecBridgeRegister(const char *path, void *mainFn) {
    // Must not re-enter KGExecBridgeStart (the bundled-tool loader runs INSIDE onceInit,
    // and a recursive gate on the same pthread_once aborts). Call Start() first.
    if (!path || !mainFn || !g_registered) return;
    [g_registered setObject:[NSValue valueWithPointer:mainFn]
                     forKey:[NSString stringWithUTF8String:path]];
    EBLOG(@"registered %@ -> %p", [NSString stringWithUTF8String:path], mainFn);
}

void KGExecBridgeRegisterIsolated(const char *path, const char *symbol) {
    // Mark a registered path for the isolated spawn path: each spawn of this
    // path copies the tool dylib to a fresh temp file and dlopen()s it, so the
    // guest's globals start clean. Registration (direct main fn) stays in
    // g_registered as fallback.
    if (!path || !symbol || !g_isolated) return;
    [g_isolated setObject:[NSString stringWithUTF8String:symbol]
                   forKey:[NSString stringWithUTF8String:path]];
    EBLOG(@"isolated %s -> %s", path, symbol);
}

int KGExecBridgePosixSpawn(pid_t *pid, const char *path,
                            const posix_spawn_file_actions_t *file_actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]) {
    KGExecBridgeStart();
    return bridgeSpawn(pid, path, file_actions, attr, argv, envp);
}

// Direct wrappers for callers inside the host binary itself (litehook cannot rebind calls
// from the image the hooks live in, so the host must use these explicitly).
int KGExecBridgeWaitPid(pid_t pid, int *status, int options) {
    KGExecBridgeStart();
    return h_waitpid(pid, status, options);
}
void KGExecBridgeFaInit(posix_spawn_file_actions_t *a) { posix_spawn_file_actions_init(a); }
void KGExecBridgeFaAddDup2(posix_spawn_file_actions_t *a, int newfd, int target) {
    h_fa_dup2(a, newfd, target);
}
void KGExecBridgeFaAddClose(posix_spawn_file_actions_t *a, int fd) {
    h_fa_close(a, fd);
}
void KGExecBridgeFaAddOpen(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode) {
    h_fa_open(a, fd, path, oflag, mode);
}
void KGExecBridgeFaAddChdir(posix_spawn_file_actions_t *a, const char *path) {
    h_fa_chdir(a, path);
}
void KGExecBridgeFaDestroy(posix_spawn_file_actions_t *a) { posix_spawn_file_actions_destroy(a); }

// The KAGURA .app directory. [NSBundle mainBundle] answers with the *guest's* bundle while a
// guest is running in-process, so anything that ships with the host must locate it from the
// host executable's image instead.
NSString *KGHostBundlePath(void) {
    const char *exe0 = _dyld_get_image_name(0);
    if (!exe0) return nil;
    return [@(exe0) stringByDeletingLastPathComponent];   // <...>/KAGURA.app/KAGURA -> <...>/KAGURA.app
}

// Tool dylibs live in embedded frameworks (CD-signed at build time, required for dlopen).
// Path is derived from the HOST EXECUTABLE, not [NSBundle mainBundle]: by the time a guest
// (in-process) drives this, the bundle state can be distorted and we must not pick a guest
// staging directory.
static NSString *KGToolsFrameworkPath(void) {
    const char *exe0 = _dyld_get_image_name(0);
    NSString *bundlePath = exe0 ? [@(exe0) stringByDeletingLastPathComponent] : nil;
    if (!bundlePath) bundlePath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@""];
    return [bundlePath stringByAppendingPathComponent:@"Frameworks/KGTools.framework/KGTools"];
}

// ------------------------------------------------------------------------------------------
// Built-in bootstrap tools.
//
// iOS denies process-fork outright, so the real /var/jb/usr/bin/* binaries can never be
// executed, and the vendored busybox only carries a small applet set (no rm/cp/mv/ln/cat/ls).
// Sileo and dpkg's maintainer scripts nonetheless spawn mkdir/chown/chmod/rm/... — those are
// implemented natively here. Each entry runs in-process with the bindfs path mapping applied;
// argv[0]'s basename selects the tool, exactly like a multi-call binary.
// ------------------------------------------------------------------------------------------

static const char *ebToolBase(const char *p) {
    if (!p) return "";
    const char *b = strrchr(p, '/');
    return b ? b + 1 : p;
}

static const char *ebToolMap(const char *path, char *buf, size_t n) {
    if (!path) return path;
    char relative[PATH_MAX];
    const char *resolved = KGVirtualSessionResolvePath(path, relative, sizeof(relative));
    return resolved ? KGBindfsMapPath(resolved, buf, n, KGVirtualSessionTLSIsActive() ? 0 : 1) : NULL;
}

static int ebMkdirChain(const char *mp) {
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", mp);
    for (char *q = tmp + 1; *q; q++) {
        if (*q != '/') continue;
        *q = 0;
        mkdir(tmp, 0777);
        *q = '/';
    }
    return 0;
}

static int ebRmRecurse(const char *mp, int force, int verbose) {
    struct stat st;
    if (lstat(mp, &st) != 0) {
        if (force && errno == ENOENT) return 0;
        EBLOG(@"rm: cannot remove %s: %s", mp, strerror(errno));
        return 1;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(mp);
        int rc = 0;
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char child[3072];
                snprintf(child, sizeof(child), "%s/%s", mp, e->d_name);
                if (ebRmRecurse(child, force, verbose)) rc = 1;
            }
            closedir(d);
        }
        if (rmdir(mp) != 0) {
            if (!(force && errno == ENOENT)) { EBLOG(@"rm: cannot remove dir %s: %s", mp, strerror(errno)); rc = 1; }
        } else if (verbose) {
            EBLOG(@"rm: removed directory %s", mp);
        }
        return rc;
    }
    if (unlink(mp) != 0) {
        if (!(force && errno == ENOENT)) { EBLOG(@"rm: cannot remove %s: %s", mp, strerror(errno)); return 1; }
        return 0;
    }
    if (verbose) EBLOG(@"rm: removed %s", mp);
    return 0;
}

static int ebChmodRecurse(const char *mp, mode_t mode, int recursive) {
    struct stat st;
    if (lstat(mp, &st) != 0) { EBLOG(@"chmod: %s: %s", mp, strerror(errno)); return 1; }
    int rc = 0;
    if (chmod(mp, mode) != 0) { EBLOG(@"chmod: %s: %s", mp, strerror(errno)); rc = 1; }
    if (recursive && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(mp);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char child[3072];
                snprintf(child, sizeof(child), "%s/%s", mp, e->d_name);
                if (ebChmodRecurse(child, mode, 1)) rc = 1;
            }
            closedir(d);
        }
    }
    return rc;
}

static int ebChownResolve(const char *spec, uid_t *uid, gid_t *gid, int *hasU, int *hasG) {
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", spec ?: "");
    char *colon = strchr(buf, ':');
    if (!colon) colon = strchr(buf, '.');
    if (colon) *colon++ = 0;
    if (buf[0]) {
        struct passwd *pw = getpwnam(buf);
        if (pw) { *uid = pw->pw_uid; *hasU = 1; }
        else { char *end = NULL; long v = strtol(buf, &end, 10); if (end && *end == 0 && end != buf) { *uid = (uid_t)v; *hasU = 1; } }
    }
    if (colon && colon[0]) {
        struct group *gr = getgrnam(colon);
        if (gr) { *gid = gr->gr_gid; *hasG = 1; }
        else { char *end = NULL; long v = strtol(colon, &end, 10); if (end && *end == 0 && end != colon) { *gid = (gid_t)v; *hasG = 1; } }
    }
    return (*hasU || *hasG) ? 0 : -1;
}

static int ebChownRecurse(const char *mp, int hasU, uid_t uid, int hasG, gid_t gid, int recursive) {
    struct stat st;
    if (lstat(mp, &st) != 0) { EBLOG(@"chown: %s: %s", mp, strerror(errno)); return 1; }
    // A sandboxed app cannot take another uid; when the target is not us, pretend success so
    // Sileo's post-setup checks do not fail on an unwinnable operation.
    if (lchown(mp, hasU ? uid : (uid_t)-1, hasG ? gid : (gid_t)-1) != 0) {
        if (errno != EPERM) EBLOG(@"chown: %s: %s", mp, strerror(errno));
    }
    int rc = 0;
    if (recursive && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(mp);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char child[3072];
                snprintf(child, sizeof(child), "%s/%s", mp, e->d_name);
                if (ebChownRecurse(child, hasU, uid, hasG, gid, 1)) rc = 1;
            }
            closedir(d);
        }
    }
    return rc;
}

static int ebCopyRecurse(const char *src, const char *dst, int force) {
    struct stat st;
    if (lstat(src, &st) != 0) { EBLOG(@"cp: %s: %s", src, strerror(errno)); return 1; }
    if (S_ISLNK(st.st_mode)) {
        char tgt[2048];
        ssize_t n = readlink(src, tgt, sizeof(tgt) - 1);
        if (n < 0) return 1;
        tgt[n] = 0;
        unlink(dst);
        if (symlink(tgt, dst) != 0) { EBLOG(@"cp: symlink %s: %s", dst, strerror(errno)); return 1; }
        return 0;
    }
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(dst, st.st_mode & 07777) != 0 && errno != EEXIST) { EBLOG(@"cp: mkdir %s: %s", dst, strerror(errno)); return 1; }
        chmod(dst, st.st_mode & 07777);
        DIR *d = opendir(src);
        if (!d) return 1;
        struct dirent *e;
        int rc = 0;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char cs[3072], cd[3072];
            snprintf(cs, sizeof(cs), "%s/%s", src, e->d_name);
            snprintf(cd, sizeof(cd), "%s/%s", dst, e->d_name);
            if (ebCopyRecurse(cs, cd, force)) rc = 1;
        }
        closedir(d);
        return rc;
    }
    int in = open(src, O_RDONLY);
    if (in < 0) { EBLOG(@"cp: open %s: %s", src, strerror(errno)); return 1; }
    int out = open(dst, O_WRONLY | O_CREAT | (force ? O_TRUNC : O_EXCL), st.st_mode & 07777);
    if (out < 0) { EBLOG(@"cp: create %s: %s", dst, strerror(errno)); close(in); return 1; }
    char buf[65536];
    ssize_t r;
    int rc = 0;
    while ((r = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w <= 0) { rc = 1; break; }
            off += w;
        }
        if (rc) break;
    }
    if (r < 0) rc = 1;
    close(in);
    close(out);
    chmod(dst, st.st_mode & 07777);
    return rc;
}

static int ebNameCmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int ebToolMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    const char *tool = ebToolBase(argc > 0 ? argv[0] : "");
    if (!KGVirtualSessionTLSIsActive()) {
        EBLOG(@"builtin tool: %@ argc=%d", @(tool), argc);
        NSMutableString *ms = [NSMutableString string];
        for (int i = 0; i < argc; i++) [ms appendFormat:@"[%s]", argv[i] ? argv[i] : ""];
        EBLOG(@"  argv=%@", ms);
    }

    // ---- ls ----
    if (!strcmp(tool, "ls")) {
        int showAll = 0, longFmt = 0;
        int first = 1;
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--")) { first = i + 1; break; }
            if (argv[i][0] != '-' || !argv[i][1]) { first = i; break; }
            for (const char *p = argv[i] + 1; *p; p++) {
                if (*p == 'a') showAll = 1;
                else if (*p == 'l') longFmt = 1;
            }
        }
        int npaths = argc - first;
        if (npaths <= 0) { static char *dot[] = { (char *)"." }; npaths = 1; argv = dot; first = 0; }
        int rc = 0;
        for (int pi = 0; pi < npaths; pi++) {
            const char *arg = argv[first + pi];
            char mapped[2048];
            char relative[PATH_MAX];
            const char *resolved = KGVirtualSessionResolvePath(arg, relative, sizeof(relative));
            if (!resolved) return 1;
            const char *path = KGBindfsMapPath(resolved, mapped, sizeof(mapped), 0);
            struct stat st;
            if (lstat(path, &st) != 0) { KGVirtualSessionTLSDprintf(2, "ls: %s: %s\n", arg, strerror(errno)); rc = 1; continue; }
            if (!S_ISDIR(st.st_mode)) {
                int written = longFmt
                    ? KGVirtualSessionTLSDprintf(1, "%o %lld %s\n", (unsigned)(st.st_mode & 07777), (long long)st.st_size, arg)
                    : KGVirtualSessionTLSDprintf(1, "%s\n", arg);
                if (written < 0) rc = 1;
                continue;
            }
            DIR *dir = opendir(path);
            if (!dir) { KGVirtualSessionTLSDprintf(2, "ls: %s: %s\n", arg, strerror(errno)); rc = 1; continue; }
            char **names = NULL; size_t count = 0, cap = 0;
            struct dirent *entry;
            while ((entry = readdir(dir))) {
                if (!showAll && entry->d_name[0] == '.') continue;
                if (count == cap) { cap = cap ? cap * 2 : 32; names = realloc(names, cap * sizeof(char *)); }
                names[count++] = strdup(entry->d_name);
            }
            closedir(dir);
            qsort(names, count, sizeof(char *), ebNameCmp);
            for (size_t i = 0; i < count; i++) {
                int written;
                if (longFmt) {
                    char full[4096];
                    snprintf(full, sizeof(full), "%s/%s", path, names[i]);
                    struct stat es;
                    if (lstat(full, &es) == 0) written = KGVirtualSessionTLSDprintf(1, "%o %lld %s\n", (unsigned)(es.st_mode & 07777), (long long)es.st_size, names[i]);
                    else written = KGVirtualSessionTLSDprintf(1, "? ? %s\n", names[i]);
                } else written = KGVirtualSessionTLSDprintf(1, "%s\n", names[i]);
                if (written < 0) rc = 1;
                free(names[i]);
            }
            free(names);
        }
        return rc;
    }

    // ---- mkdir ----
    if (!strcmp(tool, "mkdir")) {
        int parents = 0, verbose = 0, rc = 0;
        mode_t mode = 0777;
        int i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            if (!strncmp(a, "--mode=", 7)) { mode = (mode_t)strtol(a + 7, NULL, 8); continue; }
            if (!strcmp(a, "-p") || !strcmp(a, "--parents")) { parents = 1; continue; }
            if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) { verbose = 1; continue; }
            if (!strcmp(a, "-m")) { if (++i < argc) mode = (mode_t)strtol(argv[i], NULL, 8); continue; }
            if (!strcmp(a, "-Z") || !strcmp(a, "--context")) { if (a[1] == 'Z' && i + 1 < argc && argv[i+1][0] != '-') i++; continue; }
        }
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            EBLOG(@"  mkdir map '%s' -> '%s' (parents=%d)", argv[i], m, parents);
            if (parents) ebMkdirChain(m);
            if (mkdir(m, mode) != 0) {
                if (parents && errno == EEXIST) continue;
                EBLOG(@"mkdir: %s: %s", argv[i], strerror(errno));
                rc = 1;
            } else if (verbose) {
                EBLOG(@"mkdir: created directory '%s'", argv[i]);
            }
        }
        return rc;
    }

    // ---- rmdir ----
    if (!strcmp(tool, "rmdir")) {
        int rc = 0;
        for (int i = 1; i < argc; i++) {
            if (argv[i][0] == '-') continue;
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            if (rmdir(m) != 0) { EBLOG(@"rmdir: %s: %s", argv[i], strerror(errno)); rc = 1; }
        }
        return rc;
    }

    // ---- rm ----
    if (!strcmp(tool, "rm")) {
        int recursive = 0, force = 0, verbose = 0, rc = 0;
        int i = 1;
        for (; i < argc; i++) {
            const char *a = argv[i];
            if (a[0] != '-' || !a[1]) break;
            if (!strcmp(a, "--")) { i++; break; }
            if (!strncmp(a, "--", 2)) {
                if (!strcmp(a, "--recursive")) recursive = 1;
                else if (!strcmp(a, "--force")) force = 1;
                else if (!strcmp(a, "--verbose")) verbose = 1;
                else if (!strcmp(a, "--dir")) recursive = 1;
                continue;
            }
            for (const char *c = a + 1; *c; c++) {
                if (*c == 'r' || *c == 'R') recursive = 1;
                else if (*c == 'f') force = 1;
                else if (*c == 'v') verbose = 1;
                else if (*c == 'd') recursive = 1;
            }
        }
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            struct stat st;
            if (lstat(m, &st) == 0 && S_ISDIR(st.st_mode) && !recursive) {
                EBLOG(@"rm: cannot remove '%s': Is a directory", argv[i]);
                rc = 1;
                continue;
            }
            if (ebRmRecurse(m, force, verbose)) rc = 1;
        }
        return rc;
    }

    // ---- chmod ----
    if (!strcmp(tool, "chmod")) {
        int recursive = 0, i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            if (!strcmp(a, "-R") || !strcmp(a, "--recursive")) recursive = 1;
        }
        if (i >= argc) { EBLOG(@"chmod: missing operand"); return 1; }
        const char *modestr = argv[i++];
        mode_t mode;
        if (modestr[0] >= '0' && modestr[0] <= '7') {
            mode = (mode_t)strtol(modestr, NULL, 8);
        } else {
            // symbolic mode ([ugoa]*[+-=][rwxX]*), applied on top of the current mode
            mode_t cur = 0;
            struct stat st;
            if (i < argc) {
                char mp[2048];
                if (stat(ebToolMap(argv[i], mp, sizeof(mp)), &st) == 0) cur = st.st_mode & 07777;
            }
            const char *p = modestr;
            while (*p) {
                int who = 0;
                while (strchr("ugoa", *p)) {
                    who |= (*p == 'u') ? 4 : (*p == 'g') ? 2 : (*p == 'o') ? 1 : 7;
                    p++;
                }
                if (!who) who = 7;
                char op = (*p == '+' || *p == '-' || *p == '=') ? *p++ : '+';
                mode_t bits = 0;
                while (*p && *p != '+' && *p != '-' && *p != '=') {
                    if (*p == 'r') bits |= 0444;
                    else if (*p == 'w') bits |= 0222;
                    else if (*p == 'x' || *p == 'X') bits |= 0111;
                    p++;
                }
                mode_t m = bits;
                if (!(who & 4)) m &= ~0700u;
                if (!(who & 2)) m &= ~0070u;
                if (!(who & 1)) m &= ~0007u;
                if (op == '+') cur |= m;
                else if (op == '-') cur &= ~m;
                else {
                    mode_t wm = 0;
                    if (who & 4) wm |= 0700;
                    if (who & 2) wm |= 0070;
                    if (who & 1) wm |= 0007;
                    cur = (cur & ~wm) | m;
                }
            }
            mode = cur;
        }
        int rc = 0;
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            if (ebChmodRecurse(m, mode, recursive)) rc = 1;
        }
        return rc;
    }

    // ---- chown / chgrp ----
    if (!strcmp(tool, "chown") || !strcmp(tool, "chgrp")) {
        int recursive = 0, i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            if (!strcmp(a, "-R") || !strcmp(a, "--recursive")) recursive = 1;
        }
        if (i + 1 >= argc) { EBLOG(@"chown: missing operand"); return 1; }
        uid_t uid = 0; gid_t gid = 0; int hasU = 0, hasG = 0;
        if (!strcmp(tool, "chgrp")) {
            struct group *gr = getgrnam(argv[i]);
            if (gr) { gid = gr->gr_gid; hasG = 1; }
            else { char *end = NULL; long v = strtol(argv[i], &end, 10); if (end && *end == 0) { gid = (gid_t)v; hasG = 1; } }
            if (!hasG) { EBLOG(@"chgrp: invalid group: %s", argv[i]); return 1; }
        } else if (ebChownResolve(argv[i], &uid, &gid, &hasU, &hasG) != 0) {
            EBLOG(@"chown: invalid user: %s", argv[i]);
            return 1;
        }
        i++;
        int rc = 0;
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            if (ebChownRecurse(m, hasU, uid, hasG, gid, recursive)) rc = 1;
        }
        return rc;
    }

    // ---- ln ----
    if (!strcmp(tool, "ln")) {
        int symbolic = 0, force = 0, i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            for (const char *c = a + 1; *c; c++) {
                if (*c == 's') symbolic = 1;
                else if (*c == 'f') force = 1;
            }
        }
        if (i + 1 >= argc) { EBLOG(@"ln: missing operand"); return 1; }
        char tgt[2048], lnk[2048];
        const char *t = ebToolMap(argv[i], tgt, sizeof(tgt));
        const char *l = ebToolMap(argv[i + 1], lnk, sizeof(lnk));
        if (force) unlink(l);
        int rv = symbolic ? symlink(argv[i], l) : link(t, l);
        if (rv != 0) { EBLOG(@"ln: %s: %s", argv[i + 1], strerror(errno)); return 1; }
        return 0;
    }

    // ---- cp ----
    if (!strcmp(tool, "cp")) {
        int recursive = 0, force = 0, i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            if (!strncmp(a, "--", 2)) {
                if (!strcmp(a, "--recursive")) recursive = 1;
                else if (!strcmp(a, "--force")) force = 1;
                continue;
            }
            for (const char *c = a + 1; *c; c++) {
                if (*c == 'r' || *c == 'R' || *c == 'a') recursive = 1;
                else if (*c == 'f') force = 1;
            }
        }
        if (i + 1 >= argc) { EBLOG(@"cp: missing operand"); return 1; }
        char dmp[2048];
        const char *d = ebToolMap(argv[argc - 1], dmp, sizeof(dmp));
        struct stat dst_st;
        int dst_is_dir = (stat(d, &dst_st) == 0 && S_ISDIR(dst_st.st_mode));
        int rc = 0;
        for (int k = i; k < argc - 1; k++) {
            char smp[2048];
            const char *s = ebToolMap(argv[k], smp, sizeof(smp));
            struct stat st;
            if (lstat(s, &st) != 0) { EBLOG(@"cp: %s: %s", argv[k], strerror(errno)); rc = 1; continue; }
            if (S_ISDIR(st.st_mode) && !recursive) { EBLOG(@"cp: %s: Is a directory", argv[k]); rc = 1; continue; }
            char final[3072];
            if (dst_is_dir) snprintf(final, sizeof(final), "%s/%s", d, ebToolBase(argv[k]));
            else snprintf(final, sizeof(final), "%s", d);
            if (ebCopyRecurse(s, final, force)) rc = 1;
        }
        return rc;
    }

    // ---- mv ----
    if (!strcmp(tool, "mv")) {
        int force = 0, i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            if (!strcmp(argv[i], "--")) { i++; break; }
            if (strchr(argv[i], 'f')) force = 1;
        }
        if (i + 1 >= argc) { EBLOG(@"mv: missing operand"); return 1; }
        char dmp[2048];
        const char *d = ebToolMap(argv[argc - 1], dmp, sizeof(dmp));
        struct stat dst_st;
        int dst_is_dir = (stat(d, &dst_st) == 0 && S_ISDIR(dst_st.st_mode));
        int rc = 0;
        for (int k = i; k < argc - 1; k++) {
            char smp[2048];
            const char *s = ebToolMap(argv[k], smp, sizeof(smp));
            char final[3072];
            if (dst_is_dir) snprintf(final, sizeof(final), "%s/%s", d, ebToolBase(argv[k]));
            else snprintf(final, sizeof(final), "%s", d);
            if (force) unlink(final);
            if (rename(s, final) != 0) {
                if (ebCopyRecurse(s, final, 1) == 0) ebRmRecurse(s, 1, 0);
                else { EBLOG(@"mv: %s -> %s: %s", argv[k], final, strerror(errno)); rc = 1; }
            }
        }
        return rc;
    }

    // ---- touch ----
    if (!strcmp(tool, "touch")) {
        int i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) { if (!strcmp(argv[i], "--")) { i++; break; } }
        int rc = 0;
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            int fd = open(m, O_WRONLY | O_CREAT, 0666);
            if (fd < 0) { EBLOG(@"touch: %s: %s", argv[i], strerror(errno)); rc = 1; continue; }
            close(fd);
            struct timespec times[2];
            times[0].tv_nsec = UTIME_NOW; times[0].tv_sec = 0;
            times[1].tv_nsec = UTIME_NOW; times[1].tv_sec = 0;
            utimensat(AT_FDCWD, m, times, 0);
        }
        return rc;
    }

    // ---- install ----
    if (!strcmp(tool, "install")) {
        int i = 1, makeDirs = 0, rc = 0;
        mode_t mode = 0755;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) { i++; break; }
            if (!strcmp(a, "-d") || !strcmp(a, "--directory")) { makeDirs = 1; continue; }
            if (!strcmp(a, "-m") || !strcmp(a, "--mode")) { if (++i < argc) mode = (mode_t)strtol(argv[i], NULL, 8); continue; }
            if (!strncmp(a, "--mode=", 7)) { mode = (mode_t)strtol(a + 7, NULL, 8); continue; }
        }
        if (makeDirs) {
            for (; i < argc; i++) {
                char mp[2048];
                const char *m = ebToolMap(argv[i], mp, sizeof(mp));
                if (mkdir(m, mode) != 0 && errno != EEXIST) { EBLOG(@"install: %s: %s", argv[i], strerror(errno)); rc = 1; }
                else chmod(m, mode);
            }
            return rc;
        }
        if (i + 1 >= argc) { EBLOG(@"install: missing operand"); return 1; }
        char dmp[2048];
        const char *d = ebToolMap(argv[argc - 1], dmp, sizeof(dmp));
        struct stat dst_st;
        int dst_is_dir = (stat(d, &dst_st) == 0 && S_ISDIR(dst_st.st_mode));
        for (int k = i; k < argc - 1; k++) {
            char smp[2048];
            const char *s = ebToolMap(argv[k], smp, sizeof(smp));
            struct stat st;
            lstat(s, &st);
            char final[3072];
            if (dst_is_dir) snprintf(final, sizeof(final), "%s/%s", d, ebToolBase(argv[k]));
            else snprintf(final, sizeof(final), "%s", d);
            if (ebCopyRecurse(s, final, 1)) rc = 1;
            else chmod(final, mode);
        }
        return rc;
    }

    // ---- cat ----
    if (!strcmp(tool, "cat")) {
        int i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) { if (!strcmp(argv[i], "--")) { i++; break; } }
        if (i >= argc) { // cat stdin
            char buf[65536]; ssize_t r;
            for (;;) {
                r = KGVirtualSessionTLSRead(0, buf, sizeof(buf));
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                ssize_t off = 0;
                while (off < r) { ssize_t w = KGVirtualSessionTLSWrite(1, buf + off, (size_t)(r - off)); if (w < 0 && errno == EINTR) continue; if (w <= 0) return 1; off += w; }
            }
            return r < 0 ? 1 : 0;
        }
        int rc = 0;
        for (; i < argc; i++) {
            char mp[2048];
            const char *m = ebToolMap(argv[i], mp, sizeof(mp));
            if (!m) return 1;
            int fd = open(m, O_RDONLY);
            if (fd < 0) {
                if (KGVirtualSessionTLSIsActive()) KGVirtualSessionTLSDprintf(2, "cat: %s: %s\n", argv[i], strerror(errno));
                else EBLOG(@"cat: %s: %s", argv[i], strerror(errno));
                rc = 1; continue;
            }
            char buf[65536]; ssize_t r;
            for (;;) {
                r = read(fd, buf, sizeof(buf));
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                ssize_t off = 0;
                while (off < r) { ssize_t w = KGVirtualSessionTLSWrite(1, buf + off, (size_t)(r - off)); if (w < 0 && errno == EINTR) continue; if (w <= 0) { close(fd); return 1; } off += w; }
            }
            if (r < 0) rc = 1;
            close(fd);
        }
        return rc;
    }

    // ---- readlink ----
    if (!strcmp(tool, "readlink")) {
        int i = 1;
        for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) { if (!strcmp(argv[i], "--")) { i++; break; } }
        if (i >= argc) return 1;
        char mp[2048], tgt[2048];
        const char *m = ebToolMap(argv[i], mp, sizeof(mp));
        if (!m) return 1;
        ssize_t n = readlink(m, tgt, sizeof(tgt) - 1);
        if (n < 0) return 1;
        tgt[n] = 0;
        return KGVirtualSessionTLSDprintf(1, "%.*s\n", (int)n, tgt) < 0 ? 1 : 0;
    }

    // ---- true / false / sleep / uname / whoami / id / env ----
    if (!strcmp(tool, "true")) return 0;
    if (!strcmp(tool, "false")) return 1;
    if (!strcmp(tool, "echo")) {
        int newline = 1, first = 1;
        for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "-n")) { newline = 0; first = i + 1; break; } else break;
        for (int i = first; i < argc; i++) {
            if (KGVirtualSessionTLSDprintf(1, "%s%s", first == i ? "" : " ", argv[i]) < 0) return 1;
        }
        if (newline && KGVirtualSessionTLSDprintf(1, "\n") < 0) return 1;
        return 0;
    }
    if (!strcmp(tool, "sleep")) {
        double secs = (argc > 1) ? atof(argv[1]) : 0;
        if (secs > 0) usleep((useconds_t)(secs * 1e6));
        return 0;
    }
    if (!strcmp(tool, "uname")) {
        const char *s = "Darwin\n";
        if (argc > 1) {
            if (strchr(argv[1], 'm')) s = "arm64\n";
            else if (strchr(argv[1], 's')) s = "Darwin\n";
        }
        return KGVirtualSessionTLSDprintf(1, "%s", s) < 0 ? 1 : 0;
    }
    if (!strcmp(tool, "whoami") || !strcmp(tool, "id")) {
        const char *u = KGVirtualSessionTLSGetEnv("USER");
        if (!u || !u[0]) u = "mobile";
        return KGVirtualSessionTLSDprintf(1, "%s\n", u) < 0 ? 1 : 0;
    }
    if (!strcmp(tool, "env")) {
        for (int i = 1; i < argc; i++) {
            char *eq = strchr(argv[i], '=');
            if (eq) { *eq = 0; setenv(argv[i], eq + 1, 1); *eq = '='; }
        }
        if (argc > 1 && !strchr(argv[argc - 1], '=')) return 1;
        return 0;
    }

    if (!strcmp(tool, "killall")) {
        // Maintainer scripts commonly end with `killall -9 sharingd || true`.
        // There is no separate sharingd in KAGURA, and falling through to the
        // real Procursus killall can terminate the host process. Treat it as a
        // successful no-op for guest package scripts.
        EBLOG(@"builtin tool: killall ignored");
        return 0;
    }

    EBLOG(@"builtin tool: unsupported '%@'", @(tool));
    return 127;
}

static int ebResolveSessionTool(void *context, const char *path, KGVirtualSessionMain **main, int *capabilities) {
    (void)context;
    if (!path) return -1;
    const char *name = path;
    if (strchr(path, '/')) {
        static const char *directories[] = {"/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/", NULL};
        name = NULL;
        for (int i = 0; directories[i]; i++) {
            size_t length = strlen(directories[i]);
            if (!strncmp(path, directories[i], length) && !strchr(path + length, '/')) { name = path + length; break; }
        }
        if (!name) return -1;
    }
    // mkdir/rmdir/rm/chmod/chown/chgrp/ln/cp/mv/touch/install use only native
    // file operations plus EBLOG diagnostics and never touch stdio, environ or
    // the process cwd (paths go through ebToolMap -> session cwd). sleep and
    // the killall no-op are side-effect-free in a stage thread. `env` mutates
    // the PROCESS environ, so it is deliberately not runnable in a session.
    static const char *audited[] = {
        "cat", "ls", "readlink", "uname", "id", "whoami", "true", "false", "echo",
        "mkdir", "rmdir", "rm", "chmod", "chown", "chgrp", "ln", "cp", "mv",
        "touch", "install", "sleep", "killall", NULL,
    };
    for (int i = 0; audited[i]; i++) if (!strcmp(name, audited[i])) {
        *main = ebToolMain; *capabilities = KGVirtualSessionCapSessionIO; return 0;
    }
    // The POSIX shell (minish/dash, in the main KGTools image) is session-capable:
    // its stdio imports were rebound to the session shims at resolver install.
    if (!strcmp(name, "sh")) {
        NSValue *entry = g_registered[@"/bin/sh"];
        if (entry) { *main = (KGVirtualSessionMain *)[entry pointerValue]; *capabilities = KGVirtualSessionCapSessionIO; return 0; }
    }
    if (!strcmp(name, "apt-get") || !strcmp(name, "apt") || !strcmp(name, "apt-config")) {
        void *entry = ((void *(*)(void))dlsym(RTLD_DEFAULT, "KGAPTPayloadSessionEntry"))();
        if (entry) { *main = (KGVirtualSessionMain *)entry; *capabilities = KGVirtualSessionCapSessionIO; return 0; }
    }
    if (!strcmp(name, "dash")) {
        NSValue *entry = g_registered[@"/var/jb/usr/bin/dash"];
        if (entry) { *main = (KGVirtualSessionMain *)[entry pointerValue]; *capabilities = KGVirtualSessionCapSessionIO; return 0; }
    }
    // Explicit refusal rather than falling back into a shared libc/fork runner.
    *main = NULL; *capabilities = 0;
    return 0;
}
// Rebind one image's libSystem stdio imports to the KGTools session shims.
void KGExecBridgeRebindSessionStdio(void *anyAddrInImage) {
    Dl_info info = {0};
    if (!anyAddrInImage || !dladdr(anyAddrInImage, &info) || !info.dli_fbase) return;
    void *(*hookFor)(const char *) = (void *(*)(const char *))dlsym(RTLD_DEFAULT, "sbh_session_io_hook");
    if (!hookFor) return;
    static const char *names[] = {"printf", "fprintf", "vprintf", "vfprintf", "fputs",
                                  "puts", "fputc", "putchar", "fwrite", NULL};
    for (int i = 0; names[i]; i++) {
        void *original = dlsym(RTLD_DEFAULT, names[i]);
        void *replacement = hookFor(names[i]);
        if (!original || !replacement || original == replacement) continue;
        litehook_rebind_symbol((const mach_header_u *)info.dli_fbase, original, replacement, NULL);
    }
}

static void ebInstallSessionResolvers(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        KGVirtualSessionSetResolver(ebResolveSessionTool, NULL);
        // The KGTools image (minish, bundled tools) links libSystem with a two-level
        // namespace, so defining stdio shims in the same image does not capture its
        // own calls. Rebind its imports to the session-aware shims once; outside a
        // session the shims forward to libc unchanged.
        void *minish = dlsym(RTLD_DEFAULT, "minish_main");
        if (minish) KGExecBridgeRebindSessionStdio(minish);
    });
}

KGVirtualSession *KGExecBridgeCreateVirtualSession(char *const envp[]) {
    ebInstallSessionResolvers();
    return KGVirtualSessionCreate(envp);
}

// dpkg-family tools must run from a fresh epoch image (their globals are not
// reentrant). The session engine releases the handle after the main returns.
static int ebResolveSessionImage(void *context, const char *path,
                                 KGVirtualSessionMain **main, int *capabilities, void **handle) {
    (void)context;
    if (!path || !g_isolated) return -1;
    // Commands may arrive as bare names ("dpkg", "dpkg-query"); resolve them the
    // same way the legacy spawner does before consulting the isolated registry.
    char resolved[512];
    if (!strchr(path, '/')) {
        static const char *directories[] = {"/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/", NULL};
        const char *hit = NULL;
        for (int i = 0; directories[i] && !hit; i++) {
            snprintf(resolved, sizeof(resolved), "%s%s", directories[i], path);
            if (g_isolated[[NSString stringWithUTF8String:resolved]]) hit = resolved;
        }
        if (!hit) return -1;
        path = hit;
    }
    NSString *key = [NSString stringWithUTF8String:path];
    NSString *symbol = g_isolated[key];
    if (!symbol) return -1;
    static _Atomic int epochSlot;
    int slot = 1 + (int)(atomic_fetch_add_explicit(&epochSlot, 1, memory_order_relaxed) % 6);
    NSString *copy = [[[KGToolsFrameworkPath() stringByDeletingLastPathComponent]
        stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:[NSString stringWithFormat:@"KGToolsEpoch%d.dylib", slot]];
    void *image = dlopen(copy.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!image) { EBLOG(@"session image %@ dlopen failed: %s", copy.lastPathComponent, dlerror() ?: "-"); return -1; }
    void *entry = dlsym(image, symbol.UTF8String);
    if (!entry) { dlclose(image); EBLOG(@"session image %@ missing %@", copy.lastPathComponent, symbol); return -1; }
    // The fresh image has no bindfs/spawn rebinds yet; do it before its main runs.
    KGExecBridgeRebindGuestImage(entry);
    extern void KGBindfsRebindCNow(void);
    KGBindfsRebindCNow();
    KGExecBridgeRebindSessionStdio(entry);
    *main = (KGVirtualSessionMain *)entry;
    *capabilities = KGVirtualSessionCapSessionIO;
    if (handle) *handle = image;
    return 0;
}

static void ebReleaseSessionImage(void *image) {
    if (image) dlclose(image);
}

KGVirtualSession *KGExecBridgeCreateVirtualSessionWithDpkg(char *const envp[]) {
    ebInstallSessionResolvers();
    static dispatch_once_t imageOnce;
    dispatch_once(&imageOnce, ^{
        KGVirtualSessionSetImageResolver(ebResolveSessionImage, NULL, ebReleaseSessionImage);
    });
    return KGVirtualSessionCreate(envp);
}

static void KGExecBridgeRegisterBuiltinTools(void) {
    KGExecBridgeRegister("/kagura/dpkg-arch", (void *)ebDpkgArchMain);
    const char *names[] = {
        "mkdir", "rmdir", "rm", "chmod", "chown", "chgrp", "ln", "cp", "mv",
        "touch", "install", "cat", "ls", "readlink", "true", "false", "sleep",
        "uname", "whoami", "id", "env", "echo", "killall", NULL
    };
    const char *dirs[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/" };
    for (int i = 0; names[i]; i++) {
        for (int j = 0; j < 4; j++) {
            char p[256];
            snprintf(p, sizeof(p), "%s%s", dirs[j], names[i]);
            KGExecBridgeRegister(p, (void *)ebToolMain);
        }
    }
    EBLOG(@"registered builtin tools (mkdir/rm/chmod/chown/cp/mv/ln/install/...)");
}

static void KGExecBridgeLoadBundledTools(void) {
    NSString *fw = KGToolsFrameworkPath();
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
    if (!h) { EBLOG(@"tools dlopen missing err=%s", dlerror() ?: "-"); return; }
    // Source for the per-guest fresh copies (isolated spawn path).
    g_toolsPath = fw;
    // The guest dylib lazy-binds its libc calls; redo the bindfs C rebinds now that
    // it is loaded so stat/fopen/open/mkdir inside guests map to the bindfs too.
    extern void KGBindfsRebindCGuests(void);
    KGBindfsRebindCGuests();
    void (*selfTest)(void) = (void (*)(void))dlsym(h, "sbh_shims_selftest");
    if (selfTest) selfTest();
    // The in-process guests read the PROCESS environ (their envp only reaches the
    // exec-environment emulation), so make sure dpkg's fs config is visible to getenv.
    setenv("DPKG_ADMINDIR", "/var/jb/var/lib/dpkg", 0);
    // dpkg's verbose debug trace is a diagnostic, not a default: it printed raw
    // D000001 lines into every guest's output.
    if (KGRGetenv("KAGURA_DPKG_DEBUG")) setenv("DPKG_DEBUG", "2047", 0);
    // In-process dpkg reads these through libc getenv (the process environ),
    // not through the envp handed to main. apt holds the frontend lock and dpkg
    // is its child, so it must not try to take it again; maintainer scripts must
    // not wait for a terminal.
    setenv("DPKG_FRONTEND_LOCKED", "1", 1);
    setenv("DEBIAN_FRONTEND", "noninteractive", 1);
    typedef int (*Int3)(int, char *const[], char *const[]);
    void *sh = dlsym(h, "sh_main");
    void *dash = dlsym(h, "dash_entry");
    void *minishFn = dlsym(h, "minish_main");
    g_dashEntry = dash != NULL;
    g_dashChildEnter = (void (*)(void))dlsym(h, "dash_emulated_child_enter");
    g_dashChildLeave = (void (*)(void))dlsym(h, "dash_emulated_child_leave");
    // Ship the upstream Procursus bash as a dlopenable dylib. It is not rewritten
    // beyond the Mach-O filetype/load-command conversion done by package-bash.sh.
    {
        NSString *bashDir = [KGHostBundlePath() stringByAppendingPathComponent:@"BashPayload"];
        NSString *bashBinary = [bashDir stringByAppendingPathComponent:@"bash"];
        void *bh = dlopen(bashBinary.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
        if (bh) {
            g_bashMain = dlsym(bh, "main");
            if (g_bashMain) {
                // This loader runs inside KGExecBridgeStart's pthread_once, so
                // calling KGExecBridgeRebindGuestImage here would recurse into
                // that same once gate. Bind bash's path calls to the bindfs
                // hooks directly; its allocator is left untouched (see the note
                // in KGExecBridgeRebindGuestImage).
                Dl_info bashImage = {0};
                if (dladdr(g_bashMain, &bashImage) && bashImage.dli_fbase) {
                    const struct mach_header_64 *mh = bashImage.dli_fbase;
                    g_bashUnwindBase = (uintptr_t)bashImage.dli_fbase;
                    EBLOG(@"bash unwind bookkeeping at base=%p cache=%p list=%p",
                          bashImage.dli_fbase,
                          (void *)(g_bashUnwindBase + KG_BASH_UWCACHE_OFF),
                          (void *)(g_bashUnwindBase + KG_BASH_FRAMELIST_OFF));
                    // Keep the parent's pipeline chain alive while an inline
                    // fork child runs (see h_bashDiscardPipeline).
                    if (!o_bashDiscardPipeline)
                        o_bashDiscardPipeline = (void (*)(void *))dlsym(bh, "discard_pipeline");
                    if (o_bashDiscardPipeline) {
                        litehook_rebind_symbol((const mach_header_u *)mh,
                                               (void *)o_bashDiscardPipeline,
                                               (void *)h_bashDiscardPipeline, NULL);
                        EBLOG(@"bash discard_pipeline hooked original=%p", o_bashDiscardPipeline);
                    }
                    // bash imports libiosexec's ie_execve, not execve. Without
                    // this the fork child ran the real exec, failed with EPERM
                    // and exited 127 before any tool started.
                    {
                        void *ieve = dlsym(RTLD_DEFAULT, "ie_execve");
                        if (ieve) {
                            litehook_rebind_symbol((const mach_header_u *)mh, ieve,
                                                   (void *)h_ie_execve, NULL);
                            EBLOG(@"bash ie_execve hooked original=%p", ieve);
                        } else {
                            EBLOG(@"bash ie_execve NOT FOUND");
                        }
                    }
                    // An inline fork child shares the parent's heap. Preserve
                    // parent-owned allocations until the parent resumes.
                    litehook_rebind_symbol((const mach_header_u *)mh, (void *)free,
                                           (void *)h_bashFree, NULL);
                    EBLOG(@"bash free hooked for inline fork");
                    if (o_read) {
                        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_read,
                                               (void *)h_read, NULL);
                        long rn = ebCountPtrInImage(mh, (void *)h_read, NULL, NULL);
                        EBLOG(@"bash read hooked=%ld", rn);
                    }
                    {
                        void *cd = dlsym(bh, "check_dev_tty");
                        if (cd) {
                            o_checkDevTty = (void (*)(void))cd;
                            litehook_rebind_symbol((const mach_header_u *)mh, cd,
                                                   (void *)h_checkDevTtyTrace, NULL);
                            EBLOG(@"bash check_dev_tty traced=%p", cd);
                        }
                        void *sl = dlsym(bh, "set_default_locale");
                        if (sl) {
                            o_setDefaultLocale = (void (*)(void))sl;
                            litehook_rebind_symbol((const mach_header_u *)mh, sl,
                                                   (void *)h_setDefaultLocaleTrace, NULL);
                            EBLOG(@"bash set_default_locale traced=%p", sl);
                        }
                    }
                    {
                        void *it = dlsym(bh, "initialize_traps");
                        if (it) {
                            o_initializeTraps = (void (*)(void))it;
                            litehook_rebind_symbol((const mach_header_u *)mh, it,
                                                   (void *)h_initializeTrapsTrace, NULL);
                            EBLOG(@"bash initialize_traps traced=%p", it);
                        }
                        void *isig = dlsym(bh, "initialize_signals");
                        if (isig) {
                            o_initializeSignals = (void (*)(void))isig;
                            litehook_rebind_symbol((const mach_header_u *)mh, isig,
                                                   (void *)h_initializeSignalsTrace, NULL);
                            EBLOG(@"bash initialize_signals traced=%p", isig);
                        }
                    }
                    {
                        void *iv = dlsym(bh, "initialize_shell_variables");
                        if (iv) {
                            o_initializeShellVariables = (int (*)(int, char **))iv;
                            litehook_rebind_symbol((const mach_header_u *)mh, iv,
                                                   (void *)h_initializeShellVariablesTrace, NULL);
                            EBLOG(@"bash initialize_shell_variables traced original=%p", iv);
                        }
                    }
                    {
                        void *rl = dlsym(bh, "reader_loop");
                        if (rl) {
                            o_readerLoop = (void (*)(void))rl;
                            litehook_rebind_symbol((const mach_header_u *)mh, rl,
                                                   (void *)h_readerLoopTrace, NULL);
                            EBLOG(@"bash reader_loop traced original=%p", rl);
                        }
                        void *rc = dlsym(bh, "read_command");
                        if (rc) {
                            o_readCommand = (int (*)(void))rc;
                            litehook_rebind_symbol((const mach_header_u *)mh, rc,
                                                   (void *)h_readCommandTrace, NULL);
                            EBLOG(@"bash read_command traced original=%p", rc);
                        }
                    }
                    {
                        void *pe = dlsym(bh, "parse_and_execute");
                        if (pe) {
                            o_parseAndExecute = (int (*)(char *, int))pe;
                            litehook_rebind_symbol((const mach_header_u *)mh, pe,
                                                   (void *)h_parseAndExecuteTrace, NULL);
                            EBLOG(@"bash parse_and_execute traced original=%p", pe);
                        }
                    }
                    if (o_write) {
                        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_write,
                                               (void *)h_write, NULL);
                        long wn = ebCountPtrInImage(mh, (void *)h_write, NULL, NULL);
                        EBLOG(@"bash write hooked=%ld", wn);
                    }
                    void *(*pathHook)(const char *) = dlsym(RTLD_DEFAULT, "KGAppexBindfsPathHook");
                    if (pathHook) {
                        const char *names[] = {"stat", "lstat", "faccessat",
                                               "open", "fopen", "opendir", NULL};
                        for (int i = 0; names[i]; i++) {
                            void *hook = pathHook(names[i]);
                            long count = hook ? ebRebindByNameInImage(mh, names[i], hook, YES) : 0;
                            EBLOG(@"bash bindfs %s rebound=%ld", names[i], count);
                        }
                    } else {
                        EBLOG(@"bash bindfs hook unavailable (no KGAppexBindfsPathHook)");
                    }
                    // Report the actual bindfs resolution bash will use for its
                    // PATH lookups, so a "command not found" can be attributed
                    // to the mapping rather than guessed.
                    {
                        void *(*ph)(const char *) = dlsym(RTLD_DEFAULT, "KGAppexBindfsPathHook");
                        void *orig = dlsym(RTLD_DEFAULT, "faccessat");
                        long direct = orig ? ebCountPtrInImage(mh, orig, NULL, NULL) : -1;
                        void *hookFn = ph ? ph("faccessat") : NULL;
                        long hooked = hookFn ? ebCountPtrInImage(mh, hookFn, NULL, NULL) : -1;
                        EBLOG(@"bash faccessat slots original=%ld hook=%ld hookFn=%p", direct, hooked, hookFn);
                    }
                    {
                        void *se = dlsym(bh, "shell_execve");
                        if (se) {
                            o_shellExecve = (int (*)(const char *, char *const[], char *const[]))se;
                            litehook_rebind_symbol((const mach_header_u *)mh, se,
                                                   (void *)h_shellExecveTrace, NULL);
                            EBLOG(@"bash shell_execve traced original=%p", se);
                        }
                        void *sf = dlsym(bh, "search_for_command");
                        if (sf) {
                            o_searchForCommand = (char *(*)(const char *, int))sf;
                            litehook_rebind_symbol((const mach_header_u *)mh, sf,
                                                   (void *)h_searchForCommandTrace, NULL);
                            EBLOG(@"bash search_for_command traced original=%p", sf);
                        }
                        void *ie = dlsym(bh, "internal_error");
                        void *pe = dlsym(bh, "programming_error");
                        if (pe) {
                            o_bashProgrammingError = (void (*)(const char *, ...))pe;
                            litehook_rebind_symbol((const mach_header_u *)mh, pe,
                                                   (void *)h_bashProgrammingError, NULL);
                            EBLOG(@"bash programming_error traced original=%p", pe);
                        }
                        if (ie) {
                            litehook_rebind_symbol((const mach_header_u *)mh, ie,
                                                   (void *)h_bashInternalError, NULL);
                            EBLOG(@"bash internal_error traced original=%p", ie);
                        }
                    }
                }
                // Wrap the registered entry, not the image symbol: the shell is
                // reached through this pointer, so hooking here always fires.
                if (o_bashMainEntry == NULL) {
                    o_bashMainEntry = (int (*)(int, char **, char **))g_bashMain;
                    g_bashMain = (void *)h_bashMainTrace;
                    EBLOG(@"bash main wrapped original=%p", o_bashMainEntry);
                }
                KGExecBridgeRegister("/var/jb/bin/bash", g_bashMain);
                KGExecBridgeRegister("/var/jb/usr/bin/bash", g_bashMain);
                KGExecBridgeRegister("/bin/bash", g_bashMain);
                KGExecBridgeRegister("/usr/bin/bash", g_bashMain);
                EBLOG(@"bash loaded from %@ main=%p", bashBinary, g_bashMain);
            } else {
                EBLOG(@"bash loaded but main missing: %s", dlerror() ?: "-");
            }
        } else {
            EBLOG(@"bash dlopen failed: %s", dlerror() ?: "-");
        }
    }
    // Procursus coreutils that login shells invoke during startup. Running the
    // real implementation beats reporting it missing: the shell then sees the
    // same terminal capabilities it expects.
    {
        NSString *dir = [KGHostBundlePath() stringByAppendingPathComponent:@"CoreutilsPayload"];
        NSString *binary = [dir stringByAppendingPathComponent:@"dircolors"];
        EBLOG(@"coreutils load begin path=%@ present=%d", binary,
              (int)[NSFileManager.defaultManager fileExistsAtPath:binary]);
        void *ch = dlopen(binary.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
        if (ch) {
            EBLOG(@"coreutils dlopen ok handle=%p", ch);
            void *mainFn = dlsym(ch, "main");
            EBLOG(@"coreutils dlsym main=%p err=%s", mainFn, dlerror() ?: "-");
            if (mainFn) {
                // A fresh guest image would normally get the spawn/exit and path
                // hooks here, but rebinding it during startup tears down the
                // host app (observed), so the tool runs on its stock libc. It
                // reads the process environment and writes to stdout, neither
                // of which needs the bridge.
                EBLOG(@"coreutils rebind skipped for startup safety");
                const char *names[] = {"dircolors", NULL};
                const char *dirs[] = {"/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/"};
                for (int i = 0; names[i]; i++)
                    for (int j = 0; j < 4; j++) {
                        char p[256];
                        snprintf(p, sizeof(p), "%s%s", dirs[j], names[i]);
                        KGExecBridgeRegister(p, mainFn);
                    }
                EBLOG(@"coreutils loaded from %@ main=%p", binary, mainFn);
            } else {
                EBLOG(@"coreutils loaded but main missing: %s", dlerror() ?: "-");
            }
        } else {
            EBLOG(@"coreutils dlopen failed: %s", dlerror() ?: "-");
        }
    }
    if (minishFn) KGExecBridgeRegister("/kagura/setup-sh", minishFn);
    // /bin/sh defaults to the in-process mini interpreter (fork-free multi-command scripts);
    // KAGURA_MINISH=0 falls back to dash (single-command scripts still work via its exec opt).
    void *shEntry = (minishFn && KGRGetenv("KAGURA_MINISH") == NULL) ? minishFn : (sh ?: (void *)minishFn);
    if (shEntry) {
        KGExecBridgeRegister("/bin/sh", shEntry);
        KGExecBridgeRegister("/var/jb/bin/sh", shEntry);
        if (dash) {
            KGExecBridgeRegister("/var/jb/usr/bin/dash", dash);
            KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dash", "dash_entry");
        }
        EBLOG(@"tools loaded: sh=%p dash=%p minish=%p entry=/bin/sh->%p", sh, dash, minishFn, shEntry);
    }
    // NewTerm (and other terminals) spawn /var/jb/usr/bin/login first and zsh in other
    // paths; the real binaries would be denied by the sandbox, so route them to the
    // in-process shell entries as aliases.
    if (shEntry) {
        // NewTerm and other terminal guests get the same upstream bash as SSH.
        void *interactiveShell = g_bashMain ? g_bashMain : shEntry;
        g_loginShellTarget = interactiveShell;
        // socketpair has no line discipline: use login's input-aware shell.
        g_zshShellTarget = interactiveShell;
        KGExecBridgeRegister("/var/jb/usr/bin/login", (void *)ebLoginShellEntry);
        KGExecBridgeRegister("/usr/bin/login", (void *)ebLoginShellEntry);
        KGExecBridgeRegister("/bin/login", (void *)ebLoginShellEntry);
        KGExecBridgeRegister("/var/jb/usr/bin/zsh", (void *)ebZshShellEntry);
        KGExecBridgeRegister("/var/jb/bin/zsh", (void *)ebZshShellEntry);
        EBLOG(@"registered login/zsh aliases (login->normalized %p zsh->normalized %p)",
              g_loginShellTarget, g_zshShellTarget);
    }
    // dpkg family (converted from source 1.22.6 into the same dylib)
    char *de = dlerror();
    void *mDpkg   = dlsym(h, "dpkg_main");
    void *mDpkgDeb    = dlsym(h, "dpkg_deb_main");
    void *mDpkgQuery  = dlsym(h, "dpkg_query_main");
    void *mDpkgTrig   = dlsym(h, "dpkg_trigger_main");
    void *mDpkgSplit  = dlsym(h, "dpkg_split_main");
    if (!mDpkg) EBLOG(@"dpkg dlsym err=%s fw=%@", de ?: "-", fw);
    if (mDpkg) {
        KGExecBridgeRegister("/bin/dpkg", mDpkg);
        KGExecBridgeRegister("/usr/bin/dpkg", mDpkg);
        KGExecBridgeRegister("/var/jb/usr/bin/dpkg", mDpkg);
        KGExecBridgeRegisterIsolated("/bin/dpkg", "dpkg_main");
        KGExecBridgeRegisterIsolated("/usr/bin/dpkg", "dpkg_main");
        KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg", "dpkg_main");
    } else {
        mDpkg = NULL;
    }
    if (mDpkgDeb) {
        KGExecBridgeRegister("/usr/bin/dpkg-deb", mDpkgDeb);
        KGExecBridgeRegister("/var/jb/usr/bin/dpkg-deb", mDpkgDeb);
        KGExecBridgeRegisterIsolated("/usr/bin/dpkg-deb", "dpkg_deb_main");
        KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-deb", "dpkg_deb_main");
    }
    if (mDpkgQuery) {
        KGExecBridgeRegister("/usr/bin/dpkg-query", mDpkgQuery);
        KGExecBridgeRegister("/var/jb/usr/bin/dpkg-query", mDpkgQuery);
        KGExecBridgeRegisterIsolated("/usr/bin/dpkg-query", "dpkg_query_main");
        KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-query", "dpkg_query_main");
    }
    if (mDpkgTrig) {
        KGExecBridgeRegister("/usr/bin/dpkg-trigger", mDpkgTrig);
        KGExecBridgeRegister("/var/jb/usr/bin/dpkg-trigger", mDpkgTrig);
        KGExecBridgeRegisterIsolated("/usr/bin/dpkg-trigger", "dpkg_trigger_main");
        KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-trigger", "dpkg_trigger_main");
    }
    if (mDpkgSplit) {
        KGExecBridgeRegister("/bin/dpkg-split", mDpkgSplit);
        KGExecBridgeRegister("/usr/bin/dpkg-split", mDpkgSplit);
        KGExecBridgeRegister("/var/jb/usr/bin/dpkg-split", mDpkgSplit);
        KGExecBridgeRegisterIsolated("/bin/dpkg-split", "dpkg_split_main");
        KGExecBridgeRegisterIsolated("/usr/bin/dpkg-split", "dpkg_split_main");
        KGExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-split", "dpkg_split_main");
    }
    EBLOG(@"dpkg registered: dpkg=%p deb=%p query=%p trig=%p split=%p", mDpkg, mDpkgDeb, mDpkgQuery, mDpkgTrig, mDpkgSplit);
    // busybox (vendored 1.36.1, main→busybox_main): register the applet multi-call binary
    // under its bootstrap paths so scripts can call /var/jb/bin/busybox <applet>.
    {
        NSString *bbPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"libBusyBox.dylib"];
        void *bh = dlopen(bbPath.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        if (!bh) { EBLOG(@"busybox dlopen err=%s", dlerror() ?: "-"); }
        void *mBusy = (void *)dlsym(bh ?: h, "busy_entry");
        if (mBusy) {
            KGExecBridgeRegister("/bin/busybox", mBusy);
            KGExecBridgeRegister("/usr/bin/busybox", mBusy);
            KGExecBridgeRegister("/var/jb/bin/busybox", mBusy);
            KGExecBridgeRegister("/var/jb/usr/bin/busybox", mBusy);
            EBLOG(@"busybox registered: %p", mBusy);
            // Register the applets bash pipelines actually call. The vendored busybox
            // exports one "<name>_main" per compiled applet; using that entry directly
            // is quieter than relying on argv[0] dispatch through busybox_main.
            const char *appletNames[] = {
                "tr", "cat", "grep", "head", "tail", "wc", "sort", "uniq", "cut",
                "seq", "sed", "tee", "find", "xargs", "basename", "dirname",
                "expr", "cmp", "diff", "du", "od", "ps", "pwd", "readlink",
                "mktemp", "hostname", "which", "tar", "gzip", "md5_sha1_sum",
                NULL
            };
            const char *dirs[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/" };
            for (int i = 0; appletNames[i]; i++) {
                // Use busy_entry, not the per-applet symbol: busybox's applet entry
                // points depend on the dispatcher initialising applet_name/argv.
                for (int j = 0; j < 4; j++) {
                    char p[256]; snprintf(p, sizeof(p), "%s%s", dirs[j], appletNames[i]);
                    KGExecBridgeRegister(p, mBusy);
                }
            }
        }
    }
    // The busybox dylib was dlopen'ed after the first bindfs C rebind; re-apply so its
    // open/stat/opendir/... GOT slots map /var/jb like the shell's do.
    {
        extern void KGBindfsRebindCNow(void);
        KGBindfsRebindCNow();
        EBLOG(@"bindfs rebinds re-applied after busybox");
    }
    // The sandbox denies process-fork, so the real /var/jb/usr/bin tools can never run, and the
    // vendored busybox lacks rm/cp/mv/ln/cat/ls. Sileo's setup spawns mkdir/chown/chmod/rm, so
    // register native in-process replacements last (they must win over any applet alias).
    KGExecBridgeRegisterBuiltinTools();
}

int KGExecBridgeActiveCount(void) {
    return atomic_load_explicit(&g_activeProcCount, memory_order_relaxed);
}

void KGExecBridgeCurrentStdio(int *inFd, int *outFd, int *errFd) {
    if (inFd) *inFd = tlsStdio[0];
    if (outFd) *outFd = tlsStdio[1];
    if (errFd) *errFd = tlsStdio[2];
}

int KGExecBridgePTYActive(void) {
    return atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0;
}

// Test hook: write bytes into the fake PTY master (simulates NewTerm's keyboard write).
int KGExecBridgeRawPtyWrite(const char *bytes) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master < 0 || !bytes) return -1;
    ssize_t n = write(master, bytes, strlen(bytes));
    EBLOG(@"raw pty write fd=%d bytes=%zd errno=%d", master, n, errno);
    return (int)n;
}

int KGExecBridgeRunSync(const char *path, char *const argv[], char *const envp[]) {
    KGExecBridgeStart();
    NSString *key = [NSString stringWithUTF8String:path ?: ""];
    NSValue *fn = [g_registered objectForKey:key];
    if (!fn) { errno = ENOENT; return -1; }
    pid_t pid = -1;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    int r = bridgeSpawn(&pid, path, &fa, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    if (r != 0) return -1;
    int st = 0;
    h_waitpid(pid, &st, 0);
    return WEXITSTATUS(st);
}

// File actions are process-wide (the in-process "child" is a thread), so captured runs
// must be serialized and the host's stdio restored when the guest exits.
static KGExecutionLease g_capturedRunLease = KG_EXECUTION_LEASE_INITIALIZER;
// Human-readable description of the job holding the lease, for diagnostics only.
static char g_capturedRunOwner[256];
static pthread_mutex_t g_capturedShellLock = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_capturedShellPid = -1;
static uint64_t g_capturedShellToken;

static int ebRunCaptured(const char *path, char *const argv[], char *const envp[],
                         int inFd, int outFd, int errFd, int waitForLease) {
    KGExecBridgeStart();
    if (outFd < 0 || errFd < 0) { errno = EBADF; return -1; }
    uint64_t token = KGExecutionLeaseAcquire(&g_capturedRunLease, waitForLease);
    if (!token) {
        EBLOG(@"captured run busy: owner=%s (requested %s)", g_capturedRunOwner, path ?: "-");
        return -1;
    }
    snprintf(g_capturedRunOwner, sizeof(g_capturedRunOwner), "run:%s", path ?: "-");
    int savedOut = dup(1), savedErr = dup(2);
    if (savedOut < 0 || savedErr < 0) {
        int saved = errno;
        if (savedOut >= 0) close(savedOut);
        if (savedErr >= 0) close(savedErr);
        KGExecutionLeaseRelease(&g_capturedRunLease, token); errno = saved; return -1;
    }
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    if (inFd >= 0) KGExecBridgeFaAddDup2(&fa, inFd, 0);
    else KGExecBridgeFaAddOpen(&fa, 0, "/dev/null", O_RDONLY, 0);
    KGExecBridgeFaAddDup2(&fa, outFd, 1);
    KGExecBridgeFaAddDup2(&fa, errFd, 2);
    KGExecBridgeFaAddClose(&fa, outFd);
    KGExecBridgeFaAddClose(&fa, errFd);
    pid_t pid = -1;
    int r = KGExecBridgePosixSpawn(&pid, path, &fa, NULL, argv, envp);
    KGExecBridgeFaDestroy(&fa);
    int status = 0;
    int waited = -1, waitError = 0;
    if (r == 0) {
        do { waited = KGExecBridgeWaitPid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited < 0) waitError = errno;
    }
    if (savedOut >= 0) { dup2(savedOut, 1); close(savedOut); }
    if (savedErr >= 0) { dup2(savedErr, 2); close(savedErr); }
    KGExecutionLeaseRelease(&g_capturedRunLease, token);
    g_capturedRunOwner[0] = 0;
    if (r != 0) { errno = r; return -1; }
    if (waited < 0) { errno = waitError; return -1; }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

int KGExecBridgeRunCaptured(const char *path, char *const argv[], char *const envp[], int outFd, int errFd) {
    return ebRunCaptured(path, argv, envp, -1, outFd, errFd, 1);
}

int KGExecBridgeSpawnShell(const char *path, char *const argv[], char *const envp[],
                           int *inFd, int *outFd, int *errFd, pid_t *pid) {
    KGExecBridgeStart();
    if (!path || !pid || !inFd || !outFd || !errFd) { errno = EINVAL; return EINVAL; }
    *inFd = *outFd = *errFd = -1; *pid = -1;
    uint64_t token = KGExecutionLeaseAcquire(&g_capturedRunLease, 0);
    if (!token) {
        EBLOG(@"shell start busy: owner=%s", g_capturedRunOwner);
        errno = EBUSY;
        return EBUSY;
    }
    snprintf(g_capturedRunOwner, sizeof(g_capturedRunOwner), "shell");
    int pin[2] = {-1, -1}, pout[2] = {-1, -1}, perr[2] = {-1, -1};
    if (pipe(pin) || pipe(pout) || pipe(perr)) {
        int saved = errno;
        if (pin[0] >= 0) { close(pin[0]); close(pin[1]); }
        if (pout[0] >= 0) { close(pout[0]); close(pout[1]); }
        if (perr[0] >= 0) { close(perr[0]); close(perr[1]); }
        KGExecutionLeaseRelease(&g_capturedRunLease, token);
        errno = saved;
        return saved;
    }
    // Keep private handles: the spawn's shadow close actions are skipped for
    // in-process fds, but handing the caller the same descriptor the runner may
    // close would make bash see stdin EOF before the first command.
    int holdIn = dup(pin[1]), holdOut = dup(pout[0]), holdErr = dup(perr[0]);
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    KGExecBridgeFaAddDup2(&fa, pin[0], 0);
    KGExecBridgeFaAddDup2(&fa, pout[1], 1);
    KGExecBridgeFaAddDup2(&fa, perr[1], 2);
    KGExecBridgeFaAddClose(&fa, pin[1]);
    KGExecBridgeFaAddClose(&fa, pout[0]);
    KGExecBridgeFaAddClose(&fa, perr[0]);
    pid_t child = -1;
    int r = KGExecBridgePosixSpawn(&child, path, &fa, NULL, argv, envp);
    KGExecBridgeFaDestroy(&fa);
    if (r == 0 && child <= 0) r = ECHILD;
    close(pin[0]); close(pout[1]); close(perr[1]);
    close(pin[1]); close(pout[0]); close(perr[0]);
    if (r != 0) {
        if (holdIn >= 0) close(holdIn);
        if (holdOut >= 0) close(holdOut);
        if (holdErr >= 0) close(holdErr);
        KGExecutionLeaseRelease(&g_capturedRunLease, token);
        errno = r;
        return r;
    }
    pthread_mutex_lock(&g_capturedShellLock);
    g_capturedShellPid = child; g_capturedShellToken = token;
    pthread_mutex_unlock(&g_capturedShellLock);
    *inFd = holdIn;
    *outFd = holdOut;
    *errFd = holdErr;
    *pid = child;
    EBLOG(@"shell spawn pid=%d in=%d out=%d err=%d", child, *inFd, *outFd, *errFd);
    return 0;
}

int KGExecBridgeSpawnBashShell(int *inFd, int *outFd, int *errFd, pid_t *pid) {
    KGExecBridgeStart();
    if (!g_bashMain) { errno = ENOEXEC; return ENOEXEC; }
    const char *shell = "/var/jb/bin/bash";
    // Not interactive: with a pipe bash would echo the line again on top of the
    // SSH layer's own echo. The SSH layer prints its own prompt instead.
    char *argv[] = { (char *)"bash", (char *)"--noprofile", (char *)"--norc", NULL };
    char *envp[] = {
        (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/local/bin:/var/jb/bin:/var/jb/usr/sbin",
        (char *)"HOME=/var/mobile",
        (char *)"TERM=xterm-256color",
        (char *)"BASH_ENV=",
        (char *)"ENV=",
        (char *)"PS1=",
        NULL
    };
    return KGExecBridgeSpawnShell(shell, argv, envp, inFd, outFd, errFd, pid);
}

void KGExecBridgeShellClose(pid_t pid) {
    (void)KGExecBridgeShellWait(pid);
}

int KGExecBridgeShellWait(pid_t pid) {
    pthread_mutex_lock(&g_capturedShellLock);
    uint64_t token = pid > 0 && pid == g_capturedShellPid ? g_capturedShellToken : 0;
    if (token) { g_capturedShellToken = 0; g_capturedShellPid = -1; }
    pthread_mutex_unlock(&g_capturedShellLock);
    if (!token) { errno = ECHILD; return -1; } // Stale cleanup must not release a new shell.
    int status = 0;
    int result;
    do { result = KGExecBridgeWaitPid(pid, &status, 0); } while (result < 0 && errno == EINTR);
    int saved = errno;
    KGExecutionLeaseRelease(&g_capturedRunLease, token);
    g_capturedRunOwner[0] = 0;
    if (result < 0) { errno = saved; return -1; }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    errno = ECHILD; return -1;
}

int KGSSHRunShellCommand(const char *command, int outFd, int errFd) {
    return KGSSHRunShellCommandWithInput(command, -1, outFd, errFd);
}

static const char *ebSessionMapPath(void *context, const char *guestPath, int create,
                                    char *buffer, size_t size) {
    (void)context;
    return guestPath ? KGBindfsMapPath(guestPath, buffer, size, create) : NULL;
}

int KGExecBridgeRunVirtualCommand(const char *commandLine, const char *currentDirectory,
                                  int inFd, int outFd, int errFd, int *exitStatus) {
    KGExecBridgeStart();
    ebInstallSessionResolvers();
    static dispatch_once_t imageOnce;
    dispatch_once(&imageOnce, ^{ KGVirtualSessionSetImageResolver(ebResolveSessionImage, NULL, ebReleaseSessionImage); });
    // Mirror the legacy guest environment: apt reads its config through
    // APT_CONFIG (written by KGAPTPayloadInstall) and dpkg needs the rootless DB.
    const char *aptConfig = getenv("APT_CONFIG");
    char aptConfigEntry[2048];
    aptConfigEntry[0] = 0;
    if (aptConfig && aptConfig[0]) snprintf(aptConfigEntry, sizeof(aptConfigEntry), "APT_CONFIG=%s", aptConfig);
    char *envp[] = {
        (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/local/bin:/var/jb/bin:/var/jb/usr/sbin",
        (char *)"HOME=/var/mobile",
        (char *)"TERM=xterm-256color",
        (char *)"DPKG_ADMINDIR=/var/jb/var/lib/dpkg",
        (char *)"DEBIAN_FRONTEND=noninteractive",
        aptConfigEntry[0] ? aptConfigEntry : (char *)"APT_CONFIG=",
        NULL
    };
    KGVirtualSession *session = KGVirtualSessionCreate(envp);
    if (!session) return -1;
    KGVirtualSessionSetPathMapper(session, ebSessionMapPath, NULL);
    if (currentDirectory && currentDirectory[0] &&
        KGVirtualSessionSetCwd(session, currentDirectory) < 0) {
        int saved = errno; KGVirtualSessionDestroy(session); errno = saved; return -1;
    }
    int result = KGVirtualCommandRun(session, commandLine, inFd, outFd, errFd, exitStatus);
    int saved = errno;
    KGVirtualSessionDestroy(session);
    errno = saved;
    // Opt-in diagnostics only: classify the outcome, never log the command text
    // (it can contain paths or user data).
    if (KGRGetenv("KAGURA_VCMD_LOG")) {
        const char *outcome = result == 0 ? "session"
            : (saved == EINVAL || saved == ENOENT || saved == ENOTSUP) ? "fallback" : "error";
        NSLog(@"[vcmd] %s errno=%d", outcome, saved);
    }
    return result;
}

int KGSSHRunShellCommandWithInput(const char *command, int inFd, int outFd, int errFd) {
    KGExecBridgeStart();
    if (!g_bashMain) { errno = ENOEXEC; return -1; }
    const char *shell = "/var/jb/bin/bash";
    char *argv[] = { (char *)shell, (char *)"-c", (char *)command, NULL };
    // KAGURA_HOME/TMPDIR let the remote side reach the host's own container and
    // kagura.log directly; path-free variables avoid directory globbing, which
    // stalls the captured run for minutes on this sandbox.
    char kaguraHome[512] = "KAGURA_HOME=";
    char tmpdir[512] = "TMPDIR=";
    const char *home = getenv("HOME");
    const char *tmp = getenv("TMPDIR");
    strlcat(kaguraHome, home ? home : "/var/mobile", sizeof(kaguraHome));
    strlcat(tmpdir, tmp ? tmp : "/tmp", sizeof(tmpdir));
    char *envp[] = {
        (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/local/bin:/var/jb/bin:/var/jb/usr/sbin",
        (char *)"HOME=/var/mobile",
        (char *)"TERM=xterm-256color",
        (char *)"BASH_ENV=",
        (char *)"ENV=",
        kaguraHome,
        tmpdir,
        NULL
    };
    return ebRunCaptured(shell, argv, envp, inFd, outFd, errFd, 0);
}
