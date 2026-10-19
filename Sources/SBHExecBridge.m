//
//  SBHExecBridge.m
//  SBHost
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
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/getsect.h>
#import <ptrauth.h>
#import <os/log.h>
#import <pthread.h>
#import <signal.h>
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

#import "SBHExecBridge.h"
#import "litehook/src/litehook.h"

extern char **environ;

static int shebangResolve(const char *path, char *const argv[], char **interpPath, char ***outArgv);

extern const char *SBHBindfsRoot(void);
extern const char *SBHBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
static char *(*o_getenv)(const char *);                    // real getenv (defined below)

static void EBLOG(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void SBHScheduleSpawnHookCountSamples(void);
static void EBLOG(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    os_log(OS_LOG_DEFAULT, "[exec] %{public}@", s);
    // also append to a file for reliable capture (idevicesyslog drops lines under load).
    // NOTE: getenv is hooked; inside a guest thread it only consults that guest's envp,
    // so always go through the ORIGINAL getenv here.
    static char eblogPath[420];
    static int tried = 0;
    if (!tried) {
        tried = 1;
        const char *e = o_getenv ? o_getenv("SBHOST_EBLOG") : getenv("SBHOST_EBLOG");
        if (e && e[0]) snprintf(eblogPath, sizeof(eblogPath), "%s", e);
        else if (SBHBindfsRoot) snprintf(eblogPath, sizeof(eblogPath), "%s/eblog.txt", SBHBindfsRoot());
    }
    if (eblogPath[0]) {
        char mp[520];
        const char *q = SBHBindfsMapPath(eblogPath, mp, sizeof(mp), 1);
        int fd = open(q, O_WRONLY | O_CREAT | O_APPEND, 0666);
        if (fd >= 0) {
            const char *line = s.UTF8String;
            ssize_t ign1 = write(fd, line, strlen(line));
            ssize_t ign2 = write(fd, "\n", 1);
            (void)ign1; (void)ign2;
            close(fd);
        }
    }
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
} EBProc;

static NSMutableArray<NSValue *> *g_procs;   // NSValue(pointer to EBProc)
static pthread_mutex_t g_procsLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t g_tlsProc;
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

// Registered programs: logical path -> main fn
static NSMutableDictionary<NSString *, NSValue *> *g_registered;

// Isolated programs: logical path -> symbol name. Each spawn of an isolated guest copies
// the tool dylib to a fresh temp file and dlopen()s it, so guest globals (dpkg's option
// tables, dash's state) are private per "process" - the in-process substitute for fork().
static NSMutableDictionary<NSString *, NSString *> *g_isolated;
static NSString *g_toolsPath;      // SBHTools binary path (copy source)
static NSString *SBHToolsFrameworkPath(void); // fwd: defined near LoadBundledTools

// Bindfs root (extern from main.m); "/var/jb/..." maps here for real file access.
extern const char *SBHBindfsRoot(void);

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
    const char *root = SBHBindfsRoot();
    char prefix[1024];
    snprintf(prefix, sizeof(prefix), "%s/var/jb", root ? root : "");
    char pathVar[1400], adminVar[1200], homeVar[1200], shellVar[1200], rootVar[1200];
    snprintf(pathVar,  sizeof(pathVar),  "PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/var/jb/usr/local/bin");
    /* Bindfs-absolute: every guest path resolves through the SBHBindfsMapPath
     * mapping (and the bundled bootstrap fallback for reads), so dpkg and its
     * children all see the same database no matter which real container path
     * backs it at runtime. */
    snprintf(adminVar, sizeof(adminVar), "DPKG_ADMINDIR=%s", "/var/jb/var/lib/dpkg");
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
    char **out = (char **)calloc((size_t)n + 7, sizeof(char *));
    int k = 0;
    for (int i = 0; i < n; i++) {
        if (strncmp(envp[i], "PATH=", 5) == 0) continue;
        if (strncmp(envp[i], "DPKG_ADMINDIR=", 14) == 0) continue;
        if (strncmp(envp[i], "HOME=", 5) == 0) continue;
        if (strncmp(envp[i], "SHELL=", 6) == 0) continue;
        if (strncmp(envp[i], "DPKG_ROOT=", 10) == 0) continue;
        out[k++] = strdup(envp[i]);   // own every string: the record is freed at reap time
    }
    out[k++] = strdup(pathVar);
    out[k++] = strdup(adminVar);
    out[k++] = strdup(homeVar);
    out[k++] = strdup(shellVar);
    out[k++] = strdup(rootVar);
    out[k] = NULL;
    return out;
}

static void signalVirtualProcSources(pid_t pid);

static void ebResetPtyTranslation(void) {
    atomic_store_explicit(&g_ptyPrevCR, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ptyPendingLF, 0, memory_order_relaxed);
}

static void finishProc(EBProc *p, int status) {
    pthread_mutex_lock(&p->lock);
    p->status = status;
    p->done = 1;
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->lock);
    atomic_fetch_sub_explicit(&g_activeProcCount, 1, memory_order_relaxed);
    (void)pthread_setspecific(g_tlsProc, NULL);
    signalVirtualProcSources(p->vpid);
    if (atomic_load_explicit(&g_fakePtyVirtualPid, memory_order_relaxed) == p->vpid) {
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
    EBLOG(@"proc %d finished status=%#x", p->vpid, status);
}

typedef struct { int fd; int saved; } EBSavedFd;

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
            const char *cq = SBHBindfsMapPath(a->path, cp, sizeof(cp), 1);
            if (chdir(cq) != 0) EBLOG(@"apply chdir %s -> %s errno=%d", a->path ?: "", cq, errno);
            continue;
        }
        int target = a->fd;
        int already = 0;
        for (int j = 0; j < nSaved; j++) { if (saved[j].fd == target) { already = 1; break; } }
        if (!already) {
            int sd = dup(target);
            if (sd >= 0) {
                saved = (EBSavedFd *)realloc(saved, sizeof(EBSavedFd) * (size_t)(nSaved + 1));
                saved[nSaved++] = (EBSavedFd){ .fd = target, .saved = sd };
            }
        }
        if (a->type == 1) {                     // open
            // Explicit bindfs mapping: the main executable's own open() is NOT reliably
            // intercepted (direct binds), so resolve the guest path ourselves.
            char mp[1024];
            const char *q = SBHBindfsMapPath(a->path, mp, sizeof(mp), (a->oflag & O_CREAT) != 0);
            EBLOG(@"apply open attempt fd=%d path=%s q=%s oflag=%o", target, a->path ?: "", q, a->oflag);
            int fd = open(q, a->oflag, a->mode);
            if (fd >= 0) {
                if (fd != target) { dup2(fd, target); close(fd); }
                EBLOG(@"apply open fd=%d -> %s fd=%d errno=%d", target, q, fd, errno);
            } else {
                EBLOG(@"action open %@ failed errno=%d", [NSString stringWithUTF8String:q], errno);
            }
        } else if (a->type == 2) {              // dup2
            int rv = dup2(a->newfd, target);
            EBLOG(@"apply dup2 %d -> %d rv=%d errno=%d", a->newfd, target, rv, errno);
        } else if (a->type == 3) {              // close: SKIPPED. In a real spawn the child's
            // closes are private to its own fd table; here fds are shared with the host, and
            // closing (e.g. the read end of dpkg's capture pipe) would destroy the parent's
            // only copy. Extra open fds on a guest are harmless; EOF arrives when the guest
            // finishes and the runner restores the saved fds.
            EBLOG(@"skip close of fd %d for proc %d", target, p->vpid);
        }
        // type 4 (inheritfd): inherited as-is, nothing to do
    }
    *nSavedOut = nSaved;
    return saved;
}

static void restoreActions(EBSavedFd *saved, int nSaved, int changedCwd, const char *cwdBackup) {
    for (int i = 0; i < nSaved; i++) { dup2(saved[i].saved, saved[i].fd); close(saved[i].saved); }
    free(saved);
    if (changedCwd && cwdBackup[0]) chdir(cwdBackup);
}

// ------------------------------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------------------------------

static void *runnerMain(void *arg) {
    EBProc *p = (EBProc *)arg;
    (void)pthread_setspecific(g_tlsProc, p);

    char cwdBackup[1024] = {0};
    int changedCwd = 0, nSaved = 0;
    EBSavedFd *saved = applyActions(p, &nSaved, &changedCwd, cwdBackup);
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
            int ret = ((MainFn)p->mainFn)(p->argc, p->argv, p->envp);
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

    restoreActions(saved, nSaved, changedCwd, cwdBackup);
    finishProc(p, exitStatus);
    return NULL;                                // record is freed at reap time
}

// ------------------------------------------------------------------------------------------
// Hooks
// ------------------------------------------------------------------------------------------

static int bridgeSpawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    NSString *key = [NSString stringWithUTF8String:path ?: "(null)"];
    // Isolated paths (dpkg family) take precedence: each spawn must get a fresh
    // dlopen'd copy, otherwise shared globals (fsys hash, pkg hash) leak across
    // sequential runs and corrupt them (observed: 'X1...' fsys nodes + status
    // "multiple non-coinstallable instances" on the 2nd dpkg -i in one process).
    NSString *isolatedSym = g_isolated ? [g_isolated objectForKey:key] : nil;
    EBProc *p = NULL;   // filled by either spawn path below
    NSValue *fn = isolatedSym ? nil : [g_registered objectForKey:key];
    // Fallback: registered under the bindfs-absolute path.
    if (!isolatedSym && !fn) {
        // Bare-name fallback: dpkg spawns its helpers ("dpkg-query", "tar", ...) with a
        // bare command name. Resolve it against the registered bootstrap paths.
        if (!strchr(path ?: "", '/')) {
            static const char *cands[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/", NULL };
            for (int i = 0; !fn && cands[i]; i++) {
                char cand[512]; snprintf(cand, sizeof(cand), "%s%s", cands[i], path ?: "");
                fn = [g_registered objectForKey:[NSString stringWithUTF8String:cand]];
            }
        }
        const char *root = SBHBindfsRoot();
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
        // build step places SBHToolsEpoch{1..N}.dylib copies in Frameworks/ and we
        // rotate among them; dlclose at reap lets the next guest re-dlopen that slot
        // as a fully fresh image, so N slots handle N concurrent guests.
        NSString *sym = isolatedSym;
        static int g_epochSlot = 0;
        enum { SBH_EPOCH_N = 6 };
        if (sym && g_toolsPath) {
            int slot = (1 + ((++g_epochSlot) % SBH_EPOCH_N));
            NSString *copy = [[SBHToolsFrameworkPath() stringByDeletingLastPathComponent]
                stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"SBHToolsEpoch%d.dylib", slot]];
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
            // the real posix_spawn returns before the child starts; the fresh copy's file must
            // stay until the guest exits, so keep it referenced and do not preload it away
            EBLOG(@"isolated guest %@ copy=%p (globals fresh)", key, copy);
            p = (EBProc *)calloc(1, sizeof(EBProc));
            p->vpid = g_nextPid++;
            pthread_mutex_init(&p->lock, NULL);
            pthread_cond_init(&p->cond, NULL);
            pthread_mutex_init(&p->applyLock, NULL);
            pthread_cond_init(&p->applyCond, NULL);
            p->appliedFlag = 0;
            p->mainFn = mainFn;
            p->guestHandle = h;
            p->guestCopy = strdup(copy.fileSystemRepresentation);
            p->path = strdup(path ?: "");
            int n = 0; while (argv && argv[n]) n++;
            p->argc = n;
            p->argv = (char **)calloc((size_t)n + 1, sizeof(char *));
            for (int i = 0; i < n; i++) p->argv[i] = strdup(argv[i] ?: "");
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
        // Not converted (yet). If the caller exec'd a #!/bin/sh script (dpkg maintainer
        // scripts), rewrite to the registered interpreter and retry the lookup once.
        char *interpPath = NULL; char **interpArgv = NULL;
        if (shebangResolve(path, argv, &interpPath, &interpArgv)) {
            EBLOG(@"spawn shebang %s -> %s", path ?: "(null)", interpPath);
            return bridgeSpawn(pid, interpPath, fa, attr, interpArgv, envp);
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
        return st;
    }

    // Non-isolated registered guest: direct main pointer from the registry.
    p = (EBProc *)calloc(1, sizeof(EBProc));
    BOOL isPTYLogin = (atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0 &&
                       [key isEqualToString:@"/var/jb/usr/bin/login"]);
    p->vpid = isPTYLogin ? getpid() : g_nextPid++;
    if (isPTYLogin)
        atomic_store_explicit(&g_fakePtyVirtualPid, p->vpid, memory_order_relaxed);
    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->cond, NULL);
    pthread_mutex_init(&p->applyLock, NULL);
    pthread_cond_init(&p->applyCond, NULL);
    p->appliedFlag = 0;
    p->mainFn = [fn pointerValue];
    p->path = strdup(path ?: "");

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
        if (o_getenv && o_getenv("SBHOST_SPAWN_DEBUG"))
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
        if (o_getenv && o_getenv("SBHOST_SPAWN_DEBUG"))
            NSLog(@"[spawndbg] posix_spawnp path=%s argc=%d", path ?: "(null)", an);
        EBLOG(@"hit posix_spawnp path=%s argc=%d", path ?: "(null)", an);
    }
    return bridgeSpawn(pid, path, fa, attr, argv, envp);
}

static void SBHIgnoreSigpipe(void) {
    struct sigaction sa = {0};
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGPIPE, &sa, NULL);
}

static int h_openpty(int *amaster, int *aslave, char *name,
                     struct termios *termp, struct winsize *winp) {
    uint64_t hit = atomic_fetch_add_explicit(&g_openptyHookHits, 1, memory_order_relaxed) + 1;
    if (o_getenv && o_getenv("SBHOST_TERMINAL_SHELL_DISABLED")) {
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
            // the write return EPIPE instead of terminating SBHost.
            pthread_once(&g_sigpipeOnce, SBHIgnoreSigpipe);
            *amaster = pair[0];
            *aslave = pair[1];
            atomic_store_explicit(&g_fakePtyMaster, pair[0], memory_order_relaxed);
            atomic_store_explicit(&g_fakePtySlave, pair[1], memory_order_relaxed);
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
            const char *colsEnv = o_getenv ? o_getenv("SBHOST_PTY_COLS") : NULL;
            const char *rowsEnv = o_getenv ? o_getenv("SBHOST_PTY_ROWS") : NULL;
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

static int h_isatty(int fd) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (master >= 0 && (fd == master || fd == slave)) return 1;
    if (master >= 0 &&
        atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed) &&
        (fd == 0 || fd == 1 || fd == 2)) return 1;
    return o_isatty ? o_isatty(fd) : 0;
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
        o_getenv && o_getenv("SBHOST_PTY_DEBUG")) {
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
    return o_ioctl ? o_ioctl(fd, request, arg) : -1;
}

static int h_close(int fd) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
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
    int savedErrno = errno;
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (fd == master || fd == slave)
        EBLOG(@"fake-pty close fd=%d result=%d errno=%d side=%s", fd, result, savedErrno,
              fd == master ? "master" : "slave");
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

    if (o_getenv && o_getenv("SBHOST_PTY_DEBUG")) {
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
                if (o_getenv && o_getenv("SBHOST_PTY_DEBUG"))
                    EBLOG(@"pty out (1-byte split): \\r then \\n");
                pthread_mutex_unlock(&g_ptyTranslateLock);
                return 1;
            }
            out[k++] = '\r';
        }
        out[k++] = c;
        atomic_store_explicit(&g_ptyPrevCR, c == '\r', memory_order_relaxed);
    }
    if (o_getenv && o_getenv("SBHOST_PTY_DEBUG")) {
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
    ssize_t got = rawRead(fd, buf, nbyte);
    if (got <= 0 || fd != 0) return got;
    if (!atomic_load_explicit(&g_fakePtySessionActive, memory_order_relaxed)) return got;
    char *bytes = (char *)buf;
    for (ssize_t i = 0; i < got; i++) if (bytes[i] == '\r') bytes[i] = '\n';
    int slave = atomic_load_explicit(&g_fakePtySlave, memory_order_relaxed);
    if (slave >= 0) {
        char *echo = (char *)malloc((size_t)got * 2 + 2);
        if (echo) {
            size_t k = 0;
            for (ssize_t i = 0; i < got; i++) {
                if (bytes[i] == '\n' && (i == 0 || bytes[i - 1] != '\r')) echo[k++] = '\r';
                echo[k++] = bytes[i];
            }
            if (rawWrite) rawWrite(slave, echo, k);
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
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master >= 0 && fd == master)
        return ebPtyMasterRead(fd, buf, nbyte, ebRawReadSyscall);
    return ebPtyInputTranslate(fd, buf, nbyte, ebRawReadSyscall, ebRawWriteSyscall);
}

static ssize_t h_write_nocancel(int fd, const void *buf, size_t nbyte) {
    return eb_syscall(4 /* SYS_write */, fd, (long)buf, (long)nbyte);
}

static ssize_t h_read(int fd, void *buf, size_t nbyte) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master >= 0 && fd == master)
        return ebPtyMasterRead(fd, buf, nbyte, o_read ? o_read : read);
    return ebPtyInputTranslate(fd, buf, nbyte,
                               o_read ? o_read : read,
                               o_write ? o_write : write);
}

// Output translation now happens on the master read (see ebPtyMasterRead), so direct
// write(2) calls pass through untouched. This keeps a CRLF split across two writes
// from being expanded twice.
static ssize_t h_write(int fd, const void *buf, size_t nbyte) {
    return o_write ? o_write(fd, buf, nbyte) : write(fd, buf, nbyte);
}

static EBProc *findProc(pid_t pid);

// Real posix_spawn applies the file actions before returning. Our in-process
// runners apply them asynchronously on the runner thread, so a parent that goes
// straight to reading the (action-created) temp file would race and see it
// missing/empty. Guests that need that ordering wait here.
void SBHExecBridgeWaitProcApplied(pid_t pid) {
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
    uint64_t hit = atomic_fetch_add_explicit(&g_waitpidHookHits, 1, memory_order_relaxed) + 1;
    if (hit <= 32)
        EBLOG(@"hit waitpid count=%llu pid=%d options=%#x virtual=%d",
              (unsigned long long)hit, (int)pid, options, pid > 0 && findProc(pid) != NULL);
    if (pid > 0) {
        EBProc *p = findProc(pid);
        if (p) {
            if (p->reaped) { errno = ECHILD; return -1; }
            if (!waitStatus(p, status, options)) return 0;
            removeAndFreeProc(p);
            return pid;
        }
    } else if (pid == -1) {
        EBProc *p = NULL;
        pthread_mutex_lock(&g_procsLock);
        for (NSValue *v in g_procs) {
            EBProc *q = (EBProc *)[v pointerValue];
            if (!q->reaped) {
                if (!p || q->done) p = q;
                if (q->done) break;
            }
        }
        pthread_mutex_unlock(&g_procsLock);
        if (p) {
            int consumed = waitStatus(p, status, options);
            if (!consumed) return 0;            // WNOHANG, still running
            pid_t resultPid = p->vpid;
            removeAndFreeProc(p);
            return resultPid;
        }
    }
    return o_waitpid ? o_waitpid(pid, status, options) : -1;
}

static pid_t h_wait(int *status) { return h_waitpid(-1, status, 0); }

static int h_kill(pid_t pid, int sig) {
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
    return o_kill ? o_kill(pid, sig) : -1;
}

static void guestFinishFromHook(EBProc *p, int status) {
    p->status = status;             // the runner publishes exactly once after the unwind
    // The longjmp skips the C runtime's atexit flush: stdio streams with pending output
    // (dash's redirected stdout etc.) would lose their buffers. Flush everything now.
    fflush(NULL);
    longjmp(p->jmp, 3);
}

static void h_exit(int code) {
    EBProc *p = tlsProc();
    if (p && p->jmpArmed) guestFinishFromHook(p, code << 8);
    if (o_exit) o_exit(code);
    _exit(code);
}
static void h__exit(int code) {
    EBProc *p = tlsProc();
    if (p && p->jmpArmed) guestFinishFromHook(p, code << 8);
    if (o__exit) o__exit(code);
}

static void h_abort(void) {
    EBProc *p = tlsProc();
    if (p && p->jmpArmed) {
        EBLOG(@"guest abort -> proc %d", p->vpid);
        guestFinishFromHook(p, (SIGABRT << 8) | 0x80);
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
    int fd = open(path, O_RDONLY);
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
    static char shReplacement[] = "/var/jb/usr/bin/dash";
    if (strcmp(interp, "/bin/sh") == 0 || strcmp(interp, "/var/jb/bin/sh") == 0 ||
        strcmp(interp, "/usr/bin/sh") == 0) {
        if ([g_registered objectForKey:[NSString stringWithUTF8String:shReplacement]])
            interp = shReplacement; else arg = NULL;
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

// NewTerm launches login with platform-specific flags that are not shell-script paths.
// minish's normal argv parser treats argv[1] as a script, exits 127, and NewTerm reports
// that the terminal shell quit. Normalize login/zsh invocations to an interactive argv.
static int ebLoginShellEntry(int argc, char **argv, char **envp) {
    EBLOG(@"login shell normalized argc=%d argv1=%s", argc,
          (argc > 1 && argv && argv[1]) ? argv[1] : "(none)");
    if (!g_loginShellTarget) return 127;
    char *shellArgv[] = { (char *)"-sh", NULL };
    clearerr(stdin); clearerr(stdout); clearerr(stderr);
    return ((EBToolMainFn)g_loginShellTarget)(1, shellArgv, envp);
}

static int ebZshShellEntry(int argc, char **argv, char **envp) {
    EBLOG(@"zsh shell normalized argc=%d argv1=%s", argc,
          (argc > 1 && argv && argv[1]) ? argv[1] : "(none)");
    if (!g_zshShellTarget) return 127;
    char *shellArgv[] = { (char *)"zsh", NULL };
    clearerr(stdin); clearerr(stdout); clearerr(stderr);
    return ((EBToolMainFn)g_zshShellTarget)(1, shellArgv, envp);
}

// ------------------------------------------------------------------------------------------
// Install
// ------------------------------------------------------------------------------------------

// Load the bundled tool framework. Declared here so onceInit can call it (implementation
// is after the hooks section).
static void SBHExecBridgeLoadBundledTools(void);

static void onceInit(void) {
    // Cross-image guard: the bridge is also compiled into SBHTools (and its epoch copies).
    // When an epoch copy re-runs its own onceInit, the litehook hooks (which live in the
    // FIRST copy) are already armed, and re-arming would swap hooks to a copy whose
    // symbols may not be safe to strip-rebind twice. Registration tables belong to the
    // first copy only. The env marker is shared process-wide, so any later copy sees it.
    if (getenv("SBH_EB_INIT_DONE")) {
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
    if (faOpen)  litehook_rebind_symbol(NULL, faOpen,  (void *)h_fa_open,  NULL);
    if (faDup2)  litehook_rebind_symbol(NULL, faDup2,  (void *)h_fa_dup2,  NULL);
    if (faClose) litehook_rebind_symbol(NULL, faClose, (void *)h_fa_close, NULL);
    if (faChdir) {
        litehook_rebind_symbol(NULL, faChdir, (void *)h_fa_chdir, NULL);
    } else {
        EBLOG(@"posix_spawn_file_actions_addchdir_np NOT PRESENT on this OS");
    }

    // Post-load: rebind spawn family on the GUEST image too. NewTerm's Process() calls the
    // parent before our shim has a chance to see it; the earlier SBHExecBridgeStart only
    // rebinds images loaded up to that point. (Called after invokeAppMain / guest bundle
    // dlopen completes.)
    if (getenv("SBHOST_SPAWN_PROBE")) {
        typedef int (*SP_t)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const[], char *const[]);
        extern void *SBHSym(const char *name);
        SP_t ps = (SP_t)SBHSym("posix_spawn");
        if (ps) {
            litehook_rebind_symbol(NULL, (void *)ps, (void *)h_posix_spawn, NULL);
        }
    }
    SBHExecBridgeLoadBundledTools();
    setenv("SBH_EB_INIT_DONE", "1", 1);
    {
        char marker[96];
        snprintf(marker, sizeof(marker), "SESSION MARKER pid=%d (early=1)", getpid());
        EBLOG(@"%@", @(marker));
    }
    EBLOG(@"exec bridge installed (spawn/waitpid/wait/exit/_exit/abort/getenv/execve/execvp/fa)");
}

void SBHExecBridgeStart(void) { pthread_once(&g_once, onceInit); }

// Diagnostic + fix: after a guest image is loaded, explicitly rebind the spawn family
// inside THAT image and report how many of its GOT entries actually referenced
// posix_spawn. The global add-image callback should already have covered this, but the
// NewTerm shell spawn was never observed hitting the hook — this both repairs and
// measures it. Pass any code address belonging to the guest (e.g. its delegate class).
static long ebCountPtrInImage(const struct mach_header_64 *mh, const void *target,
                              uint32_t *sectionCount, uint64_t *slotCount) {
    if (!mh || mh->magic != MH_MAGIC_64) return -1;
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

void SBHExecBridgeRebindGuestImage(void *anyAddrInGuest) {
    SBHExecBridgeStart();
    Dl_info di = {};
    if (!anyAddrInGuest || dladdr(anyAddrInGuest, &di) == 0 || !di.dli_fname) {
        EBLOG(@"guest rebind: no image for addr %p", anyAddrInGuest);
        return;
    }
    const char *bn = strrchr(di.dli_fname, '/'); bn = bn ? bn + 1 : di.dli_fname;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)di.dli_fbase;
    uint32_t postSections = 0;
    uint64_t postSlots = 0;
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
    if (o_write) litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_write, (void *)h_write, NULL);
    if (o_read_nocancel && o_read_nocancel != o_read)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_read_nocancel, (void *)h_read, NULL);
    if (o_write_nocancel && o_write_nocancel != o_write)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_write_nocancel, (void *)h_write, NULL);
    if (o_dispatch_source_create)
        litehook_rebind_symbol((const mach_header_u *)mh, (void *)o_dispatch_source_create,
                               (void *)h_dispatch_source_create, NULL);

    // Dispatch's Swift overlay may issue the process-source request from a framework image,
    // not from the NewTerm executable. Verify/repair all already-loaded call sites now.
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
            if (originalRefs > 0)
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
    SBHScheduleSpawnHookCountSamples();
}

void SBHExecBridgeGetSpawnHookCounts(uint64_t *spawn, uint64_t *spawnp) {
    if (spawn) *spawn = atomic_load_explicit(&g_posixSpawnHookHits, memory_order_relaxed);
    if (spawnp) *spawnp = atomic_load_explicit(&g_posixSpawnpHookHits, memory_order_relaxed);
}

static void SBHScheduleSpawnHookCountSamples(void) {
    static const int delays[] = {5, 15, 30, 60};
    for (NSUInteger i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
        int delay = delays[i];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            uint64_t spawn = 0, spawnp = 0;
            SBHExecBridgeGetSpawnHookCounts(&spawn, &spawnp);
            EBLOG(@"spawn hook sample t=%ds posix_spawn=%llu posix_spawnp=%llu",
                  delay, (unsigned long long)spawn, (unsigned long long)spawnp);
        });
    }
}

void SBHExecBridgeRegister(const char *path, void *mainFn) {
    // Must not re-enter SBHExecBridgeStart (the bundled-tool loader runs INSIDE onceInit,
    // and a recursive gate on the same pthread_once aborts). Call Start() first.
    if (!path || !mainFn || !g_registered) return;
    [g_registered setObject:[NSValue valueWithPointer:mainFn]
                     forKey:[NSString stringWithUTF8String:path]];
    EBLOG(@"registered %@ -> %p", [NSString stringWithUTF8String:path], mainFn);
}

void SBHExecBridgeRegisterIsolated(const char *path, const char *symbol) {
    // Mark a registered path for the isolated spawn path: each spawn of this
    // path copies the tool dylib to a fresh temp file and dlopen()s it, so the
    // guest's globals start clean. Registration (direct main fn) stays in
    // g_registered as fallback.
    if (!path || !symbol || !g_isolated) return;
    [g_isolated setObject:[NSString stringWithUTF8String:symbol]
                   forKey:[NSString stringWithUTF8String:path]];
    EBLOG(@"isolated %s -> %s", path, symbol);
}

int SBHExecBridgePosixSpawn(pid_t *pid, const char *path,
                            const posix_spawn_file_actions_t *file_actions,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]) {
    SBHExecBridgeStart();
    return bridgeSpawn(pid, path, file_actions, attr, argv, envp);
}

// Direct wrappers for callers inside the host binary itself (litehook cannot rebind calls
// from the image the hooks live in, so the host must use these explicitly).
int SBHExecBridgeWaitPid(pid_t pid, int *status, int options) {
    SBHExecBridgeStart();
    return h_waitpid(pid, status, options);
}
void SBHExecBridgeFaInit(posix_spawn_file_actions_t *a) { posix_spawn_file_actions_init(a); }
void SBHExecBridgeFaAddDup2(posix_spawn_file_actions_t *a, int newfd, int target) {
    h_fa_dup2(a, newfd, target);
}
void SBHExecBridgeFaAddClose(posix_spawn_file_actions_t *a, int fd) {
    h_fa_close(a, fd);
}
void SBHExecBridgeFaAddOpen(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode) {
    h_fa_open(a, fd, path, oflag, mode);
}
void SBHExecBridgeFaAddChdir(posix_spawn_file_actions_t *a, const char *path) {
    h_fa_chdir(a, path);
}
void SBHExecBridgeFaDestroy(posix_spawn_file_actions_t *a) { posix_spawn_file_actions_destroy(a); }

// Tool dylibs live in embedded frameworks (CD-signed at build time, required for dlopen).
// Path is derived from the HOST EXECUTABLE, not [NSBundle mainBundle]: by the time a guest
// (in-process) drives this, the bundle state can be distorted and we must not pick a guest
// staging directory.
static NSString *SBHToolsFrameworkPath(void) {
    const char *exe0 = _dyld_get_image_name(0);
    NSString *bundlePath = exe0 ? [@(exe0) stringByDeletingLastPathComponent] : nil;
    if (!bundlePath) bundlePath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@""];
    return [bundlePath stringByAppendingPathComponent:@"Frameworks/SBHTools.framework/SBHTools"];
}

static void SBHExecBridgeLoadBundledTools(void) {
    NSString *fw = SBHToolsFrameworkPath();
    void *h = dlopen(fw.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
    if (!h) { EBLOG(@"tools dlopen missing err=%s", dlerror() ?: "-"); return; }
    // Source for the per-guest fresh copies (isolated spawn path).
    g_toolsPath = fw;
    // The guest dylib lazy-binds its libc calls; redo the bindfs C rebinds now that
    // it is loaded so stat/fopen/open/mkdir inside guests map to the bindfs too.
    extern void SBHBindfsRebindCGuests(void);
    SBHBindfsRebindCGuests();
    void (*selfTest)(void) = (void (*)(void))dlsym(h, "sbh_shims_selftest");
    if (selfTest) selfTest();
    // The in-process guests read the PROCESS environ (their envp only reaches the
    // exec-environment emulation), so make sure dpkg's fs config is visible to getenv.
    setenv("DPKG_ADMINDIR", "/var/jb/var/lib/dpkg", 0);
    setenv("DPKG_DEBUG", "2047", 0);
    typedef int (*Int3)(int, char *const[], char *const[]);
    void *sh = dlsym(h, "sh_main");
    void *dash = dlsym(h, "dash_entry");
    void *minishFn = dlsym(h, "minish_main");
    // /bin/sh defaults to the in-process mini interpreter (fork-free multi-command scripts);
    // SBHOST_MINISH=0 falls back to dash (single-command scripts still work via its exec opt).
    void *shEntry = (minishFn && getenv("SBHOST_MINISH") == NULL) ? minishFn : (sh ?: (void *)minishFn);
    if (shEntry) {
        SBHExecBridgeRegister("/bin/sh", shEntry);
        SBHExecBridgeRegister("/var/jb/bin/sh", shEntry);
        SBHExecBridgeRegister("/var/jb/usr/bin/dash", dash ?: shEntry);
        EBLOG(@"tools loaded: sh=%p dash=%p minish=%p entry=/bin/sh->%p", sh, dash, minishFn, shEntry);
    }
    // NewTerm (and other terminals) spawn /var/jb/usr/bin/login first and zsh in other
    // paths; the real binaries would be denied by the sandbox, so route them to the
    // in-process shell entries as aliases.
    if (shEntry) {
        g_loginShellTarget = shEntry;
        g_zshShellTarget = dash ?: shEntry;
        SBHExecBridgeRegister("/var/jb/usr/bin/login", (void *)ebLoginShellEntry);
        SBHExecBridgeRegister("/var/jb/usr/bin/zsh", (void *)ebZshShellEntry);
        SBHExecBridgeRegister("/var/jb/bin/zsh", (void *)ebZshShellEntry);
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
        SBHExecBridgeRegister("/bin/dpkg", mDpkg);
        SBHExecBridgeRegister("/usr/bin/dpkg", mDpkg);
        SBHExecBridgeRegister("/var/jb/usr/bin/dpkg", mDpkg);
        SBHExecBridgeRegisterIsolated("/bin/dpkg", "dpkg_main");
        SBHExecBridgeRegisterIsolated("/usr/bin/dpkg", "dpkg_main");
        SBHExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg", "dpkg_main");
    } else {
        mDpkg = NULL;
    }
    if (mDpkgDeb) {
        SBHExecBridgeRegister("/usr/bin/dpkg-deb", mDpkgDeb);
        SBHExecBridgeRegister("/var/jb/usr/bin/dpkg-deb", mDpkgDeb);
        SBHExecBridgeRegisterIsolated("/usr/bin/dpkg-deb", "dpkg_deb_main");
        SBHExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-deb", "dpkg_deb_main");
    }
    if (mDpkgQuery) {
        SBHExecBridgeRegister("/usr/bin/dpkg-query", mDpkgQuery);
        SBHExecBridgeRegister("/var/jb/usr/bin/dpkg-query", mDpkgQuery);
        SBHExecBridgeRegisterIsolated("/usr/bin/dpkg-query", "dpkg_query_main");
        SBHExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-query", "dpkg_query_main");
    }
    if (mDpkgTrig) {
        SBHExecBridgeRegister("/usr/bin/dpkg-trigger", mDpkgTrig);
        SBHExecBridgeRegister("/var/jb/usr/bin/dpkg-trigger", mDpkgTrig);
        SBHExecBridgeRegisterIsolated("/usr/bin/dpkg-trigger", "dpkg_trigger_main");
        SBHExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-trigger", "dpkg_trigger_main");
    }
    if (mDpkgSplit) {
        SBHExecBridgeRegister("/bin/dpkg-split", mDpkgSplit);
        SBHExecBridgeRegister("/usr/bin/dpkg-split", mDpkgSplit);
        SBHExecBridgeRegister("/var/jb/usr/bin/dpkg-split", mDpkgSplit);
        SBHExecBridgeRegisterIsolated("/bin/dpkg-split", "dpkg_split_main");
        SBHExecBridgeRegisterIsolated("/usr/bin/dpkg-split", "dpkg_split_main");
        SBHExecBridgeRegisterIsolated("/var/jb/usr/bin/dpkg-split", "dpkg_split_main");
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
            SBHExecBridgeRegister("/bin/busybox", mBusy);
            SBHExecBridgeRegister("/usr/bin/busybox", mBusy);
            SBHExecBridgeRegister("/var/jb/bin/busybox", mBusy);
            SBHExecBridgeRegister("/var/jb/usr/bin/busybox", mBusy);
            EBLOG(@"busybox registered: %p", mBusy);
            // Common child helpers dpkg spawns by bare name (tar unpack chain,
            // gzip decompress). Same multi-call binary dispatches on argv[0].
            const char *appletNames[] = { "tar", "gzip", NULL };
            for (int i = 0; appletNames[i]; i++) {
                const char *dirs[] = { "/var/jb/usr/bin/", "/var/jb/bin/", "/usr/bin/", "/bin/" };
                for (int j = 0; j < 4; j++) {
                    char p[256]; snprintf(p, sizeof(p), "%s%s", dirs[j], appletNames[i]);
                    SBHExecBridgeRegister(p, mBusy);
                }
            }
        }
    }
}

int SBHExecBridgeActiveCount(void) {
    return atomic_load_explicit(&g_activeProcCount, memory_order_relaxed);
}

int SBHExecBridgePTYActive(void) {
    return atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed) >= 0;
}

// Test hook: write bytes into the fake PTY master (simulates NewTerm's keyboard write).
int SBHExecBridgeRawPtyWrite(const char *bytes) {
    int master = atomic_load_explicit(&g_fakePtyMaster, memory_order_relaxed);
    if (master < 0 || !bytes) return -1;
    ssize_t n = write(master, bytes, strlen(bytes));
    EBLOG(@"raw pty write fd=%d bytes=%zd errno=%d", master, n, errno);
    return (int)n;
}

int SBHExecBridgeRunSync(const char *path, char *const argv[], char *const envp[]) {
    SBHExecBridgeStart();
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
