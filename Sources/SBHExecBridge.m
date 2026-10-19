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
#import <os/log.h>
#import <pthread.h>
#import <setjmp.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <unistd.h>

#import "SBHExecBridge.h"

extern char **environ;

static int shebangResolve(const char *path, char *const argv[], char **interpPath, char ***outArgv);

extern const char *SBHBindfsRoot(void);
extern const char *SBHBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
static char *(*o_getenv)(const char *);                    // real getenv (defined below)

static void EBLOG(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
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

extern void litehook_rebind_symbol(const void *targetHeader, void *replacee, void *replacement,
                                   bool (*exceptionFilter)(const void *header));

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
static pid_t (*o_waitpid)(pid_t, int *, int);
static pid_t (*o_wait)(int *);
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

static void finishProc(EBProc *p, int status) {
    pthread_mutex_lock(&p->lock);
    p->status = status;
    p->done = 1;
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->lock);
    (void)pthread_setspecific(g_tlsProc, NULL);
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
            NSString *copy = [[NSBundle mainBundle].bundlePath
                stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"Frameworks/SBHToolsEpoch%d.dylib", slot]];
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
            if (pthread_create(&p->thread, NULL, runnerMain, p) == 0) {
                p->hasThread = 1;
            } else {
                EBLOG(@"pthread_create failed for %@", key);
                pthread_mutex_lock(&g_procsLock);
                [g_procs removeObject:[NSValue valueWithPointer:p]];
                pthread_mutex_unlock(&g_procsLock);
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
    p->vpid = g_nextPid++;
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

    if (pthread_create(&p->thread, NULL, runnerMain, p) == 0) {
        p->hasThread = 1;
        // NOT detached: the reaper joins before freeing, so the runner has fully exited
        // (including its last finishProc unlock) before mutexes are destroyed.
    } else {
        EBLOG(@"pthread_create failed for %@", key);
        pthread_mutex_lock(&g_procsLock);
        [g_procs removeObject:[NSValue valueWithPointer:p]];
        pthread_mutex_unlock(&g_procsLock);
        free(p->argv); free(p->envp); free(p->path); free(p->actions); free(p);
        if (pid) *pid = -1;
        errno = EAGAIN;
        return EAGAIN;
    }
    // Mirror real posix_spawn ordering: return only after the file actions are applied.
    pthread_mutex_lock(&p->applyLock);
    while (!p->appliedFlag) pthread_cond_wait(&p->applyCond, &p->applyLock);
    pthread_mutex_unlock(&p->applyLock);

    EBLOG(@"spawn %@ -> proc %d argc=%d actions=%d", key, p->vpid, p->argc, p->nActions);
    if (pid) *pid = p->vpid;
    return 0;
}

static int h_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                         const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    return bridgeSpawn(pid, path, fa, attr, argv, envp);
}
static int h_posix_spawnp(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                          const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    return bridgeSpawn(pid, path, fa, attr, argv, envp);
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
    if (pid > 0) {
        EBProc *p = findProc(pid);
        if (p) {
            if (p->reaped) { errno = ECHILD; return -1; }
            waitStatus(p, status, options);
            removeAndFreeProc(p);
            return pid;
        }
    } else if (pid == -1) {
        EBProc *p = NULL;
        pthread_mutex_lock(&g_procsLock);
        for (NSValue *v in g_procs) {
            EBProc *q = (EBProc *)[v pointerValue];
            if (!q->reaped && !q->done) { p = q; break; }
        }
        pthread_mutex_unlock(&g_procsLock);
        if (p) {
            int consumed = waitStatus(p, status, options);
            if (!consumed) return 0;            // WNOHANG, still running
            removeAndFreeProc(p);
            return p->vpid;
        }
    }
    return o_waitpid ? o_waitpid(pid, status, options) : -1;
}

static pid_t h_wait(int *status) { return h_waitpid(-1, status, 0); }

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

// ------------------------------------------------------------------------------------------
// Install
// ------------------------------------------------------------------------------------------

// Load the bundled tool framework. Declared here so onceInit can call it (implementation
// is after the hooks section).
static void SBHExecBridgeLoadBundledTools(void);

static void onceInit(void) {
    g_procs = [NSMutableArray array];
    g_registered = [NSMutableDictionary dictionary];
    g_isolated = [NSMutableDictionary dictionary];
    g_faShadow = [NSMutableDictionary dictionary];
    pthread_key_create(&g_tlsProc, NULL);

    o_posix_spawn  = (void *)dlsym(RTLD_DEFAULT, "posix_spawn");
    o_posix_spawnp = (void *)dlsym(RTLD_DEFAULT, "posix_spawnp");
    o_waitpid      = (void *)dlsym(RTLD_DEFAULT, "waitpid");
    o_wait         = (void *)dlsym(RTLD_DEFAULT, "wait");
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

    litehook_rebind_symbol(NULL, (void *)posix_spawn, (void *)h_posix_spawn, NULL);
    if (o_posix_spawnp && (void *)o_posix_spawnp != (void *)posix_spawn)
        litehook_rebind_symbol(NULL, (void *)o_posix_spawnp, (void *)h_posix_spawnp, NULL);
    litehook_rebind_symbol(NULL, (void *)waitpid, (void *)h_waitpid, NULL);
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
    if (faChdir) litehook_rebind_symbol(NULL, faChdir, (void *)h_fa_chdir, NULL);

    SBHExecBridgeLoadBundledTools();
    EBLOG(@"exec bridge installed (spawn/waitpid/wait/exit/_exit/abort/getenv/execve/execvp/fa)");
}

void SBHExecBridgeStart(void) { pthread_once(&g_once, onceInit); }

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
static void SBHExecBridgeLoadBundledTools(void) {
    NSString *fw = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/SBHTools.framework/SBHTools"];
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

int SBHExecBridgeActiveCount(void) {    pthread_mutex_lock(&g_procsLock);
    int n = 0;
    for (NSValue *v in g_procs) {
        EBProc *p = (EBProc *)[v pointerValue];
        if (!p->reaped) n++;
    }
    pthread_mutex_unlock(&g_procsLock);
    return n;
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
