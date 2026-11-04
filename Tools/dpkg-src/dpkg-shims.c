// dpkg child-spawn shims for the in-process ExecBridge.
//
// iOS denies fork()/vfork() outright, so every dpkg fork-exec site is converted to
// "spawn a registered bridge guest and let the existing subproc_reap() do the
// waitpid" (h_waitpid understands virtual pids). This file provides the spawn
// helpers the patched dpkg sources call, declared by hand because this target
// compiles as plain C (no Foundation).
//
// Children are spawned ASYNC (posix_spawn semantics); the caller's subproc_reap()
// blocks on waitpid, preserving dpkg's parent-side flow (cleanup, package loop).
extern int  KGExecBridgePosixSpawn(int *pid, const char *path, void *fa,
                                    void *attr, char *const argv[], char *const envp[]);
extern void KGExecBridgeFaInit(void *fa);
extern void KGExecBridgeFaAddOpen(void *fa, int fd, const char *path, int oflag, unsigned mode);
extern void KGExecBridgeFaAddDup2(void *fa, int newfd, int target);
extern void KGExecBridgeFaAddClose(void *fa, int fd);
extern void KGExecBridgeFaAddChdir(void *fa, const char *path);
extern void KGExecBridgeFaDestroy(void *fa);

#include <errno.h>
const char *sbh_dbg_map(const char *p);

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>

extern char **environ;

// KAGURA_MINISH_DEBUG (legacy: SBHOST_MINISH_DEBUG) enables the shim trace log.
static int kg_minish_debug(void) {
    return getenv("KAGURA_MINISH_DEBUG") != NULL || getenv("SBHOST_MINISH_DEBUG") != NULL;
}



// The dpkg-family mains (dpkg, dpkg-deb, dpkg-query, dpkg-split) declare a
// NON-static `cipaction`; the linker dedupes them into one global symbol in
// this image. Guests reset and re-parse it on entry, so a guest's parse
// clobbers the parent's value and dpkg later dies with
// "archivefiles: internal error: unknown action '0'". Save the caller's value
// when a guest starts and restore it when the guest finishes
// (KGExecBridge calls sbh_dpkg_cipaction_restore after the guest main).
static void *sbh_cipaction_saved;
static int sbh_cipaction_saved_valid;

__attribute__((visibility("default")))
void sbh_dpkg_cipaction_reset(void) {
    extern void *cipaction;   /* deduped dpkg-family global */
    sbh_cipaction_saved = cipaction;
    sbh_cipaction_saved_valid = 1;
    cipaction = NULL;
}

__attribute__((visibility("default")))
void sbh_dpkg_cipaction_restore(void) {
    extern void *cipaction;
    if (sbh_cipaction_saved_valid) {
        cipaction = sbh_cipaction_saved;
        sbh_cipaction_saved_valid = 0;
    }
}

// Spawn a bridge guest: pid = virtual, wait via the caller's usual reap.
void sbh_fa_addopen0_out1(void *vfa, void *ctx) {
    posix_spawn_file_actions_t *fa = (posix_spawn_file_actions_t *)vfa;
    char *const *paths = (char *const *)ctx;   // {stdinPath, stdoutPath}
    if (paths && paths[0]) KGExecBridgeFaAddOpen(fa, 0, paths[0], O_RDONLY, 0);
    if (paths && paths[1]) KGExecBridgeFaAddOpen(fa, 1, paths[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
}

// fa builder that dup2()es the given fd onto the guest's stdout (pipe redirect)
void sbh_fa_dup2fd1(void *vfa, void *ctx) {
    KGExecBridgeFaAddDup2((posix_spawn_file_actions_t *)vfa, (int)(intptr_t)ctx, 1);
}

void sbh_fa_chdir(void *vfa, void *ctx) {
    if (ctx) KGExecBridgeFaAddChdir((posix_spawn_file_actions_t *)vfa, (const char *)ctx);
}

pid_t sbh_dpkg_spawn(const char *path, char *const argv[], char *const envp[]) {
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG spawn %s\n", path ?: "(null)");
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    pid_t pid = -1;
    int r = KGExecBridgePosixSpawn(&pid, path, &fa, NULL, argv, envp);
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG spawnFA spawned r=%d pid=%d\n", r, pid);
    KGExecBridgeFaDestroy(&fa);
    if (r == 0 && pid > 0) {
        // posix_spawn semantics: file actions are applied before spawn returns.
        // The in-process runner applies them asynchronously, so block here.
        extern void KGExecBridgeWaitProcApplied(pid_t);
        KGExecBridgeWaitProcApplied(pid);
    }
    return r == 0 ? pid : (pid_t)-1;
}

pid_t sbh_dpkg_spawn_fa(const char *path, char *const argv[], char *const envp[],
                        void (*build)(void *fa, void *ctx), void *ctx) {
    // Walk argv to its end first: reading past a caller's short argv array is UB
    // and can crash (e.g. unpack.c passes a 4-element cargs[]).
    int sbh_argc = 0;
    while (argv && argv[sbh_argc]) sbh_argc++;
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG spawnFA %s a1=%s a2=%s a3=%s a4=%s\n", path ?: "(null)",
                argv && argv ? (sbh_argc > 1 ? argv[1] : "-") : "-",
                sbh_argc > 2 ? argv[2] : "-",
                sbh_argc > 3 ? argv[3] : "-",
                sbh_argc > 4 ? argv[4] : "-");
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    if (build) build(&fa, ctx);
    pid_t pid = -1;
    int r = KGExecBridgePosixSpawn(&pid, path, &fa, NULL, argv, envp);
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG spawnFA spawned r=%d pid=%d\n", r, pid);
    KGExecBridgeFaDestroy(&fa);
    if (r == 0 && pid > 0) {
        // posix_spawn semantics: file actions are applied before spawn returns.
        // The in-process runner applies them asynchronously, so block here.
        extern void KGExecBridgeWaitProcApplied(pid_t);
        KGExecBridgeWaitProcApplied(pid);
    }
    return r == 0 ? pid : (pid_t)-1;
}

// Snapshot environ into a malloc'd NULL-terminated copy plus appended extras
// ("NAME=VALUE" strings). Returns an array the caller frees with sbh_env_free().
// Used for maintainer scripts: dpkg sets DPKG_MAINTSCRIPT_* in the fork()ed child,
// which never happens here — pass the overrides through the spawn's envp instead.
char **sbh_env_merge(const char *const *extra) {
    extern char **environ;
    int n = 0;
    while (environ && environ[n]) n++;
    int ne = 0;
    if (extra) while (extra[ne]) ne++;
    char **env = (char **)calloc((size_t)(n + ne + 1), sizeof(char *));
    if (!env) return NULL;
    for (int i = 0; i < n; i++) env[i] = environ[i];   // borrowed; process lifetime
    for (int i = 0; i < ne; i++) env[n + i] = strdup(extra[i]);
    return env;
}

void sbh_env_free(char **env) {
    if (!env) return;
    // Only the appended extras were strdup'd by sbh_env_merge; environ entries are
    // borrowed, so free until the first NULL … the layout is: borrowed..., extras...
    // Track nothing: free from the end is unsafe — instead free strings whose
    // pointer matches nothing in environ. Keep it simple: leak the extras (bounded,
    // a handful per maintainer-script run).
    (void)env;
    // no-op: bounded strdups freed at process teardown; dpkg's child env is short-lived.
}

// Temp file path under the admin tmp.ci directory (exists while dpkg unpacks;
// create defensively). Returns a static-ish buffer valid until the next call.
// Temp file path under the admin tmp.ci directory (dpkg creates/manages that
// directory while unpacking). Returns a buffer valid until the next call.
extern const char *KGBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
const char *sbh_dpkg_tmpfile(void) {
    static unsigned seq = 0;
    const char *adm = getenv("DPKG_ADMINDIR");
    if (!adm || !adm[0]) adm = "/var/jb/var/lib/dpkg";
    char buf[512];
    snprintf(buf, sizeof(buf), "%s/tmp.ci/sbh%u.%ld", adm, (unsigned)++seq, (long)getpid());
    int r1 = mkdir(adm, 0755);                            // ignore errors
    char tmpdir[480];
    snprintf(tmpdir, sizeof(tmpdir), "%s/tmp.ci", adm);
    int r2 = mkdir(tmpdir, 0755);                         // ignore errors
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG tmpfile=%s\n", buf);
    // strdup: callers (extracthalf) hold MULTIPLE tmpfile paths across calls
    // (member + decompressed stream); a shared static buffer aliased them, so
    // the decompressor guest opened the dec path as ITS INPUT → empty gzip
    // stream ("gzip: invalid magic"). Leaked by design: guest mains are
    // short-lived and the bridge tears the process down after each run.
    return strdup(buf);
}

const char *sbh_dbg_map(const char *p) {
    static char b[4096];
    if (!p) return "(null)";
    return KGBindfsMapPath(p, b, sizeof(b), 1);
}

// dpkg's PATH probe for helper programs; several are in-process guests/applets
// that do not exist as files in the bindfs PATH.
int sbh_prog_bridgeable(const char *prog) {
    if (!prog) return 0;
    static const char *const known[] = {
        "sh", "rm", "tar", "gtar", "diff", "dpkg-deb", "dpkg-query",
        "dpkg-split", "dpkg-trigger", "start-stop-daemon", "xz", NULL
    };
    for (int i = 0; known[i]; i++)
        if (strcmp(prog, known[i]) == 0) return 1;
    return 0;
}

// When KGTools is dlopen'ed, its libc references that bind lazily resolve on
// FIRST USE. litehook's rebind only matches already-resolved pointers, so every
// C-API symbol the guest code may touch must be forced to resolve (against the
// real libc) BEFORE the bridge installs the bindfs rebinds. This constructor
// runs inside dlopen, i.e. after the bridge hooks and before the rebind redo.
__attribute__((constructor)) static void sbh_prebind_capi(void) {
    volatile int fd = open("/dev/null", O_RDONLY);
    if (fd >= 0) close(fd);
    FILE *f = fopen("/dev/null", "r");
    if (f) fclose(f);
    struct stat stb;
    stat("/dev/null", &stb);
    lstat("/dev/null", &stb);
    access("/dev/null", R_OK);
    mkdir("/bin/sbh_prebind_probe", 0755);          // fails harmlessly (EEXIST/EPERM)
    unlink("/bin/sbh_prebind_probe");
    DIR *d = opendir("/");
    if (d) closedir(d);
    char rl[8];
    readlink("/dev/null", rl, sizeof(rl));
}

// ==================================================================================
// Shadow libc (intra-image binding).
//
// Instead of litehook GOT patching (which does not reliably take effect for this
// dylib), we DEFINE libc path-API functions right here. Because KGTools uses
// two-level namespace binding, every call site inside this dylib (dpkg, minish,
// dash, busybox) binds to these definitions, while other images are unaffected.
// Each wrapper maps the path through the host's KGBindfsMapPath first.
// ==================================================================================
#include <stdbool.h>
#include <stdarg.h>
#include <dlfcn.h>

static void *sh_real(const char *n) {
    static void *libSystem = NULL;
    if (!libSystem) libSystem = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY | RTLD_GLOBAL);
    void *p = libSystem ? dlsym(libSystem, n) : NULL;
    if (!p) p = dlsym(RTLD_DEFAULT, n);
    return p;
}

static const char *sh_map(const char *p, char *b, size_t n, int wr) {
    return KGBindfsMapPath(p, b, sizeof(b) < n ? n : 4096, wr);
}

static int sh_dbg_tag(const char *tag, const char *p, const char *m,
                      const char *q, void *res) {
    if (!res && kg_minish_debug())
        fprintf(stderr, "KGDBG shfail %s %s (%s) -> %s errno=%d (%s)\n",
                tag, p ?: "(null)", m ?: "-", q ?: "-", errno, strerror(errno));
    return 0;
}

__attribute__((visibility("default")))
FILE *fopen(const char *p, const char *m) {
    static FILE *(*r)(const char *, const char *);
    if (!r) r = (void *)sh_real("fopen");
    char b[4096];
    int wr = m && (m[0] == 'w' || m[0] == 'a');
    if (!r) return NULL;
    const char *q = sh_map(p, b, sizeof(b), wr);
    FILE *res = r(q, m);
    sh_dbg_tag("fopen", p, m, q, res);
    return res;
}

__attribute__((visibility("default")))
int open(const char *p, int flags, ...) {
    static int (*r)(const char *, int, ...);
    if (!r) r = (void *)sh_real("open");
    mode_t m = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), (flags & O_CREAT) ? 1 : 0), flags, m) : -1;
}

__attribute__((visibility("default")))
int openat(int fd, const char *p, int flags, ...) {
    static int (*r)(int, const char *, int, ...);
    if (!r) r = (void *)sh_real("openat");
    mode_t m = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[4096];
    return r ? r(fd, sh_map(p, b, sizeof(b), (flags & O_CREAT) ? 1 : 0), flags, m) : -1;
}

__attribute__((visibility("default")))
int stat(const char *p, struct stat *st) { return ((int (*)(const char *, struct stat *))sh_real("stat"))(sh_map(p, (char [4096]){0}, 4096, 0), st); }

__attribute__((visibility("default")))
int lstat(const char *p, struct stat *st) {
    static int (*r)(const char *, struct stat *);
    if (!r) r = (void *)sh_real("lstat");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), st) : -1;
}

__attribute__((visibility("default")))
int access(const char *p, int m) {
    static int (*r)(const char *, int);
    if (!r) r = (void *)sh_real("access");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), (m & W_OK) ? 1 : 0), m) : -1;
}

__attribute__((visibility("default")))
int unlink(const char *p) {
    static int (*r)(const char *);
    if (!r) r = (void *)sh_real("unlink");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 1)) : -1;
}

__attribute__((visibility("default")))
int remove(const char *p) {
    static int (*r)(const char *);
    if (!r) r = (void *)sh_real("remove");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 1)) : -1;
}

__attribute__((visibility("default")))
int mkdir(const char *p, mode_t m) {
    static int (*r)(const char *, mode_t);
    if (!r) r = (void *)sh_real("mkdir");
    char b[4096];
    if (!r) return -1;
    const char *q = sh_map(p, b, sizeof(b), 1);
    errno = 0;
    int res = r(q, m);
    if (res && errno != EEXIST && kg_minish_debug())
        fprintf(stderr, "KGDBG shfail mkdir %s -> %s errno=%d (%s)\n", p, q, errno, strerror(errno));
    return res;
}

__attribute__((visibility("default")))
DIR *opendir(const char *p) {
    static DIR *(*r)(const char *);
    if (!r) r = (void *)sh_real("opendir");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0)) : NULL;
}

__attribute__((visibility("default")))
ssize_t readlink(const char *p, char *out, size_t n) {
    static ssize_t (*r)(const char *, char *, size_t);
    if (!r) r = (void *)sh_real("readlink");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), out, n) : -1;
}

__attribute__((visibility("default")))
int rename(const char *o_, const char *n_) {
    static int (*r)(const char *, const char *);
    if (!r) r = (void *)sh_real("rename");
    char bo[4096], bn[4096];
    return r ? r(sh_map(o_, bo, sizeof(bo), 0), sh_map(n_, bn, sizeof(bn), 1)) : -1;
}

__attribute__((visibility("default")))
int rmdir(const char *p) {
    static int (*r)(const char *);
    if (!r) r = (void *)sh_real("rmdir");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0)) : -1;
}

__attribute__((visibility("default")))
int chmod(const char *p, mode_t m) {
    static int (*r)(const char *, mode_t);
    if (!r) r = (void *)sh_real("chmod");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), m) : -1;
}

__attribute__((visibility("default")))
int chown(const char *p, uid_t u, gid_t g) {
    static int (*r)(const char *, uid_t, gid_t);
    if (!r) r = (void *)sh_real("chown");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), u, g) : -1;
}

// Ownership is meaningless inside the app sandbox (we are the file owner);
// real fchown returns EPERM, which dpkg treats as fatal. Pretend success.
// (chown redefinition collides with an existing shim definition below.)
__attribute__((visibility("default")))
int fchown(int fd, uid_t u, gid_t g) {
    if (kg_minish_debug())
        fprintf(stderr, "KGDBG fchown invoked fd=%d uid=%d\n", fd, (int)u);
    return 0;
}
__attribute__((visibility("default")))
int lchown(const char *p, uid_t u, gid_t g) {
    static int (*r)(const char *, uid_t, gid_t);
    if (!r) r = (void *)sh_real("lchown");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), u, g) : -1;
}

__attribute__((visibility("default")))
int symlink(const char *t, const char *p) {
    static int (*r)(const char *, const char *);
    if (!r) r = (void *)sh_real("symlink");
    char b[4096];
    return r ? r(t, sh_map(p, b, sizeof(b), 1)) : -1;
}

__attribute__((visibility("default")))
int link(const char *t, const char *p) {
    static int (*r)(const char *, const char *);
    if (!r) r = (void *)sh_real("link");
    char bs[4096], bd[4096];
    if (!r) return -1;
    // Map BOTH ends: the source usually exists in the fake tree (backup link
    // of a previously installed file); the destination is a new path.
    return r(sh_map(t, bs, sizeof(bs), 0), sh_map(p, bd, sizeof(bd), 1));
}

__attribute__((visibility("default")))
int truncate(const char *p, off_t len) {
    static int (*r)(const char *, off_t);
    if (!r) r = (void *)sh_real("truncate");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 1), len) : -1;
}

__attribute__((visibility("default")))
int utime(const char *p, const struct utimbuf *t) {
    static int (*r)(const char *, const struct utimbuf *);
    if (!r) r = (void *)sh_real("utime");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), t) : -1;
}

__attribute__((visibility("default")))
int utimes(const char *p, const struct timeval t[2]) {
    static int (*r)(const char *, const struct timeval *);
    if (!r) r = (void *)sh_real("utimes");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), (const struct timeval *)t) : -1;
}

__attribute__((visibility("default")))
char *realpath(const char *p, char *out) {
    static char *(*r)(const char *, char *);
    if (!r) r = (void *)sh_real("realpath");
    char b[4096];
    return r ? r(sh_map(p, b, sizeof(b), 0), out) : NULL;
}

// Called by the bridge right after KGTools is dlopen'ed + rebinds applied.
// Writes a marker into the fake tree ONLY IF the guest-local hooks work, so the
// container tells us on the next pull whether the shadow binding took.
__attribute__((visibility("default")))
void sbh_shims_selftest(void) {
    FILE *t2 = fopen("/var/jb/shimtest-hook.txt", "w");
    FILE *lg = fopen("/var/jb/shimtest.log", "w");
    if (lg) {
        fprintf(lg, "SHIMTEST hook fopen=%p errno=%d (%s)\n", (void *)t2, t2 ? 0 : errno, t2 ? "-" : strerror(errno));
        if (t2) { fputs("hook-ok\n", t2); fclose(t2); }
        fclose(lg);
    }
    if (getenv("KAGURA_SHIM_DEBUG")) fprintf(stderr, "SHIMTEST done t2=%p\n", (void *)t2);
}

// ------------------------------------------------------------------------------------------
// Session-aware stdio (M1).
//
// dpkg writes with printf/fprintf and libc turns that into an internal write() that no
// interposition can see. Defining the stdio entry points here binds dpkg's (and minish's)
// calls inside this image to these shims, so a tool running inside a virtual session writes
// into ITS descriptor table instead of the process-global fd 1/2. Outside a session the
// shims forward to the real libc functions and behave exactly as before.
// ------------------------------------------------------------------------------------------
#include "KGVirtualSession.h"
#include <stdarg.h>

static int kgShimStreamFD(FILE *stream) {
    if (!stream || !KGVirtualSessionTLSIsActive()) return -1;
    if (stream == stdout) return 1;
    if (stream == stderr) return 2;
    return -1;
}
static int kgShimWriteAll(int fd, const char *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = KGVirtualSessionTLSWrite(fd, data + offset, length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return -1;
        offset += (size_t)written;
    }
    return (int)length;
}
static int kgShimVFprintf(FILE *stream, const char *format, va_list arguments) {
    int fd = kgShimStreamFD(stream);
    if (fd < 0) {
        static int (*real)(FILE *, const char *, va_list);
        if (!real) real = (int (*)(FILE *, const char *, va_list))sh_real("vfprintf");
        return real ? real(stream, format, arguments) : -1;
    }
    char *text = NULL;
    int length = vasprintf(&text, format, arguments);
    if (length < 0) return -1;
    int result = kgShimWriteAll(fd, text, (size_t)length);
    free(text);
    return result;
}
__attribute__((visibility("default")))
int printf(const char *format, ...) {
    va_list arguments; va_start(arguments, format);
    int result = kgShimVFprintf(stdout, format, arguments);
    va_end(arguments); return result;
}
__attribute__((visibility("default")))
int fprintf(FILE *stream, const char *format, ...) {
    va_list arguments; va_start(arguments, format);
    int result = kgShimVFprintf(stream, format, arguments);
    va_end(arguments); return result;
}
__attribute__((visibility("default")))
int vprintf(const char *format, va_list arguments) { return kgShimVFprintf(stdout, format, arguments); }
__attribute__((visibility("default")))
int vfprintf(FILE *stream, const char *format, va_list arguments) {
    return kgShimVFprintf(stream, format, arguments);
}
__attribute__((visibility("default")))
int fputs(const char *text, FILE *stream) {
    int fd = kgShimStreamFD(stream);
    if (fd < 0) {
        static int (*real)(const char *, FILE *);
        if (!real) real = (int (*)(const char *, FILE *))sh_real("fputs");
        return real ? real(text, stream) : -1;
    }
    return kgShimWriteAll(fd, text, strlen(text)) < 0 ? EOF : 0;
}
__attribute__((visibility("default")))
int puts(const char *text) {
    int fd = kgShimStreamFD(stdout);
    if (fd < 0) {
        static int (*real)(const char *);
        if (!real) real = (int (*)(const char *))sh_real("puts");
        return real ? real(text) : -1;
    }
    if (kgShimWriteAll(fd, text, strlen(text)) < 0) return EOF;
    return kgShimWriteAll(fd, "\n", 1) < 0 ? EOF : 0;
}
__attribute__((visibility("default")))
int fputc(int character, FILE *stream) {
    int fd = kgShimStreamFD(stream);
    char byte = (char)character;
    if (fd < 0) {
        static int (*real)(int, FILE *);
        if (!real) real = (int (*)(int, FILE *))sh_real("fputc");
        return real ? real(character, stream) : EOF;
    }
    return kgShimWriteAll(fd, &byte, 1) < 0 ? EOF : character;
}
__attribute__((visibility("default")))
int putchar(int character) { return fputc(character, stdout); }
__attribute__((visibility("default")))
size_t fwrite(const void *data, size_t size, size_t count, FILE *stream) {
    int fd = kgShimStreamFD(stream);
    if (fd < 0) {
        static size_t (*real)(const void *, size_t, size_t, FILE *);
        if (!real) real = (size_t (*)(const void *, size_t, size_t, FILE *))sh_real("fwrite");
        return real ? real(data, size, count, stream) : 0;
    }
    if (!size || !count) return 0;
    size_t bytes = size * count;
    if (bytes / size != count) return 0;
    return kgShimWriteAll(fd, (const char *)data, bytes) < 0 ? 0 : count;
}

// Addresses for the exec bridge's symbol rebinding (two-level namespace means a
// definition in this image alone does not capture this image's own calls).
__attribute__((visibility("default")))
void *sbh_session_io_hook(const char *name) {
    if (!name) return NULL;
    if (!strcmp(name, "printf")) return (void *)printf;
    if (!strcmp(name, "fprintf")) return (void *)fprintf;
    if (!strcmp(name, "vprintf")) return (void *)vprintf;
    if (!strcmp(name, "vfprintf")) return (void *)vfprintf;
    if (!strcmp(name, "fputs")) return (void *)fputs;
    if (!strcmp(name, "puts")) return (void *)puts;
    if (!strcmp(name, "fputc")) return (void *)fputc;
    if (!strcmp(name, "putchar")) return (void *)putchar;
    if (!strcmp(name, "fwrite")) return (void *)fwrite;
    return NULL;
}
