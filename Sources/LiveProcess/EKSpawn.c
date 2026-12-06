// Escapist — starting programs from a guest: posix_spawn, the exec family, system and popen.
// Every new process is the kernel's (a new LiveProcess extension process); exec hands the
// caller's pid to it and this process then leaves quietly.
//
// posix_spawn file actions are opaque in libc, so the runtime keeps its own record of them next
// to libc's (the add* calls go to both) and replays them here: opens happen in this process and
// the resulting descriptors travel to the kernel as file ports, like the inherited ones.
#include "EKGuest.h"
#include <crt_externs.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include "EKProcInfo.h"
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int fileport_makeport(int fd, mach_port_t *port);

#ifndef POSIX_SPAWN_SETSID
#define POSIX_SPAWN_SETSID 0x0400
#endif

// ---- the file actions side table ----

enum { FA_OPEN, FA_CLOSE, FA_DUP2, FA_INHERIT, FA_CHDIR, FA_FCHDIR };
typedef struct { int type; int fd; int newfd; int oflag; mode_t mode; char *path; } ek_fa_t;
typedef struct { const void *key; ek_fa_t *acts; int n, cap; } ek_falist_t;

static ek_falist_t *gFA;
static int gFACount, gFACap;
static pthread_mutex_t gFALock = PTHREAD_MUTEX_INITIALIZER;

static ek_falist_t *ek_fa_find(const void *key, bool create)
{
    for (int i = 0; i < gFACount; i++) if (gFA[i].key == key) return &gFA[i];
    if (!create) return NULL;
    if (gFACount == gFACap) {
        gFACap = gFACap ? gFACap * 2 : 16;
        gFA = realloc(gFA, (size_t)gFACap * sizeof(*gFA));
    }
    ek_falist_t *l = &gFA[gFACount++];
    memset(l, 0, sizeof(*l));
    l->key = key;
    return l;
}

static void ek_fa_clear(ek_falist_t *l)
{
    for (int i = 0; i < l->n; i++) free(l->acts[i].path);
    free(l->acts);
    l->acts = NULL;
    l->n = l->cap = 0;
}

static void ek_fa_add(const void *key, ek_fa_t a)
{
    pthread_mutex_lock(&gFALock);
    ek_falist_t *l = ek_fa_find(key, true);
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 8;
        l->acts = realloc(l->acts, (size_t)l->cap * sizeof(*l->acts));
    }
    l->acts[l->n++] = a;
    pthread_mutex_unlock(&gFALock);
}

static int ek_fa_init(posix_spawn_file_actions_t *fa)
{
    int r = posix_spawn_file_actions_init(fa);
    pthread_mutex_lock(&gFALock);
    ek_falist_t *l = ek_fa_find(fa, true);
    ek_fa_clear(l);
    pthread_mutex_unlock(&gFALock);
    return r;
}

static int ek_fa_destroy(posix_spawn_file_actions_t *fa)
{
    pthread_mutex_lock(&gFALock);
    for (int i = 0; i < gFACount; i++) {
        if (gFA[i].key != fa) continue;
        ek_fa_clear(&gFA[i]);
        gFA[i] = gFA[--gFACount];
        break;
    }
    pthread_mutex_unlock(&gFALock);
    return posix_spawn_file_actions_destroy(fa);
}

static int ek_fa_addopen(posix_spawn_file_actions_t *fa, int fd, const char *path, int oflag, mode_t mode)
{
    int r = posix_spawn_file_actions_addopen(fa, fd, path, oflag, mode);
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_OPEN, .fd = fd, .oflag = oflag, .mode = mode, .path = strdup(path) });
    return r;
}

static int ek_fa_addclose(posix_spawn_file_actions_t *fa, int fd)
{
    int r = posix_spawn_file_actions_addclose(fa, fd);
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_CLOSE, .fd = fd });
    return r;
}

static int ek_fa_adddup2(posix_spawn_file_actions_t *fa, int fd, int newfd)
{
    int r = posix_spawn_file_actions_adddup2(fa, fd, newfd);
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_DUP2, .fd = fd, .newfd = newfd });
    return r;
}

static int ek_fa_addinherit(posix_spawn_file_actions_t *fa, int fd)
{
    int r = posix_spawn_file_actions_addinherit_np(fa, fd);
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_INHERIT, .fd = fd });
    return r;
}

// posix_spawn_file_actions_add(f)chdir_np exist in libSystem; the iOS SDK marks them unavailable
static int (*pAddChdir)(posix_spawn_file_actions_t *, const char *);
static int (*pAddFchdir)(posix_spawn_file_actions_t *, int);

static int ek_fa_addchdir(posix_spawn_file_actions_t *fa, const char *path)
{
    int r = pAddChdir ? pAddChdir(fa, path) : 0;
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_CHDIR, .path = strdup(path) });
    return r;
}

static int ek_fa_addfchdir(posix_spawn_file_actions_t *fa, int fd)
{
    int r = pAddFchdir ? pAddFchdir(fa, fd) : 0;
    if (r == 0) ek_fa_add(fa, (ek_fa_t){ .type = FA_FCHDIR, .fd = fd });
    return r;
}

// ---- the child's descriptor table ----

#define EK_MAXT 512
typedef struct { int target[EK_MAXT]; int fd[EK_MAXT]; bool temp[EK_MAXT]; int n; } ek_table_t;

static int ek_table_find(ek_table_t *t, int target)
{
    for (int i = 0; i < t->n; i++) if (t->target[i] == target) return i;
    return -1;
}

static void ek_table_set(ek_table_t *t, int target, int fd, bool temp)
{
    int i = ek_table_find(t, target);
    if (i < 0) {
        if (t->n >= EK_MAXT) { if (temp) close(fd); return; }
        i = t->n++;
    } else if (t->temp[i]) {
        bool shared = false;
        for (int k = 0; k < t->n; k++) if (k != i && t->fd[k] == t->fd[i]) shared = true;
        if (!shared) close(t->fd[i]);
    }
    t->target[i] = target;
    t->fd[i] = fd;
    t->temp[i] = temp;
}

static void ek_table_remove(ek_table_t *t, int target)
{
    int i = ek_table_find(t, target);
    if (i < 0) return;
    bool shared = false;
    for (int k = 0; k < t->n; k++) if (k != i && t->fd[k] == t->fd[i]) shared = true;
    if (t->temp[i] && !shared) close(t->fd[i]);
    t->target[i] = t->target[t->n - 1];
    t->fd[i] = t->fd[t->n - 1];
    t->temp[i] = t->temp[t->n - 1];
    t->n--;
}

static void ek_table_free(ek_table_t *t)
{
    for (int i = 0; i < t->n; i++) {
        if (!t->temp[i]) continue;
        bool later = false;
        for (int k = i + 1; k < t->n; k++) if (t->temp[k] && t->fd[k] == t->fd[i]) later = true;
        if (!later) close(t->fd[i]);
    }
    t->n = 0;
}

int ek_inheritable_fds(int *fds, int max)
{
    static struct proc_fdinfo list[2048];
    int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, list, (int)sizeof(list));
    n = n > 0 ? n / (int)sizeof(struct proc_fdinfo) : 0;
    int k = 0;
    for (int i = 0; i < n && k < max; i++) {
        int fd = list[i].proc_fd;
        uint32_t type = list[i].proc_fdtype;
        if (type != EK_PROX_FDTYPE_VNODE && type != EK_PROX_FDTYPE_SOCKET && type != EK_PROX_FDTYPE_PIPE && type != EK_PROX_FDTYPE_PSHM) continue;
        int fl = fcntl(fd, F_GETFD);
        if (fl < 0 || (fl & FD_CLOEXEC)) continue;
        fds[k++] = fd;
    }
    return k;
}

static void ek_table_inherit(ek_table_t *t)
{
    int fds[EK_MAXT];
    int n = ek_inheritable_fds(fds, EK_MAXT);
    for (int i = 0; i < n; i++) ek_table_set(t, fds[i], fds[i], false);
}

// ---- finding programs ----

static bool ek_is_file(const char *p)
{
    struct stat st;
    if (stat(p, &st) == 0) return S_ISREG(st.st_mode);
    // a link the kernel can follow in the jbroot's namespace (an absolute target meant for it)
    return ek_proc.jbrootLen && strncmp(p, ek_proc.jbroot, ek_proc.jbrootLen) == 0 && lstat(p, &st) == 0 && S_ISLNK(st.st_mode);
}

bool ek_find_executable(const char *path, char *out, size_t size)
{
    if (path == NULL || path[0] == '\0') return false;
    char abs[PATH_MAX];
    if (path[0] != '/') {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == NULL) return false;
        snprintf(abs, sizeof(abs), "%s/%s", cwd, path);
        path = abs;
    }
    if (strncmp(path, "/rootfs/", 8) == 0) path += 7;
    if (ek_proc.jbrootLen && strncmp(path, ek_proc.jbroot, ek_proc.jbrootLen) == 0) {
        if (!ek_is_file(path)) return false;
        strlcpy(out, path, size);
        return true;
    }
    char buf[PATH_MAX];
    if (ek_proc.jbrootLen && strncmp(path, "/private/var/", 13) != 0 && strncmp(path, "/var/mobile/Containers/", 23) != 0) {
        snprintf(buf, sizeof(buf), "%s%s", ek_proc.jbroot, path);
        if (ek_is_file(buf)) { strlcpy(out, buf, size); return true; }
    }
    const char *mapped = ek_map_path(path, buf, sizeof(buf));
    if (mapped && ek_is_file(mapped)) { strlcpy(out, mapped, size); return true; }
    if (ek_is_file(path)) { strlcpy(out, path, size); return true; }
    return false;
}

static int ek_search_path_real(const char *file, const char *pathvar, char *out, size_t size);

// Commands the kernel answers itself work even when the package that provides them is missing.
static bool ek_builtin_name(const char *file)
{
    const char *base = strrchr(file, '/');
    base = base ? base + 1 : file;
    static const char *names[] = { "launchctl", "uicache", "sbreload", "ldrestart", "killall", "respring", "reboot" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) if (strcmp(base, names[i]) == 0) return true;
    return false;
}

// PATH search like execvp: returns 0 and the found path, or an errno value.
static int ek_search_path(const char *file, const char *pathvar, char *out, size_t size)
{
    if (file == NULL || file[0] == '\0') return ENOENT;
    int r = ek_search_path_real(file, pathvar, out, size);
    if (r == ENOENT && ek_builtin_name(file)) {
        snprintf(out, size, "/usr/bin/%s", strrchr(file, '/') ? strrchr(file, '/') + 1 : file);
        return 0;
    }
    return r;
}

static int ek_search_path_real(const char *file, const char *pathvar, char *out, size_t size)
{
    if (strchr(file, '/')) return ek_find_executable(file, out, size) ? 0 : ENOENT;
    const char *p = pathvar && pathvar[0] ? pathvar : "/usr/bin:/bin";
    char dir[PATH_MAX];
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len >= sizeof(dir)) len = sizeof(dir) - 1;
        memcpy(dir, p, len);
        dir[len] = '\0';
        char cand[PATH_MAX];
        snprintf(cand, sizeof(cand), "%s/%s", len ? dir : ".", file);
        if (ek_find_executable(cand, out, size)) return 0;
        if (!colon) break;
        p = colon + 1;
    }
    return ENOENT;
}

static const char *ek_env_get(char *const envp[], const char *key)
{
    size_t kl = strlen(key);
    for (char *const *e = envp; e && *e; e++) if (strncmp(*e, key, kl) == 0 && (*e)[kl] == '=') return *e + kl + 1;
    return NULL;
}

// ---- the kernel call ----

static __thread int64_t tPersonaUID = -1, tPersonaGID = -1;   // set by ek_do_spawn for its call

int ek_spawn_rpc(const char *path, char *const argv[], char *const envp[], const char *cwd,
                 const int *fds, const int *targets, int nfds, pid_t pgroup, bool setsid, bool resetids,
                 bool exec, pid_t *outPid)
{
    // rootless .debs for dpkg are converted first (the loader's "Rootless packages" switch)
    char **converted = ek_rootless_convert_debs(path, argv);
    if (converted) argv = converted;
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "path", path);
    CFArrayRef a = ek_strv_to_array(argv);
    ek_dict_set(d, "argv", a);
    CFRelease(a);
    CFArrayRef e = ek_strv_to_array(envp ? envp : *_NSGetEnviron());
    ek_dict_set(d, "env", e);
    CFRelease(e);
    char here[PATH_MAX];
    if (cwd == NULL && getcwd(here, sizeof(here))) cwd = here;
    if (cwd) ek_dict_set_string(d, "cwd", cwd);
    ek_dict_set_int(d, "pgroup", pgroup);
    if (setsid) ek_dict_set_bool(d, "setsid", true);
    if (resetids) ek_dict_set_bool(d, "resetids", true);
    if (exec) ek_dict_set_bool(d, "exec", true);
    if (tPersonaUID >= 0) ek_dict_set_int(d, "personaUID", tPersonaUID);
    if (tPersonaGID >= 0) ek_dict_set_int(d, "personaGID", tPersonaGID);
    mach_port_t ports[EK_MAXT];
    CFMutableArrayRef tg = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    uint32_t np = 0;
    for (int i = 0; i < nfds && np < EK_MAXT; i++) {
        mach_port_t p = MACH_PORT_NULL;
        if (fileport_makeport(fds[i], &p) != 0 || !MACH_PORT_VALID(p)) continue;
        ports[np++] = p;
        int64_t t = targets[i];
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberSInt64Type, &t);
        CFArrayAppendValue(tg, n);
        CFRelease(n);
    }
    ek_dict_set(d, "fdTargets", tg);
    CFRelease(tg);
    CFDictionaryRef r = NULL;
    int err = ek_call(EK_OP_SPAWN, d, &r, ports, np, MACH_MSG_TYPE_MOVE_SEND, NULL, NULL);
    CFRelease(d);
    if (err == EIO) for (uint32_t i = 0; i < np; i++) mach_port_deallocate(mach_task_self(), ports[i]);
    if (err == 0 && outPid) *outPid = r ? (pid_t)ek_dict_int(r, "pid", 0) : 0;
    if (r) CFRelease(r);
    if (converted) { for (char **c = converted; *c; c++) free(*c); free(converted); }
    return err;
}

// ---- spawn personas ----
// posix_spawnattr_set_persona_np/_uid_np/_gid_np are kept here and sent to the kernel, which decides
// (root or the persona-mgmt entitlement). Keyed by the attr's internal pointer.

typedef struct { void *key; int64_t uid, gid; } ek_persona_t;
static ek_persona_t gPersonas[32];
static pthread_mutex_t gPersonaLock = PTHREAD_MUTEX_INITIALIZER;

static ek_persona_t *ek_persona(const posix_spawnattr_t *attr, bool create)
{
    if (attr == NULL || *attr == NULL) return NULL;
    ek_persona_t *freeSlot = NULL;
    for (int i = 0; i < 32; i++) {
        if (gPersonas[i].key == *attr) return &gPersonas[i];
        if (gPersonas[i].key == NULL && freeSlot == NULL) freeSlot = &gPersonas[i];
    }
    if (!create || freeSlot == NULL) return NULL;
    *freeSlot = (ek_persona_t){ .key = *attr, .uid = -1, .gid = -1 };
    return freeSlot;
}

static int ek_attr_set_persona(posix_spawnattr_t *attr, uid_t persona, uint32_t flags)
{
    pthread_mutex_lock(&gPersonaLock);
    ek_persona(attr, true);
    pthread_mutex_unlock(&gPersonaLock);
    return 0;
}

static int ek_attr_set_persona_uid(posix_spawnattr_t *attr, uid_t uid)
{
    pthread_mutex_lock(&gPersonaLock);
    ek_persona_t *p = ek_persona(attr, true);
    if (p) p->uid = uid;
    pthread_mutex_unlock(&gPersonaLock);
    return 0;
}

static int ek_attr_set_persona_gid(posix_spawnattr_t *attr, gid_t gid)
{
    pthread_mutex_lock(&gPersonaLock);
    ek_persona_t *p = ek_persona(attr, true);
    if (p) p->gid = gid;
    pthread_mutex_unlock(&gPersonaLock);
    return 0;
}

static int ek_attr_init(posix_spawnattr_t *attr)
{
    int r = posix_spawnattr_init(attr);
    pthread_mutex_lock(&gPersonaLock);
    ek_persona_t *p = r == 0 ? ek_persona(attr, false) : NULL;   // a stale entry at a reused address
    if (p) p->key = NULL;
    pthread_mutex_unlock(&gPersonaLock);
    return r;
}

static int ek_attr_destroy(posix_spawnattr_t *attr)
{
    pthread_mutex_lock(&gPersonaLock);
    ek_persona_t *p = ek_persona(attr, false);
    if (p) p->key = NULL;
    pthread_mutex_unlock(&gPersonaLock);
    return posix_spawnattr_destroy(attr);
}

// ---- posix_spawn ----

static int ek_do_spawn(pid_t *pid, const char *found, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const argv[], char *const envp[])
{
    short flags = 0;
    pid_t pgroup = -1;
    if (attr && *attr) {
        posix_spawnattr_getflags(attr, &flags);
        if (flags & POSIX_SPAWN_SETPGROUP) posix_spawnattr_getpgroup(attr, &pgroup);
    }
    ek_table_t *t = calloc(1, sizeof(ek_table_t));
    if (!(flags & POSIX_SPAWN_CLOEXEC_DEFAULT)) ek_table_inherit(t);
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) strlcpy(cwd, "/", sizeof(cwd));
    int err = 0;
    pthread_mutex_lock(&gFALock);
    ek_falist_t *l = fa ? ek_fa_find(fa, false) : NULL;
    for (int i = 0; l && i < l->n && err == 0; i++) {
        ek_fa_t *a = &l->acts[i];
        switch (a->type) {
            case FA_OPEN: {
                char full[PATH_MAX], mbuf[PATH_MAX];
                const char *p = a->path;
                if (p[0] != '/') { snprintf(full, sizeof(full), "%s/%s", cwd, p); p = full; }
                const char *m = ek_map_path(p, mbuf, sizeof(mbuf));
                int fd = open(m ? m : p, a->oflag | O_CLOEXEC, a->mode);
                if (fd < 0) { err = errno; break; }
                ek_table_set(t, a->fd, fd, true);
                break;
            }
            case FA_CLOSE: ek_table_remove(t, a->fd); break;
            case FA_DUP2: {
                int i2 = ek_table_find(t, a->fd);
                int src = i2 >= 0 ? t->fd[i2] : -1;
                if (src < 0) {
                    // a descriptor of ours that is close-on-exec can still be dup2'ed into the child
                    if (fcntl(a->fd, F_GETFD) < 0) { err = EBADF; break; }
                    src = a->fd;
                    ek_table_set(t, a->newfd, src, false);
                } else {
                    ek_table_set(t, a->newfd, src, false);
                }
                break;
            }
            case FA_INHERIT:
                if (fcntl(a->fd, F_GETFD) < 0) { err = EBADF; break; }
                ek_table_set(t, a->fd, a->fd, false);
                break;
            case FA_CHDIR: {
                char nc[PATH_MAX];
                if (a->path[0] == '/') strlcpy(nc, a->path, sizeof(nc));
                else snprintf(nc, sizeof(nc), "%s/%s", cwd, a->path);
                char real[PATH_MAX];
                if (realpath(nc, real) == NULL) { err = errno; break; }
                strlcpy(cwd, real, sizeof(cwd));
                break;
            }
            case FA_FCHDIR: {
                int i2 = ek_table_find(t, a->fd);
                int src = i2 >= 0 ? t->fd[i2] : a->fd;
                char real[PATH_MAX];
                if (fcntl(src, F_GETPATH, real) != 0) { err = errno; break; }
                strlcpy(cwd, real, sizeof(cwd));
                break;
            }
        }
    }
    pthread_mutex_unlock(&gFALock);
    if (err == 0) {
        int fds[EK_MAXT], targets[EK_MAXT];
        for (int i = 0; i < t->n; i++) { fds[i] = t->fd[i]; targets[i] = t->target[i]; }
        bool exec = (flags & POSIX_SPAWN_SETEXEC) != 0;
        pid_t got = 0;
        pthread_mutex_lock(&gPersonaLock);
        ek_persona_t *persona = ek_persona(attr, false);
        tPersonaUID = persona ? persona->uid : -1;
        tPersonaGID = persona ? persona->gid : -1;
        pthread_mutex_unlock(&gPersonaLock);
        err = ek_spawn_rpc(found, argv, envp, cwd, fds, targets, t->n, pgroup,
                           (flags & POSIX_SPAWN_SETSID) != 0, (flags & POSIX_SPAWN_RESETIDS) != 0, exec, &got);
        tPersonaUID = tPersonaGID = -1;
        ek_table_free(t);
        free(t);
        if (err == 0 && exec) {
            if (ek_forking()) ek_fork_child_done(true, 0);
            ek_vanish();
        }
        if (err == 0 && pid) *pid = got;
        return err;
    }
    ek_table_free(t);
    free(t);
    return err;
}

static int ek_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                          const posix_spawnattr_t *attr, char *const argv[], char *const envp[])
{
    char found[PATH_MAX];
    if (!ek_find_executable(path, found, sizeof(found))) {
        if (!ek_builtin_name(path)) {
            ek_log("posix_spawn %s: not found", path ? path : "(null)");
            return ENOENT;
        }
        strlcpy(found, path, sizeof(found));
    }
    int err = ek_do_spawn(pid, found, fa, attr, argv, envp);
    if (err) ek_log("posix_spawn %s: %s", found, strerror(err));
    return err;
}

static int ek_posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *fa,
                           const posix_spawnattr_t *attr, char *const argv[], char *const envp[])
{
    char found[PATH_MAX];
    int err = ek_search_path(file, getenv("PATH"), found, sizeof(found));
    if (err == 0) err = ek_do_spawn(pid, found, fa, attr, argv, envp);
    if (err) ek_log("posix_spawnp %s: %s", file ? file : "(null)", strerror(err));
    return err;
}

// ---- exec ----

static int ek_exec_found(const char *found, char *const argv[], char *const envp[])
{
    int fds[EK_MAXT];
    int n = ek_inheritable_fds(fds, EK_MAXT);
    int err = ek_spawn_rpc(found, argv, envp, NULL, fds, fds, n, -1, false, false, true, NULL);
    if (err) { errno = err; return -1; }
    if (ek_forking()) ek_fork_child_done(true, 0);
    ek_vanish();
}

static int ek_execve(const char *path, char *const argv[], char *const envp[])
{
    char found[PATH_MAX];
    if (!ek_find_executable(path, found, sizeof(found))) {
        if (!ek_builtin_name(path)) { errno = ENOENT; return -1; }
        strlcpy(found, path, sizeof(found));
    }
    return ek_exec_found(found, argv, envp);
}

static int ek_execv(const char *path, char *const argv[])
{
    return ek_execve(path, argv, *_NSGetEnviron());
}

static int ek_execvP(const char *file, const char *searchPath, char *const argv[])
{
    char found[PATH_MAX];
    int err = ek_search_path(file, searchPath, found, sizeof(found));
    if (err) { errno = err; return -1; }
    return ek_exec_found(found, argv, *_NSGetEnviron());
}

static int ek_execvp(const char *file, char *const argv[])
{
    return ek_execvP(file, getenv("PATH"), argv);
}

static int ek_fexecve(int fd, char *const argv[], char *const envp[])
{
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != 0) return -1;
    return ek_exec_found(path, argv, envp);
}

#define EK_COLLECT_ARGS(first, ap, argv)                                    \
    char *argv[256];                                                          \
    int argc_ = 0;                                                            \
    argv[argc_++] = (char *)(first);                                          \
    while (argc_ < 255 && (argv[argc_] = va_arg(ap, char *)) != NULL) argc_++; \
    argv[argc_] = NULL;

static int ek_execl(const char *path, const char *arg0, ...)
{
    va_list ap;
    va_start(ap, arg0);
    EK_COLLECT_ARGS(arg0, ap, argv);
    va_end(ap);
    return ek_execve(path, argv, *_NSGetEnviron());
}

static int ek_execle(const char *path, const char *arg0, ...)
{
    va_list ap;
    va_start(ap, arg0);
    EK_COLLECT_ARGS(arg0, ap, argv);
    char **envp = va_arg(ap, char **);
    va_end(ap);
    return ek_execve(path, argv, envp);
}

static int ek_execlp(const char *file, const char *arg0, ...)
{
    va_list ap;
    va_start(ap, arg0);
    EK_COLLECT_ARGS(arg0, ap, argv);
    va_end(ap);
    return ek_execvp(file, argv);
}

// ---- system / popen ----

static const char *ek_shell(void)
{
    static char sh[PATH_MAX];
    if (sh[0] == '\0') {
        if (!ek_find_executable("/bin/sh", sh, sizeof(sh)) && !ek_find_executable("/usr/bin/bash", sh, sizeof(sh)))
            strlcpy(sh, "/bin/sh", sizeof(sh));
    }
    return sh;
}

static int ek_system(const char *cmd)
{
    if (cmd == NULL) return 1;
    char *argv[] = { "sh", "-c", (char *)cmd, NULL };
    struct sigaction ign = { .sa_handler = SIG_IGN }, oldint, oldquit;
    sigaction(SIGINT, &ign, &oldint);
    sigaction(SIGQUIT, &ign, &oldquit);
    sigset_t chld, old;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, &old);
    int fds[EK_MAXT];
    int n = ek_inheritable_fds(fds, EK_MAXT);
    pid_t pid = 0;
    int err = ek_spawn_rpc(ek_shell(), argv, NULL, NULL, fds, fds, n, -1, false, false, false, &pid);
    int status = -1;
    if (err == 0) {
        CFMutableDictionaryRef d = ek_dict_new();
        ek_dict_set_int(d, "pid", pid);
        ek_dict_set_int(d, "options", 0);
        CFDictionaryRef r = NULL;
        if (ek_call0(EK_OP_WAIT, d, &r) == 0 && r) status = (int)ek_dict_int(r, "status", 0);
        if (r) CFRelease(r);
        CFRelease(d);
    } else {
        status = W_EXITCODE(127, 0);
    }
    sigaction(SIGINT, &oldint, NULL);
    sigaction(SIGQUIT, &oldquit, NULL);
    sigprocmask(SIG_SETMASK, &old, NULL);
    return status;
}

typedef struct ek_popen { FILE *fp; pid_t pid; struct ek_popen *next; } ek_popen_t;
static ek_popen_t *gPopen;
static pthread_mutex_t gPopenLock = PTHREAD_MUTEX_INITIALIZER;

static FILE *ek_popen(const char *cmd, const char *mode)
{
    bool reading = mode && mode[0] == 'r';
    if (mode == NULL || (mode[0] != 'r' && mode[0] != 'w')) { errno = EINVAL; return NULL; }
    int p[2];
    if (pipe(p) != 0) return NULL;
    fcntl(p[0], F_SETFD, FD_CLOEXEC);
    fcntl(p[1], F_SETFD, FD_CLOEXEC);
    int fds[EK_MAXT], targets[EK_MAXT];
    int n = ek_inheritable_fds(fds, EK_MAXT - 1);
    for (int i = 0; i < n; i++) targets[i] = fds[i];
    int childEnd = reading ? p[1] : p[0];
    int target = reading ? 1 : 0;
    int k = -1;
    for (int i = 0; i < n; i++) if (targets[i] == target) k = i;
    if (k < 0) k = n++;
    fds[k] = childEnd;
    targets[k] = target;
    char *argv[] = { "sh", "-c", (char *)cmd, NULL };
    pid_t pid = 0;
    int err = ek_spawn_rpc(ek_shell(), argv, NULL, NULL, fds, targets, n, -1, false, false, false, &pid);
    close(childEnd);
    int mine = reading ? p[0] : p[1];
    if (err) { close(mine); errno = err; return NULL; }
    fcntl(mine, F_SETFD, 0);
    FILE *fp = fdopen(mine, reading ? "r" : "w");
    if (fp == NULL) { close(mine); return NULL; }
    ek_popen_t *e = malloc(sizeof(*e));
    e->fp = fp;
    e->pid = pid;
    pthread_mutex_lock(&gPopenLock);
    e->next = gPopen;
    gPopen = e;
    pthread_mutex_unlock(&gPopenLock);
    return fp;
}

static int ek_pclose(FILE *fp)
{
    pthread_mutex_lock(&gPopenLock);
    ek_popen_t **pp = &gPopen, *e = NULL;
    while (*pp) {
        if ((*pp)->fp == fp) { e = *pp; *pp = e->next; break; }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&gPopenLock);
    if (e == NULL) {
        static int (*realPclose)(FILE *);
        if (realPclose == NULL) realPclose = (int (*)(FILE *))dlsym(RTLD_DEFAULT, "pclose");
        return realPclose ? realPclose(fp) : fclose(fp);
    }
    fclose(fp);
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_int(d, "pid", e->pid);
    ek_dict_set_int(d, "options", 0);
    CFDictionaryRef r = NULL;
    int status = -1;
    if (ek_call0(EK_OP_WAIT, d, &r) == 0 && r) status = (int)ek_dict_int(r, "status", 0);
    if (r) CFRelease(r);
    CFRelease(d);
    free(e);
    return status;
}

// For NSTask (EKTask.m): a spawn with the child's stdin/stdout/stderr and directory, the way a
// guest's own posix_spawn would do it.
int ek_task_spawn(pid_t *pid, const char *path, char *const argv[], char *const envp[], const char *cwd,
                  int in, int out, int errfd)
{
    posix_spawn_file_actions_t fa;
    ek_fa_init(&fa);
    if (in >= 0) ek_fa_adddup2(&fa, in, 0);
    if (out >= 0) ek_fa_adddup2(&fa, out, 1);
    if (errfd >= 0) ek_fa_adddup2(&fa, errfd, 2);
    if (cwd && cwd[0]) ek_fa_addchdir(&fa, cwd);
    int r = ek_posix_spawn(pid, path, &fa, NULL, argv, envp);
    ek_fa_destroy(&fa);
    return r;
}

// The same as root, the way Sileo starts apt (persona uid 0; the kernel allows it for root or a
// program with the persona-mgmt entitlement).
int ek_task_spawn_root(pid_t *pid, const char *path, char *const argv[], char *const envp[], int in, int out, int errfd)
{
    posix_spawn_file_actions_t fa;
    ek_fa_init(&fa);
    if (in >= 0) ek_fa_adddup2(&fa, in, 0);
    if (out >= 0) ek_fa_adddup2(&fa, out, 1);
    if (errfd >= 0) ek_fa_adddup2(&fa, errfd, 2);
    posix_spawnattr_t attr;
    ek_attr_init(&attr);
    ek_attr_set_persona(&attr, 99, 1);
    ek_attr_set_persona_uid(&attr, 0);
    ek_attr_set_persona_gid(&attr, 0);
    int r = ek_posix_spawn(pid, path, &fa, &attr, argv, envp);
    ek_attr_destroy(&attr);
    ek_fa_destroy(&fa);
    return r;
}

void ek_spawn_install(void)
{
    ek_rebind((void *)posix_spawn_file_actions_init, (void *)ek_fa_init);
    ek_rebind((void *)posix_spawn_file_actions_destroy, (void *)ek_fa_destroy);
    ek_rebind((void *)posix_spawn_file_actions_addopen, (void *)ek_fa_addopen);
    ek_rebind((void *)posix_spawn_file_actions_addclose, (void *)ek_fa_addclose);
    ek_rebind((void *)posix_spawn_file_actions_adddup2, (void *)ek_fa_adddup2);
    ek_rebind((void *)posix_spawn_file_actions_addinherit_np, (void *)ek_fa_addinherit);
    pAddChdir = dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addchdir_np");
    pAddFchdir = dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addfchdir_np");
    ek_rebind_named("posix_spawn_file_actions_addchdir_np", (void *)ek_fa_addchdir);
    ek_rebind_named("posix_spawn_file_actions_addfchdir_np", (void *)ek_fa_addfchdir);
    ek_rebind_named("posix_spawnattr_set_persona_np", (void *)ek_attr_set_persona);
    ek_rebind_named("posix_spawnattr_set_persona_uid_np", (void *)ek_attr_set_persona_uid);
    ek_rebind_named("posix_spawnattr_set_persona_gid_np", (void *)ek_attr_set_persona_gid);
    ek_rebind((void *)posix_spawnattr_init, (void *)ek_attr_init);
    ek_rebind((void *)posix_spawnattr_destroy, (void *)ek_attr_destroy);
    ek_rebind((void *)posix_spawn, (void *)ek_posix_spawn);
    ek_rebind((void *)posix_spawnp, (void *)ek_posix_spawnp);
    ek_rebind((void *)execve, (void *)ek_execve);
    ek_rebind((void *)execv, (void *)ek_execv);
    ek_rebind((void *)execvp, (void *)ek_execvp);
    ek_rebind((void *)execvP, (void *)ek_execvP);
    ek_rebind((void *)execl, (void *)ek_execl);
    ek_rebind((void *)execle, (void *)ek_execle);
    ek_rebind((void *)execlp, (void *)ek_execlp);
    ek_rebind_named("fexecve", (void *)ek_fexecve);
    ek_rebind_named("system", (void *)ek_system);
    ek_rebind_named("popen", (void *)ek_popen);
    ek_rebind_named("pclose", (void *)ek_pclose);
}
