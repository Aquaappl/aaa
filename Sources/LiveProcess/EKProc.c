// Escapist — process identity inside a guest: the kernel's virtual pids, process groups,
// sessions and credentials replace the extension process's real ones for guest code.
#include "EKGuest.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include "EKProcInfo.h"
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

// ---- helpers ----

int ek_real_kill(pid_t pid, int sig) { return kill(pid, sig); }

static int ek_fail(int err)
{
    errno = err;
    return -1;
}

static CFMutableDictionaryRef ek_req_int(const char *k1, int64_t v1, const char *k2, int64_t v2)
{
    CFMutableDictionaryRef d = ek_dict_new();
    if (k1) ek_dict_set_int(d, k1, v1);
    if (k2) ek_dict_set_int(d, k2, v2);
    return d;
}

// Kernel description of a process ({pid ppid pgid sid uid euid … path name}); retained or NULL.
static CFDictionaryRef ek_proc_get(pid_t pid, bool orReal)
{
    CFMutableDictionaryRef d = ek_req_int("pid", pid, NULL, 0);
    if (orReal) ek_dict_set_bool(d, "orreal", true);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_PROC_GET, d, &r);
    CFRelease(d);
    if (err) { if (r) CFRelease(r); errno = err; return NULL; }
    return r;
}

typedef struct { pid_t real, vpid; uid_t euid, ruid; gid_t egid, rgid; double t; } ek_realcache_t;
static ek_realcache_t gRealCache[32];
static pthread_mutex_t gRealLock = PTHREAD_MUTEX_INITIALIZER;

bool ek_proc_from_real(pid_t real, pid_t *vpid, uid_t *euid, gid_t *egid, uid_t *ruid, gid_t *rgid)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    double now = tv.tv_sec + tv.tv_usec / 1e6;
    pthread_mutex_lock(&gRealLock);
    for (int i = 0; i < 32; i++) {
        ek_realcache_t *c = &gRealCache[i];
        if (c->real == real && now - c->t < 2.0) {
            if (vpid) *vpid = c->vpid;
            if (euid) *euid = c->euid;
            if (egid) *egid = c->egid;
            if (ruid) *ruid = c->ruid;
            if (rgid) *rgid = c->rgid;
            pthread_mutex_unlock(&gRealLock);
            return true;
        }
    }
    pthread_mutex_unlock(&gRealLock);
    CFMutableDictionaryRef d = ek_req_int("realpid", real, NULL, 0);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_PROC_GET, d, &r);
    CFRelease(d);
    if (err || r == NULL) { if (r) CFRelease(r); return false; }
    ek_realcache_t c = {
        .real = real, .vpid = (pid_t)ek_dict_int(r, "pid", 0), .euid = (uid_t)ek_dict_int(r, "euid", 501),
        .ruid = (uid_t)ek_dict_int(r, "uid", 501), .egid = (gid_t)ek_dict_int(r, "egid", 501),
        .rgid = (gid_t)ek_dict_int(r, "gid", 501), .t = now,
    };
    CFRelease(r);
    pthread_mutex_lock(&gRealLock);
    static int next;
    gRealCache[next++ % 32] = c;
    pthread_mutex_unlock(&gRealLock);
    if (vpid) *vpid = c.vpid;
    if (euid) *euid = c.euid;
    if (egid) *egid = c.egid;
    if (ruid) *ruid = c.ruid;
    if (rgid) *rgid = c.rgid;
    return true;
}

// ---- pids, groups, sessions ----

static pid_t ek_getpid(void) { return ek_id.pid; }
static pid_t ek_getppid(void) { return ek_id.ppid; }
static pid_t ek_getpgrp(void) { return ek_id.pgid; }

static pid_t ek_getpgid(pid_t pid)
{
    if (pid == 0 || pid == ek_id.pid) return ek_id.pgid;
    CFDictionaryRef r = ek_proc_get(pid, false);
    if (r == NULL) return -1;
    pid_t pg = (pid_t)ek_dict_int(r, "pgid", 0);
    CFRelease(r);
    return pg;
}

static pid_t ek_getsid(pid_t pid)
{
    if (pid == 0 || pid == ek_id.pid) return ek_id.sid;
    CFDictionaryRef r = ek_proc_get(pid, false);
    if (r == NULL) return -1;
    pid_t s = (pid_t)ek_dict_int(r, "sid", 0);
    CFRelease(r);
    return s;
}

static int ek_setpgid(pid_t pid, pid_t pgid)
{
    CFMutableDictionaryRef d = ek_req_int("pid", pid, "pgid", pgid);
    int err = ek_call0(EK_OP_SETPGID, d, NULL);
    CFRelease(d);
    if (err) return ek_fail(err);
    if (pid == 0 || pid == ek_id.pid) ek_id.pgid = pgid == 0 ? ek_id.pid : pgid;
    return 0;
}

static int ek_setpgrp(void) { return ek_setpgid(0, 0); }

static pid_t ek_setsid(void)
{
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_SETSID, NULL, &r);
    if (err) { if (r) CFRelease(r); return ek_fail(err); }
    if (r) CFRelease(r);
    ek_id.sid = ek_id.pid;
    ek_id.pgid = ek_id.pid;
    return ek_id.sid;
}

// ---- credentials ----

static uid_t ek_getuid(void) { return ek_id.uid; }
static uid_t ek_geteuid(void) { return ek_id.euid; }
static gid_t ek_getgid(void) { return ek_id.gid; }
static gid_t ek_getegid(void) { return ek_id.egid; }

static int ek_setcred(int64_t u, int64_t e, int64_t s, int64_t g, int64_t eg, int64_t sg)
{
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_int(d, "uid", u); ek_dict_set_int(d, "euid", e); ek_dict_set_int(d, "suid", s);
    ek_dict_set_int(d, "gid", g); ek_dict_set_int(d, "egid", eg); ek_dict_set_int(d, "sgid", sg);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_SETCRED, d, &r);
    CFRelease(d);
    if (err == 0 && r) {
        ek_id.uid = (uid_t)ek_dict_int(r, "uid", ek_id.uid);
        ek_id.euid = (uid_t)ek_dict_int(r, "euid", ek_id.euid);
        ek_id.suid = (uid_t)ek_dict_int(r, "suid", ek_id.suid);
        ek_id.gid = (gid_t)ek_dict_int(r, "gid", ek_id.gid);
        ek_id.egid = (gid_t)ek_dict_int(r, "egid", ek_id.egid);
        ek_id.sgid = (gid_t)ek_dict_int(r, "sgid", ek_id.sgid);
    } else if (err == EIO) {
        // no kernel (should not happen): keep the change locally
        if (u >= 0) ek_id.uid = (uid_t)u;
        if (e >= 0) ek_id.euid = (uid_t)e;
        if (s >= 0) ek_id.suid = (uid_t)s;
        if (g >= 0) ek_id.gid = (gid_t)g;
        if (eg >= 0) ek_id.egid = (gid_t)eg;
        if (sg >= 0) ek_id.sgid = (gid_t)sg;
        err = 0;
    }
    if (r) CFRelease(r);
    return err ? ek_fail(err) : 0;
}

static int ek_setuid(uid_t u)
{
    if (ek_id.euid == 0) return ek_setcred(u, u, u, -1, -1, -1);
    if (u == ek_id.uid || u == ek_id.suid) return ek_setcred(-1, u, -1, -1, -1, -1);
    return ek_fail(EPERM);
}

static int ek_seteuid(uid_t u)
{
    if (ek_id.euid == 0 || u == ek_id.uid || u == ek_id.suid) return ek_setcred(-1, u, -1, -1, -1, -1);
    return ek_fail(EPERM);
}

static int ek_setreuid(uid_t r, uid_t e)
{
    int64_t nr = r == (uid_t)-1 ? -1 : r, ne = e == (uid_t)-1 ? -1 : e, ns = -1;
    if (ek_id.euid != 0) {
        if (nr >= 0 && nr != ek_id.uid && nr != ek_id.euid) return ek_fail(EPERM);
        if (ne >= 0 && ne != ek_id.uid && ne != ek_id.euid && ne != ek_id.suid) return ek_fail(EPERM);
    }
    if (nr >= 0 || (ne >= 0 && ne != ek_id.uid)) ns = ne >= 0 ? ne : ek_id.euid;
    return ek_setcred(nr, ne, ns, -1, -1, -1);
}

static int ek_setgid(gid_t g)
{
    if (ek_id.euid == 0) return ek_setcred(-1, -1, -1, g, g, g);
    if (g == ek_id.gid || g == ek_id.sgid) return ek_setcred(-1, -1, -1, -1, g, -1);
    return ek_fail(EPERM);
}

static int ek_setegid(gid_t g)
{
    if (ek_id.euid == 0 || g == ek_id.gid || g == ek_id.sgid) return ek_setcred(-1, -1, -1, -1, g, -1);
    return ek_fail(EPERM);
}

static int ek_setregid(gid_t r, gid_t e)
{
    int64_t nr = r == (gid_t)-1 ? -1 : r, ne = e == (gid_t)-1 ? -1 : e, ns = -1;
    if (ek_id.euid != 0) {
        if (nr >= 0 && nr != ek_id.gid && nr != ek_id.egid) return ek_fail(EPERM);
        if (ne >= 0 && ne != ek_id.gid && ne != ek_id.egid && ne != ek_id.sgid) return ek_fail(EPERM);
    }
    if (nr >= 0 || (ne >= 0 && ne != ek_id.gid)) ns = ne >= 0 ? ne : ek_id.egid;
    return ek_setcred(-1, -1, -1, nr, ne, ns);
}

static int ek_getgroups(int n, gid_t *list)
{
    if (n == 0) return 1;
    if (n < 1) return ek_fail(EINVAL);
    list[0] = ek_id.egid;
    return 1;
}

static int ek_setgroups(int n, const gid_t *list)
{
    (void)n; (void)list;
    return ek_id.euid == 0 ? 0 : ek_fail(EPERM);
}

static int ek_initgroups(const char *name, int basegid)
{
    (void)name; (void)basegid;
    return ek_id.euid == 0 ? 0 : ek_fail(EPERM);
}

static int ek_issetugid(void) { return 0; }

static int ek_setlogin(const char *name)
{
    if (ek_id.euid != 0) return ek_fail(EPERM);
    strlcpy(ek_id.login, name ? name : "", sizeof(ek_id.login));
    return 0;
}

static char *ek_getlogin(void)
{
    static char buf[MAXLOGNAME];
    if (ek_id.login[0]) { strlcpy(buf, ek_id.login, sizeof(buf)); return buf; }
    strlcpy(buf, ek_id.uid == 0 ? "root" : "mobile", sizeof(buf));
    return buf;
}

static int ek_getlogin_r(char *buf, size_t size)
{
    const char *l = ek_getlogin();
    if (strlen(l) >= size) return ERANGE;
    strlcpy(buf, l, size);
    return 0;
}

// ---- signals ----

static int ek_kill(pid_t pid, int sig)
{
    if (pid == ek_id.pid && !ek_forking()) return ek_real_kill(getpid(), sig);
    CFMutableDictionaryRef d = ek_req_int("pid", pid, "sig", sig);
    int err = ek_call0(EK_OP_KILL, d, NULL);
    CFRelease(d);
    return err ? ek_fail(err) : 0;
}

static int ek_killpg(pid_t pg, int sig)
{
    if (pg < 0) return ek_fail(EINVAL);
    return ek_kill(pg == 0 ? 0 : -pg, sig);
}

// ---- waiting ----

static pid_t ek_wait4(pid_t pid, int *status, int options, struct rusage *ru)
{
    if (ru) memset(ru, 0, sizeof(*ru));
    // parked children run now: in a real system they would have been running all along
    ek_fork_run_parked();
    CFMutableDictionaryRef d = ek_req_int("pid", pid, "options", options);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_WAIT, d, &r);
    CFRelease(d);
    if (err) { if (r) CFRelease(r); return ek_fail(err); }
    pid_t got = (pid_t)ek_dict_int(r, "pid", 0);
    if (status) *status = (int)ek_dict_int(r, "status", 0);
    if (r) CFRelease(r);
    return got;
}

static pid_t ek_waitpid(pid_t pid, int *status, int options) { return ek_wait4(pid, status, options, NULL); }
pid_t ek_task_wait(pid_t pid, int *status, int options) { return ek_wait4(pid, status, options, NULL); }
int ek_task_kill(pid_t pid, int sig) { return ek_kill(pid, sig); }
static pid_t ek_wait(int *status) { return ek_wait4(-1, status, 0, NULL); }
static pid_t ek_wait3(int *status, int options, struct rusage *ru) { return ek_wait4(-1, status, options, ru); }

static int ek_waitid(idtype_t idtype, id_t id, siginfo_t *info, int options)
{
    pid_t pid = idtype == P_PID ? (pid_t)id : idtype == P_PGID ? -(pid_t)id : -1;
    int status = 0;
    pid_t got = ek_wait4(pid, &status, (options & WNOHANG) ? WNOHANG : 0, NULL);
    if (got < 0) return -1;
    if (info) {
        memset(info, 0, sizeof(*info));
        if (got > 0) {
            info->si_signo = SIGCHLD;
            info->si_pid = got;
            if (WIFSIGNALED(status)) { info->si_code = CLD_KILLED; info->si_status = WTERMSIG(status); }
            else { info->si_code = CLD_EXITED; info->si_status = WEXITSTATUS(status); }
        }
    }
    return 0;
}

// ---- exit ----

static int gExitStatus;
static bool gExitReported;

static void ek_report_exit(int status)
{
    if (gExitReported || ek_forking()) return;
    gExitReported = true;
    CFMutableDictionaryRef d = ek_req_int("status", status, NULL, 0);
    ek_call0(EK_OP_EXIT, d, NULL);
    CFRelease(d);
}

static void ek_atexit_last(void)
{
    fflush(NULL);
    ek_report_exit(W_EXITCODE(gExitStatus & 0xff, 0));
}

static void ek_exit(int status) __attribute__((noreturn));
static void ek_exit(int status)
{
    if (ek_forking()) {
        fflush(NULL);
        ek_fork_child_done(false, W_EXITCODE(status & 0xff, 0));
    }
    ek_fork_run_parked();
    gExitStatus = status;
    exit(status);
}

void ek_exit_process(int status)
{
    ek_fork_run_parked();
    gExitStatus = status;
    exit(status);
}

static void ek__exit(int status) __attribute__((noreturn));
static void ek__exit(int status)
{
    if (ek_forking()) ek_fork_child_done(false, W_EXITCODE(status & 0xff, 0));
    ek_fork_run_parked();
    ek_report_exit(W_EXITCODE(status & 0xff, 0));
    _exit(status);
}

void ek_vanish(void)
{
    gExitReported = true;
    _exit(0);
}

static int ek_daemon(int nochdir, int noclose)
{
    if (ek_id.sid != ek_id.pid) ek_setsid();
    if (!nochdir) chdir(ek_proc.jbroot[0] ? ek_proc.jbroot : "/");
    if (!noclose) {
        int fd = open("/dev/null", O_RDWR);
        if (fd >= 0) { dup2(fd, 0); dup2(fd, 1); dup2(fd, 2); if (fd > 2) close(fd); }
    }
    return 0;
}

// ---- other processes ----

// A rootless program (converted by roothide Patcher) compares process paths with "/var/jb/…"
// (tweaksettings-utility only obeys TweakSettings: strcmp of its parent's path): it sees jbroot
// paths as /var/jb, as on a rootless jailbreak (EKRootless.c).
static int ek_pidpath_out(const char *path, void *buf, uint32_t size)
{
    size_t n;
    size_t jl = ek_proc.jbrootLen;
    if (ek_rootless_program && jl && strncmp(path, ek_proc.jbroot, jl) == 0 && (path[jl] == '/' || path[jl] == '\0'))
        n = (size_t)snprintf(buf, size, "/var/jb%s", path + jl);
    else
        n = strlcpy(buf, path, size);
    return (int)MIN(n, size);
}

static int ek_proc_pidpath(int pid, void *buf, uint32_t size)
{
    if (pid == ek_id.pid) return ek_pidpath_out(ek_proc.path, buf, size);
    CFDictionaryRef r = ek_proc_get(pid, true);
    if (r == NULL) { errno = ESRCH; return 0; }
    char path[PATH_MAX] = "";
    ek_dict_string(r, "path", path, sizeof(path));
    CFRelease(r);
    char d[PATH_MAX + 32];
    snprintf(d, sizeof(d), "pid %d → %s", pid, path);
    ek_log_once("proc_pidpath", d);
    return ek_pidpath_out(path, buf, size);
}

// the token form; tokens we hand out carry the virtual pid
static int ek_proc_pidpath_audittoken(audit_token_t *token, void *buf, uint32_t size)
{
    if (token == NULL) { errno = EINVAL; return 0; }
    ek_log_once("proc_pidpath_audittoken", NULL);
    return ek_proc_pidpath((int)token->val[5], buf, size);
}

static int ek_proc_name(int pid, void *buf, uint32_t size)
{
    CFDictionaryRef r = ek_proc_get(pid == ek_id.pid ? 0 : pid, true);
    if (r == NULL) { errno = ESRCH; return 0; }
    char name[MAXCOMLEN + 1] = "";
    ek_dict_string(r, "name", name, sizeof(name));
    CFRelease(r);
    size_t n = strlcpy(buf, name, size);
    return (int)MIN(n, size);
}

static int ek_list_pids(pid_t *out, int max)
{
    CFDictionaryRef r = NULL;
    if (ek_call0(EK_OP_PROC_LIST, NULL, &r) || r == NULL) { if (r) CFRelease(r); return 0; }
    CFArrayRef pids = ek_dict_get(r, "pids");
    int n = 0;
    if (pids && CFGetTypeID(pids) == CFArrayGetTypeID()) {
        for (CFIndex i = 0; i < CFArrayGetCount(pids) && n < max; i++) {
            int64_t v = 0;
            CFNumberGetValue(CFArrayGetValueAtIndex(pids, i), kCFNumberSInt64Type, &v);
            if (out) out[n] = (pid_t)v;
            n++;
        }
    }
    CFRelease(r);
    return n;
}

static int ek_proc_listallpids(void *buf, int size)
{
    int max = buf ? size / (int)sizeof(pid_t) : 4096;
    return ek_list_pids(buf, max);
}

static int ek_proc_listpids(uint32_t type, uint32_t typeinfo, void *buf, int size)
{
    (void)typeinfo;
    if (type != PROC_ALL_PIDS) return 0;
    int n = ek_list_pids(buf, buf ? size / (int)sizeof(pid_t) : 4096);
    return n * (int)sizeof(pid_t);
}

static void ek_fill_bsdinfo(CFDictionaryRef r, struct ek_proc_bsdinfo *bi)
{
    memset(bi, 0, sizeof(*bi));
    bi->pbi_pid = (uint32_t)ek_dict_int(r, "pid", 0);
    bi->pbi_ppid = (uint32_t)ek_dict_int(r, "ppid", 0);
    bi->pbi_pgid = (uint32_t)ek_dict_int(r, "pgid", 0);
    bi->pbi_uid = (uid_t)ek_dict_int(r, "euid", 0);
    bi->pbi_gid = (gid_t)ek_dict_int(r, "egid", 0);
    bi->pbi_ruid = (uid_t)ek_dict_int(r, "uid", 0);
    bi->pbi_rgid = (gid_t)ek_dict_int(r, "gid", 0);
    bi->pbi_svuid = bi->pbi_uid;
    bi->pbi_svgid = bi->pbi_gid;
    bi->pbi_status = ek_dict_int(r, "state", 2) == 3 ? SZOMB : SRUN;
    bi->pbi_nice = 0;
    double st = (double)ek_dict_int(r, "start", 0);
    bi->pbi_start_tvsec = (uint64_t)st;
    ek_dict_string(r, "name", bi->pbi_comm, sizeof(bi->pbi_comm));
    ek_dict_string(r, "name", bi->pbi_name, sizeof(bi->pbi_name));
}

static int ek_proc_pidinfo(int pid, int flavor, uint64_t arg, void *buf, int size)
{
    if (pid == ek_id.pid || pid == 0) pid = getpid();   // our own real process
    else if (flavor == EK_PROC_PIDTBSDINFO || flavor == EK_PROC_PIDT_SHORTBSDINFO) {
        CFDictionaryRef r = ek_proc_get(pid, false);
        if (r == NULL) { errno = ESRCH; return 0; }
        if (flavor == EK_PROC_PIDTBSDINFO && size >= (int)sizeof(struct ek_proc_bsdinfo)) {
            ek_fill_bsdinfo(r, buf);
            CFRelease(r);
            return sizeof(struct ek_proc_bsdinfo);
        }
        if (flavor == EK_PROC_PIDT_SHORTBSDINFO && size >= (int)sizeof(struct ek_proc_bsdshortinfo)) {
            struct ek_proc_bsdinfo bi;
            ek_fill_bsdinfo(r, &bi);
            struct ek_proc_bsdshortinfo *s = buf;
            memset(s, 0, sizeof(*s));
            s->pbsi_pid = bi.pbi_pid; s->pbsi_ppid = bi.pbi_ppid; s->pbsi_pgid = bi.pbi_pgid;
            s->pbsi_status = bi.pbi_status; s->pbsi_uid = bi.pbi_uid; s->pbsi_gid = bi.pbi_gid;
            s->pbsi_ruid = bi.pbi_ruid; s->pbsi_rgid = bi.pbi_rgid; s->pbsi_svuid = bi.pbi_svuid; s->pbsi_svgid = bi.pbi_svgid;
            memcpy(s->pbsi_comm, bi.pbi_comm, sizeof(s->pbsi_comm));
            CFRelease(r);
            return sizeof(struct ek_proc_bsdshortinfo);
        }
        CFRelease(r);
        errno = EINVAL;
        return 0;
    } else {
        errno = ESRCH;
        return 0;
    }
    int n = proc_pidinfo(pid, flavor, arg, buf, size);
    if (n > 0 && flavor == EK_PROC_PIDTBSDINFO && size >= (int)sizeof(struct ek_proc_bsdinfo)) {
        struct ek_proc_bsdinfo *bi = buf;
        bi->pbi_pid = (uint32_t)ek_id.pid; bi->pbi_ppid = (uint32_t)ek_id.ppid; bi->pbi_pgid = (uint32_t)ek_id.pgid;
        bi->pbi_uid = ek_id.euid; bi->pbi_gid = ek_id.egid; bi->pbi_ruid = ek_id.uid; bi->pbi_rgid = ek_id.gid;
        bi->pbi_svuid = ek_id.suid; bi->pbi_svgid = ek_id.sgid;
    }
    return n;
}

// sysctl kern.proc.* — what ps, pgrep and friends read.
static void ek_fill_kinfo(CFDictionaryRef r, struct kinfo_proc *kp)
{
    memset(kp, 0, sizeof(*kp));
    kp->kp_proc.p_pid = (pid_t)ek_dict_int(r, "pid", 0);
    kp->kp_proc.p_stat = ek_dict_int(r, "state", 2) == 3 ? SZOMB : SRUN;
    kp->kp_proc.p_starttime.tv_sec = (long)ek_dict_int(r, "start", 0);
    ek_dict_string(r, "name", kp->kp_proc.p_comm, sizeof(kp->kp_proc.p_comm));
    kp->kp_eproc.e_ppid = (pid_t)ek_dict_int(r, "ppid", 0);
    kp->kp_eproc.e_pgid = (pid_t)ek_dict_int(r, "pgid", 0);
    kp->kp_eproc.e_ucred.cr_uid = (uid_t)ek_dict_int(r, "euid", 0);
    kp->kp_eproc.e_ucred.cr_ngroups = 1;
    kp->kp_eproc.e_ucred.cr_groups[0] = (gid_t)ek_dict_int(r, "egid", 0);
    kp->kp_eproc.e_pcred.p_ruid = (uid_t)ek_dict_int(r, "uid", 0);
    kp->kp_eproc.e_pcred.p_rgid = (gid_t)ek_dict_int(r, "gid", 0);
    kp->kp_eproc.e_pcred.p_svuid = kp->kp_eproc.e_ucred.cr_uid;
    kp->kp_eproc.e_pcred.p_svgid = kp->kp_eproc.e_ucred.cr_groups[0];
    kp->kp_eproc.e_tdev = NODEV;
}

static int ek_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
{
    if (namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        int what = name[2];
        if (what == KERN_PROC_PID && namelen >= 4) {
            pid_t pid = name[3];
            if (pid == ek_id.pid) {
                int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
                int r = sysctl(mib, 4, oldp, oldlenp, newp, newlen);
                if (r == 0 && oldp && *oldlenp >= sizeof(struct kinfo_proc)) {
                    struct kinfo_proc *kp = oldp;
                    kp->kp_proc.p_pid = ek_id.pid;
                    kp->kp_eproc.e_ppid = ek_id.ppid;
                    kp->kp_eproc.e_pgid = ek_id.pgid;
                    kp->kp_eproc.e_ucred.cr_uid = ek_id.euid;
                    kp->kp_eproc.e_pcred.p_ruid = ek_id.uid;
                    kp->kp_eproc.e_pcred.p_rgid = ek_id.gid;
                }
                return r;
            }
            CFDictionaryRef r = ek_proc_get(pid, false);
            if (r == NULL) { if (oldlenp) *oldlenp = 0; return 0; }
            if (oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) ek_fill_kinfo(r, oldp);
            if (oldlenp) *oldlenp = sizeof(struct kinfo_proc);
            CFRelease(r);
            return 0;
        }
        if (what == KERN_PROC_ALL || what == KERN_PROC_UID || what == KERN_PROC_RUID || what == KERN_PROC_PGRP ||
            what == KERN_PROC_SESSION || what == KERN_PROC_TTY) {
            pid_t pids[1024];
            int n = ek_list_pids(pids, 1024);
            size_t need = (size_t)n * sizeof(struct kinfo_proc);
            if (oldp == NULL) { if (oldlenp) *oldlenp = need + 16 * sizeof(struct kinfo_proc); return 0; }
            size_t cap = oldlenp ? *oldlenp / sizeof(struct kinfo_proc) : 0;
            size_t k = 0;
            for (int i = 0; i < n && k < cap; i++) {
                CFDictionaryRef r = ek_proc_get(pids[i], false);
                if (r == NULL) continue;
                bool keep = true;
                if (namelen >= 4) {
                    if (what == KERN_PROC_UID) keep = ek_dict_int(r, "euid", -1) == name[3];
                    else if (what == KERN_PROC_RUID) keep = ek_dict_int(r, "uid", -1) == name[3];
                    else if (what == KERN_PROC_PGRP) keep = ek_dict_int(r, "pgid", -1) == name[3];
                    else if (what == KERN_PROC_SESSION) keep = ek_dict_int(r, "sid", -1) == name[3];
                }
                if (keep) ek_fill_kinfo(r, (struct kinfo_proc *)oldp + k++);
                CFRelease(r);
            }
            if (oldlenp) *oldlenp = k * sizeof(struct kinfo_proc);
            return 0;
        }
    }
    return sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

void ek_proc_install(void)
{
    atexit(ek_atexit_last);
    ek_rebind((void *)getpid, (void *)ek_getpid);
    ek_rebind((void *)getppid, (void *)ek_getppid);
    ek_rebind((void *)getpgrp, (void *)ek_getpgrp);
    ek_rebind((void *)getpgid, (void *)ek_getpgid);
    ek_rebind((void *)getsid, (void *)ek_getsid);
    ek_rebind((void *)setpgid, (void *)ek_setpgid);
    ek_rebind_named("setpgrp", (void *)ek_setpgrp);
    ek_rebind((void *)setsid, (void *)ek_setsid);
    ek_rebind((void *)getuid, (void *)ek_getuid);
    ek_rebind((void *)geteuid, (void *)ek_geteuid);
    ek_rebind((void *)getgid, (void *)ek_getgid);
    ek_rebind((void *)getegid, (void *)ek_getegid);
    ek_rebind((void *)setuid, (void *)ek_setuid);
    ek_rebind((void *)seteuid, (void *)ek_seteuid);
    ek_rebind((void *)setreuid, (void *)ek_setreuid);
    ek_rebind((void *)setgid, (void *)ek_setgid);
    ek_rebind((void *)setegid, (void *)ek_setegid);
    ek_rebind((void *)setregid, (void *)ek_setregid);
    ek_rebind((void *)getgroups, (void *)ek_getgroups);
    ek_rebind((void *)setgroups, (void *)ek_setgroups);
    ek_rebind((void *)initgroups, (void *)ek_initgroups);
    ek_rebind((void *)issetugid, (void *)ek_issetugid);
    ek_rebind((void *)setlogin, (void *)ek_setlogin);
    ek_rebind((void *)getlogin, (void *)ek_getlogin);
    ek_rebind((void *)getlogin_r, (void *)ek_getlogin_r);
    ek_rebind((void *)kill, (void *)ek_kill);
    ek_rebind((void *)killpg, (void *)ek_killpg);
    ek_rebind((void *)wait4, (void *)ek_wait4);
    ek_rebind((void *)waitpid, (void *)ek_waitpid);
    ek_rebind((void *)wait, (void *)ek_wait);
    ek_rebind((void *)wait3, (void *)ek_wait3);
    ek_rebind((void *)waitid, (void *)ek_waitid);
    ek_rebind((void *)exit, (void *)ek_exit);
    ek_rebind((void *)_exit, (void *)ek__exit);
    ek_rebind((void *)_Exit, (void *)ek__exit);
    ek_rebind_named("daemon", (void *)ek_daemon);
    ek_rebind((void *)proc_pidpath, (void *)ek_proc_pidpath);
    ek_rebind_named("proc_pidpath_audittoken", (void *)ek_proc_pidpath_audittoken);
    ek_rebind((void *)proc_name, (void *)ek_proc_name);
    ek_rebind((void *)proc_listallpids, (void *)ek_proc_listallpids);
    ek_rebind((void *)proc_listpids, (void *)ek_proc_listpids);
    ek_rebind((void *)proc_pidinfo, (void *)ek_proc_pidinfo);
    ek_rebind((void *)sysctl, (void *)ek_sysctl);
}
