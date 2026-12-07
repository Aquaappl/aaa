// Escapist — files as a guest sees them.
//
// 1. Paths a sandboxed process may not use. /var/jb (rootless programs) is the jbroot. var/mobile (outside Containers), var/root, tmp,
//    var/tmp, var/run and var/log of the real root are kept in Escapist's rootfs instead.
//    (Programs in the jbroot do not need this: libroothide moves their paths into the jbroot.)
// 2. Ownership. Every real file belongs to mobile; stat() reports the owner and set-id bits the
//    file is meant to have (EKMeta.h), chown() records them, chmod() keeps set-id bits.
// 3. Terminals. The kernel's emulated terminals are socket pairs; isatty, termios, window size,
//    the foreground process group, controlling terminals and /dev/tty go to the kernel for them.
#include "EKGuest.h"
#include "../Shared/EKMeta.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

extern int fileport_makefd(mach_port_t port);

// ---- path mapping ----

static const struct { const char *prefix; size_t len; const char *to; } gMaps[] = {
    { "/private/var/mobile", 19, "/var/mobile" }, { "/var/mobile", 11, "/var/mobile" },
    { "/private/var/root", 17, "/var/root" },     { "/var/root", 9, "/var/root" },
    { "/private/var/tmp", 16, "/var/tmp" },       { "/var/tmp", 8, "/var/tmp" },
    { "/private/tmp", 12, "/var/tmp" },           { "/tmp", 4, "/var/tmp" },
    { "/private/var/run", 16, "/var/run" },       { "/var/run", 8, "/var/run" },
    { "/private/var/log", 16, "/var/log" },       { "/var/log", 8, "/var/log" },
};

const char *ek_map_path(const char *path, char *buf, size_t size)
{
    if (path == NULL || path[0] != '/' || ek_proc.rootfsLen == 0) return NULL;
    if (path[1] != 'v' && path[1] != 't' && path[1] != 'p') return NULL;
    // /var/jb: rootless programs converted by roothide Patcher (EKRootless.c) mean the jbroot
    if (ek_proc.jbrootLen) {
        const char *jb = strncmp(path, "/var/jb", 7) == 0 ? path + 7 : strncmp(path, "/private/var/jb", 15) == 0 ? path + 15 : NULL;
        if (jb && (*jb == '\0' || *jb == '/')) {
            snprintf(buf, size, "%s%s", ek_proc.jbroot, jb);
            return buf;
        }
    }
    for (size_t i = 0; i < sizeof(gMaps) / sizeof(gMaps[0]); i++) {
        size_t n = gMaps[i].len;
        if (strncmp(path, gMaps[i].prefix, n) != 0 || (path[n] != '\0' && path[n] != '/')) continue;
        const char *rest = path + n;
        if (strcmp(gMaps[i].to, "/var/mobile") == 0 && strncmp(rest, "/Containers", 11) == 0 && (rest[11] == '\0' || rest[11] == '/'))
            return NULL;   // real app containers (ours among them) stay where they are
        snprintf(buf, size, "%s%s%s", ek_proc.rootfs, gMaps[i].to, rest);
        return buf;
    }
    return NULL;
}

#define MAP(p, var) char var##_buf[PATH_MAX]; const char *var = ek_map_path((p), var##_buf, sizeof(var##_buf)); if (var == NULL) var = (p)

// dirfd-relative paths are mapped only when absolute
#define MAPAT(fd, p, var) char var##_buf[PATH_MAX]; const char *var = ((p) && (p)[0] == '/') ? ek_map_path((p), var##_buf, sizeof(var##_buf)) : NULL; if (var == NULL) var = (p)

// ---- ownership ----

static void ek_meta_apply(const char *path, int fd, bool nofollow, struct stat *st)
{
    if (!S_ISREG(st->st_mode) && !S_ISDIR(st->st_mode) && !S_ISLNK(st->st_mode)) return;
    ek_meta_t m;
    ek_meta_read(path, fd, nofollow, ek_proc.jbrootLen ? ek_proc.jbroot : NULL, &m);
    if (!m.known) return;
    st->st_uid = m.uid;
    st->st_gid = m.gid;
    st->st_mode = (st->st_mode & ~(mode_t)07000) | m.setid;
}

static int ek_stat(const char *p, struct stat *st)
{
    MAP(p, m);
    int r = stat(m, st);
    if (r == 0) ek_meta_apply(m, -1, false, st);
    return r;
}

static int ek_lstat(const char *p, struct stat *st)
{
    MAP(p, m);
    int r = lstat(m, st);
    if (r == 0) ek_meta_apply(m, -1, true, st);
    return r;
}

static int ek_fstat(int fd, struct stat *st)
{
    int r = fstat(fd, st);
    if (r == 0 && (S_ISREG(st->st_mode) || S_ISDIR(st->st_mode))) ek_meta_apply(NULL, fd, false, st);
    return r;
}

static int ek_fstatat(int dfd, const char *p, struct stat *st, int flag)
{
    MAPAT(dfd, p, m);
    int r = fstatat(dfd, m, st, flag);
    if (r == 0 && (S_ISREG(st->st_mode) || S_ISDIR(st->st_mode) || S_ISLNK(st->st_mode))) {
        char full[PATH_MAX];
        const char *q = m;
        if (m[0] != '/') {
            char dir[PATH_MAX];
            if (dfd == AT_FDCWD ? getcwd(dir, sizeof(dir)) != NULL : fcntl(dfd, F_GETPATH, dir) == 0) {
                snprintf(full, sizeof(full), "%s/%s", dir, m);
                q = full;
            } else {
                q = NULL;
            }
        }
        if (q) ek_meta_apply(q, -1, (flag & AT_SYMLINK_NOFOLLOW) != 0, st);
    }
    return r;
}

static bool ek_is_tty_name(const char *p)
{
    return p && strncmp(p, "/dev/ttys", 9) == 0;
}

// The owner a chown would leave, and whether this caller may do it.
static int ek_chown_common(const char *path, int fd, bool nofollow, uid_t uid, gid_t gid)
{
    struct stat st;
    int r = path ? (nofollow ? lstat(path, &st) : stat(path, &st)) : fstat(fd, &st);
    if (r != 0) return -1;
    ek_meta_t m;
    ek_meta_read(path, fd, nofollow, ek_proc.jbrootLen ? ek_proc.jbroot : NULL, &m);
    uid_t cu = m.known ? m.uid : st.st_uid;
    gid_t cg = m.known ? m.gid : st.st_gid;
    mode_t setid = m.known ? m.setid : (st.st_mode & 07000);
    uid_t nu = uid == (uid_t)-1 ? cu : uid;
    gid_t ng = gid == (gid_t)-1 ? cg : gid;
    if (ek_id.euid != 0 && (nu != cu || (ng != cg && ek_id.euid != cu))) { errno = EPERM; return -1; }
    if (S_ISLNK(st.st_mode)) return 0;   // links carry no attributes here
    if (ek_meta_write(path, fd, nofollow, nu, ng, setid) == 0 || errno == ENOTSUP) return 0;
    if (errno != EACCES && errno != EPERM) return -1;
    // the file system wants write permission for the attribute; root does not need it, and
    // dpkg creates every file and directory with mode 0 before it sets the owner
    mode_t mode = st.st_mode & 0777;
    int r2 = path ? chmod(path, mode | S_IWUSR) : fchmod(fd, mode | S_IWUSR);
    if (r2 != 0) { errno = EACCES; return -1; }
    int w = ek_meta_write(path, fd, nofollow, nu, ng, setid);
    int e = errno;
    if (path) chmod(path, mode); else fchmod(fd, mode);
    if (w != 0 && e != ENOTSUP) { errno = e; return -1; }
    return 0;
}

static int ek_chown(const char *p, uid_t u, gid_t g)
{
    if (ek_is_tty_name(p)) return 0;
    MAP(p, m);
    return ek_chown_common(m, -1, false, u, g);
}

static int ek_lchown(const char *p, uid_t u, gid_t g)
{
    MAP(p, m);
    return ek_chown_common(m, -1, true, u, g);
}

static int ek_fchown(int fd, uid_t u, gid_t g)
{
    return ek_chown_common(NULL, fd, false, u, g);
}

static int ek_fchownat(int dfd, const char *p, uid_t u, gid_t g, int flag)
{
    MAPAT(dfd, p, m);
    char full[PATH_MAX];
    if (m[0] != '/') {
        char dir[PATH_MAX];
        if (dfd == AT_FDCWD ? getcwd(dir, sizeof(dir)) == NULL : fcntl(dfd, F_GETPATH, dir) != 0) return -1;
        snprintf(full, sizeof(full), "%s/%s", dir, m);
        m = full;
    }
    return ek_chown_common(m, -1, (flag & AT_SYMLINK_NOFOLLOW) != 0, u, g);
}

static void ek_keep_setid(const char *path, int fd, bool nofollow, mode_t mode)
{
    char buf[64];
    ssize_t has = path ? getxattr(path, EK_META_XATTR, buf, sizeof(buf), 0, nofollow ? XATTR_NOFOLLOW : 0)
                       : fgetxattr(fd, EK_META_XATTR, buf, sizeof(buf), 0, 0);
    if (has <= 0 && !(mode & 06000)) return;
    ek_meta_t m;
    ek_meta_read(path, fd, nofollow, ek_proc.jbrootLen ? ek_proc.jbroot : NULL, &m);
    struct stat st;
    if (!m.known) {
        if ((path ? (nofollow ? lstat(path, &st) : stat(path, &st)) : fstat(fd, &st)) != 0) return;
        m.uid = st.st_uid;
        m.gid = st.st_gid;
    }
    ek_meta_write(path, fd, nofollow, m.uid, m.gid, mode & 07000);
}

static int ek_chmod(const char *p, mode_t mode)
{
    if (ek_is_tty_name(p)) return 0;
    MAP(p, m);
    int r = chmod(m, mode);
    if (r != 0 && errno == EPERM) r = chmod(m, mode & 01777);
    if (r == 0) ek_keep_setid(m, -1, false, mode);
    return r;
}

static int ek_fchmod(int fd, mode_t mode)
{
    int r = fchmod(fd, mode);
    if (r != 0 && errno == EPERM) r = fchmod(fd, mode & 01777);
    if (r == 0) ek_keep_setid(NULL, fd, false, mode);
    return r;
}

static int ek_lchmod(const char *p, mode_t mode)
{
    MAP(p, m);
    return lchmod(m, mode & 01777);
}

static int ek_fchmodat(int dfd, const char *p, mode_t mode, int flag)
{
    MAPAT(dfd, p, m);
    int r = fchmodat(dfd, m, mode, flag);
    if (r != 0 && errno == EPERM) r = fchmodat(dfd, m, mode & 01777, flag);
    if (r == 0 && (mode & 06000)) {
        int fd = openat(dfd, m, O_RDONLY | O_CLOEXEC | ((flag & AT_SYMLINK_NOFOLLOW) ? O_NOFOLLOW : 0));
        if (fd >= 0) { ek_keep_setid(NULL, fd, false, mode); close(fd); }
    }
    return r;
}

// ---- terminals ----

typedef struct { dev_t dev; ino_t ino; int tty; bool master; char name[32]; } ek_ttycache_t;
static ek_ttycache_t gTTY[64];
static int gTTYNext;
static pthread_mutex_t gTTYLock = PTHREAD_MUTEX_INITIALIZER;

// Returns the kernel tty number (>0) for an emulated terminal descriptor, 0 if it is not one.
static int ek_tty_of(int fd, struct stat *out, bool *master, char *name, size_t nsize)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return 0;
    if (out) *out = st;
    if (!S_ISSOCK(st.st_mode)) return 0;
    pthread_mutex_lock(&gTTYLock);
    for (int i = 0; i < 64; i++) {
        if (gTTY[i].ino == st.st_ino && gTTY[i].dev == st.st_dev && (gTTY[i].ino || gTTY[i].dev)) {
            int t = gTTY[i].tty;
            if (master) *master = gTTY[i].master;
            if (name) strlcpy(name, gTTY[i].name, nsize);
            pthread_mutex_unlock(&gTTYLock);
            return t;
        }
    }
    pthread_mutex_unlock(&gTTYLock);
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "req", EK_TTY_PROBE);
    ek_dict_set_int(d, "dev", (int64_t)st.st_dev);
    ek_dict_set_int(d, "ino", (int64_t)st.st_ino);
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_TTY, d, &r);
    CFRelease(d);
    ek_ttycache_t c = { .dev = st.st_dev, .ino = st.st_ino };
    if (err == 0 && r) {
        c.tty = (int)ek_dict_int(r, "tty", 0);
        char side[16] = "";
        ek_dict_string(r, "side", side, sizeof(side));
        c.master = strcmp(side, "master") == 0;
        ek_dict_string(r, "name", c.name, sizeof(c.name));
    }
    if (r) CFRelease(r);
    if (err == EIO) return 0;   // no answer: do not remember
    pthread_mutex_lock(&gTTYLock);
    gTTY[gTTYNext++ % 64] = c;
    pthread_mutex_unlock(&gTTYLock);
    if (master) *master = c.master;
    if (name) strlcpy(name, c.name, nsize);
    return c.tty;
}

static int ek_tty_req(int fd, const char *req, CFMutableDictionaryRef extra, CFDictionaryRef *reply)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return errno;
    CFMutableDictionaryRef d = extra ? extra : ek_dict_new();
    ek_dict_set_string(d, "req", req);
    ek_dict_set_int(d, "dev", (int64_t)st.st_dev);
    ek_dict_set_int(d, "ino", (int64_t)st.st_ino);
    int err = ek_call0(EK_OP_TTY, d, reply);
    if (extra == NULL) CFRelease(d);
    return err;
}

static int ek_isatty(int fd)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) > 0) return 1;
    return isatty(fd);
}

static char *ek_ttyname(int fd)
{
    static char name[32];
    if (ek_tty_of(fd, NULL, NULL, name, sizeof(name)) > 0) return name;
    return ttyname(fd);
}

static int ek_ttyname_r(int fd, char *buf, size_t len)
{
    char name[32];
    if (ek_tty_of(fd, NULL, NULL, name, sizeof(name)) > 0) {
        if (strlen(name) >= len) return ERANGE;
        strlcpy(buf, name, len);
        return 0;
    }
    return ttyname_r(fd, buf, len);
}

static int ek_tc_getattr(int fd, struct termios *t)
{
    CFDictionaryRef r = NULL;
    int err = ek_tty_req(fd, EK_TTY_GETATTR, NULL, &r);
    if (err == 0 && r) {
        CFDataRef d = ek_dict_get(r, "termios");
        if (d && CFGetTypeID(d) == CFDataGetTypeID() && (size_t)CFDataGetLength(d) == sizeof(*t)) memcpy(t, CFDataGetBytePtr(d), sizeof(*t));
        else err = EIO;
    }
    if (r) CFRelease(r);
    return err;
}

static int ek_tc_setattr(int fd, int when, const struct termios *t)
{
    CFMutableDictionaryRef d = ek_dict_new();
    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)t, sizeof(*t));
    ek_dict_set(d, "termios", data);
    CFRelease(data);
    ek_dict_set_int(d, "when", when);
    int err = ek_tty_req(fd, EK_TTY_SETATTR, d, NULL);
    CFRelease(d);
    return err;
}

static int ek_tc_winsz(int fd, struct winsize *ws, bool set)
{
    if (set) {
        CFMutableDictionaryRef d = ek_dict_new();
        CFDataRef data = CFDataCreate(NULL, (const UInt8 *)ws, sizeof(*ws));
        ek_dict_set(d, "winsz", data);
        CFRelease(data);
        int err = ek_tty_req(fd, EK_TTY_SETWINSZ, d, NULL);
        CFRelease(d);
        return err;
    }
    CFDictionaryRef r = NULL;
    int err = ek_tty_req(fd, EK_TTY_GETWINSZ, NULL, &r);
    if (err == 0 && r) {
        CFDataRef d = ek_dict_get(r, "winsz");
        if (d && CFGetTypeID(d) == CFDataGetTypeID() && (size_t)CFDataGetLength(d) == sizeof(*ws)) memcpy(ws, CFDataGetBytePtr(d), sizeof(*ws));
    }
    if (r) CFRelease(r);
    return err;
}

static pid_t ek_tc_getpgrp_rpc(int fd)
{
    CFDictionaryRef r = NULL;
    int err = ek_tty_req(fd, EK_TTY_GETPGRP, NULL, &r);
    pid_t pg = (err == 0 && r) ? (pid_t)ek_dict_int(r, "pgrp", 0) : -1;
    if (r) CFRelease(r);
    if (err) errno = err;
    return pg;
}

static int ek_tc_simple(int fd, const char *req, const char *key, int64_t value)
{
    CFMutableDictionaryRef d = ek_dict_new();
    if (key) ek_dict_set_int(d, key, value);
    int err = ek_tty_req(fd, req, d, NULL);
    CFRelease(d);
    return err;
}

static int ek_tcgetattr(int fd, struct termios *t)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcgetattr(fd, t);
    int err = ek_tc_getattr(fd, t);
    if (err) { errno = err; return -1; }
    return 0;
}

static int ek_tcsetattr(int fd, int when, const struct termios *t)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcsetattr(fd, when, t);
    int err = ek_tc_setattr(fd, when & ~TCSASOFT, t);
    if (err) { errno = err; return -1; }
    return 0;
}

static pid_t ek_tcgetpgrp(int fd)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcgetpgrp(fd);
    return ek_tc_getpgrp_rpc(fd);
}

static int ek_tcsetpgrp(int fd, pid_t pg)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcsetpgrp(fd, pg);
    int err = ek_tc_simple(fd, EK_TTY_SETPGRP, "pgrp", pg);
    if (err) { errno = err; return -1; }
    return 0;
}

static int ek_tcflush(int fd, int which)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcflush(fd, which);
    ek_tc_simple(fd, EK_TTY_FLUSH, "queue", which);
    return 0;
}

static int ek_tcdrain(int fd)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcdrain(fd);
    return 0;
}

static pid_t ek_tcgetsid(int fd)
{
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) <= 0) return tcgetsid(fd);
    CFDictionaryRef r = NULL;
    int err = ek_tty_req(fd, EK_TTY_SID, NULL, &r);
    pid_t s = (err == 0 && r) ? (pid_t)ek_dict_int(r, "sid", 0) : -1;
    if (r) CFRelease(r);
    if (err) errno = err;
    return s;
}

static int ek_ioctl(int fd, unsigned long req, ...)
{
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    switch (req) {
        case TIOCGETA: case TIOCSETA: case TIOCSETAW: case TIOCSETAF:
        case TIOCGWINSZ: case TIOCSWINSZ: case TIOCGPGRP: case TIOCSPGRP:
        case TIOCSCTTY: case TIOCNOTTY: case TIOCFLUSH: case TIOCDRAIN:
        case TIOCPTYGRANT: case TIOCPTYUNLK: case TIOCPTYGNAME: case TIOCSTI:
            break;
        default:
            return ioctl(fd, req, arg);
    }
    char name[32];
    if (ek_tty_of(fd, NULL, NULL, name, sizeof(name)) <= 0) return ioctl(fd, req, arg);
    int err = 0;
    switch (req) {
        case TIOCGETA: err = ek_tc_getattr(fd, arg); break;
        case TIOCSETA: err = ek_tc_setattr(fd, TCSANOW, arg); break;
        case TIOCSETAW: err = ek_tc_setattr(fd, TCSADRAIN, arg); break;
        case TIOCSETAF: err = ek_tc_setattr(fd, TCSAFLUSH, arg); break;
        case TIOCGWINSZ: err = ek_tc_winsz(fd, arg, false); break;
        case TIOCSWINSZ: err = ek_tc_winsz(fd, arg, true); break;
        case TIOCGPGRP: {
            pid_t pg = ek_tc_getpgrp_rpc(fd);
            if (pg < 0) err = errno; else *(int *)arg = pg;
            break;
        }
        case TIOCSPGRP: err = ek_tc_simple(fd, EK_TTY_SETPGRP, "pgrp", *(int *)arg); break;
        case TIOCSCTTY: err = ek_tc_simple(fd, EK_TTY_SCTTY, NULL, 0); break;
        case TIOCNOTTY: err = ek_tc_simple(fd, EK_TTY_NOTTY, NULL, 0); break;
        case TIOCFLUSH: err = ek_tc_simple(fd, EK_TTY_FLUSH, "queue", arg ? *(int *)arg : 0); break;
        case TIOCPTYGNAME: strlcpy(arg, name, 128); break;
        default: break;   // TIOCDRAIN, grant/unlock: nothing to do
    }
    if (err) { errno = err; return -1; }
    return 0;
}

static int ek_openpty(int *amaster, int *aslave, char *name, struct termios *termp, struct winsize *winp)
{
    CFDictionaryRef r = NULL;
    mach_port_t *ports = NULL;
    uint32_t n = 0;
    int err = ek_call(EK_OP_OPENPTY, NULL, &r, NULL, 0, 0, &ports, &n);
    if (err || n < 2) {
        if (r) CFRelease(r);
        if (ports) ek_free_ports(ports, n, true);
        errno = err ? err : EIO;
        return -1;
    }
    int m = fileport_makefd(ports[0]);
    int s = fileport_makefd(ports[1]);
    ek_free_ports(ports, n, true);
    if (name) ek_dict_string(r, "name", name, 64);
    if (r) CFRelease(r);
    if (m < 0 || s < 0) {
        if (m >= 0) close(m);
        if (s >= 0) close(s);
        errno = EIO;
        return -1;
    }
    *amaster = m;
    *aslave = s;
    if (termp) ek_tc_setattr(s, TCSANOW, termp);
    if (winp) ek_tc_winsz(s, winp, true);
    return 0;
}

static int ek_login_tty(int fd)
{
    ((pid_t (*)(void))ek_rebind_map((void *)setsid))();   // the kernel's setsid
    if (ek_tty_of(fd, NULL, NULL, NULL, 0) > 0) ek_tc_simple(fd, EK_TTY_SCTTY, NULL, 0);
    else ioctl(fd, TIOCSCTTY, NULL);
    dup2(fd, 0);
    dup2(fd, 1);
    dup2(fd, 2);
    if (fd > 2) close(fd);
    return 0;
}

static int ek_open_ctty(int flags)
{
    mach_port_t *ports = NULL;
    uint32_t n = 0;
    CFDictionaryRef r = NULL;
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "req", EK_TTY_CTTY);
    int err = ek_call(EK_OP_TTY, d, &r, NULL, 0, 0, &ports, &n);
    CFRelease(d);
    if (r) CFRelease(r);
    if (err || n == 0) { if (ports) ek_free_ports(ports, n, true); errno = err ? err : ENXIO; return -1; }
    int fd = fileport_makefd(ports[0]);
    ek_free_ports(ports, n, true);
    if (fd >= 0 && (flags & O_CLOEXEC)) fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

// ---- root and permissions ----
//
// Every real file belongs to mobile (the app), so the owner bits are the only ones that count. A
// root process ignores them on a real system; here a directory or file without u+w/u+x/u+r stops
// root the way it stops everyone (dpkg: "unable to open '/usr/share/locale/C.UTF-8/LC_CTYPE.dpkg-new':
// Permission denied" while installing gettext-localizations for NewTerm). When a call of a process
// whose effective uid is root fails with EACCES, the bits it needs are added for the moment and
// the call is made again.

typedef struct { int dfd; char path[PATH_MAX]; mode_t mode; bool changed; } ek_unlock_t;

static bool ek_unlock(ek_unlock_t *u, int dfd, const char *path, mode_t need)
{
    u->changed = false;
    if (path == NULL || path[0] == '\0' || strlen(path) >= sizeof(u->path)) return false;
    struct stat st;
    if (fstatat(dfd, path, &st, 0) != 0) return false;
    if ((st.st_mode & need) == need) return false;
    if (fchmodat(dfd, path, (st.st_mode & 07777) | need, 0) != 0) return false;
    u->dfd = dfd;
    strlcpy(u->path, path, sizeof(u->path));
    u->mode = st.st_mode & 07777;
    u->changed = true;
    static bool said;
    if (!said) { said = true; ek_log("files: root went past the permissions of %s", path); }
    return true;
}

static void ek_relock(ek_unlock_t *u, int n)
{
    int e = errno;
    for (int i = n - 1; i >= 0; i--)
        if (u[i].changed) fchmodat(u[i].dfd, u[i].path, u[i].mode, 0);
    errno = e;
}

// the directory a path is in ("." for a bare name)
static const char *ek_parent_of(const char *path, char *buf, size_t size)
{
    const char *slash = path ? strrchr(path, '/') : NULL;
    if (slash == NULL) return ".";
    if (slash == path) return "/";
    size_t n = (size_t)(slash - path);
    if (n >= size) return NULL;
    memcpy(buf, path, n);
    buf[n] = '\0';
    return buf;
}

static bool ek_root_retry(void) { return errno == EACCES && ek_id.euid == 0; }

// unlocks the directory a path is in (to add, remove or rename names in it); returns how many entries it used
static int ek_unlock_parent(ek_unlock_t *u, int dfd, const char *path)
{
    char pbuf[PATH_MAX];
    const char *parent = ek_parent_of(path, pbuf, sizeof(pbuf));
    return parent && ek_unlock(u, dfd, parent, S_IRWXU) ? 1 : 0;
}

static mode_t ek_open_need(int flags)
{
    int acc = flags & O_ACCMODE;
    mode_t need = 0;
    if (acc == O_RDONLY || acc == O_RDWR) need |= S_IRUSR;
    if (acc == O_WRONLY || acc == O_RDWR || (flags & O_TRUNC)) need |= S_IWUSR;
    if (flags & O_DIRECTORY) need |= S_IXUSR;
    return need;
}

static int ek_root_openat(int dfd, const char *m, int flags, mode_t mode)
{
    ek_unlock_t u[2];
    int n = ek_unlock_parent(&u[0], dfd, m);
    mode_t need = ek_open_need(flags);
    if (need && ek_unlock(&u[n], dfd, m, need)) n++;
    if (n == 0) { errno = EACCES; return -1; }
    int fd = openat(dfd, m, flags, mode);
    ek_relock(u, n);
    return fd;
}

// one name changes in a directory: mkdir, rmdir, unlink, symlink, mkfifo, link (the new name)
#define EK_ROOT_NAME_OP(dfd, path, call) ({ \
    int _r = (call); \
    if (_r != 0 && ek_root_retry()) { \
        ek_unlock_t _u[1]; \
        int _n = ek_unlock_parent(_u, (dfd), (path)); \
        if (_n) { _r = (call); ek_relock(_u, _n); } else errno = EACCES; \
    } \
    _r; })

// a name moves from one directory to another (and a moved directory rewrites its "..")
#define EK_ROOT_RENAME_OP(fa, a, fb, b, call) ({ \
    int _r = (call); \
    if (_r != 0 && ek_root_retry()) { \
        ek_unlock_t _u[3]; \
        int _n = ek_unlock_parent(_u, (fa), (a)); \
        _n += ek_unlock_parent(&_u[_n], (fb), (b)); \
        struct stat _st; \
        if (fstatat((fa), (a), &_st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(_st.st_mode) && ek_unlock(&_u[_n], (fa), (a), S_IWUSR)) _n++; \
        if (_n) { _r = (call); ek_relock(_u, _n); } else errno = EACCES; \
    } \
    _r; })

// ---- opening ----

static int ek_open(const char *p, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (p && strcmp(p, "/dev/tty") == 0) {
        int fd = ek_open_ctty(flags);
        if (fd >= 0) return fd;
    }
    MAP(p, m);
    int fd = open(m, flags, mode);
    if (fd < 0 && ek_root_retry()) fd = ek_root_openat(AT_FDCWD, m, flags, mode);
    return fd;
}

static int ek_openat(int dfd, const char *p, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (p && strcmp(p, "/dev/tty") == 0) {
        int fd = ek_open_ctty(flags);
        if (fd >= 0) return fd;
    }
    MAPAT(dfd, p, m);
    int fd = openat(dfd, m, flags, mode);
    if (fd < 0 && ek_root_retry()) fd = ek_root_openat(dfd, m, flags, mode);
    return fd;
}

static int ek_creat(const char *p, mode_t mode)
{
    MAP(p, m);
    int fd = open(m, O_CREAT | O_TRUNC | O_WRONLY, mode);
    if (fd < 0 && ek_root_retry()) fd = ek_root_openat(AT_FDCWD, m, O_CREAT | O_TRUNC | O_WRONLY, mode);
    return fd;
}
static FILE *ek_fopen(const char *p, const char *mode)
{
    if (p && strcmp(p, "/dev/tty") == 0) {
        int fd = ek_open_ctty(0);
        if (fd >= 0) return fdopen(fd, mode);
    }
    MAP(p, m);
    FILE *f = fopen(m, mode);
    if (f == NULL && ek_root_retry() && mode) {
        int flags = mode[0] == 'r' ? (strchr(mode, '+') ? O_RDWR : O_RDONLY)
                  : (strchr(mode, '+') ? O_RDWR : O_WRONLY) | O_CREAT | (mode[0] == 'w' ? O_TRUNC : O_APPEND);
        if (strchr(mode, 'x')) flags |= O_EXCL;
        int fd = ek_root_openat(AT_FDCWD, m, flags | O_CLOEXEC * (strchr(mode, 'e') != NULL), 0666);
        if (fd >= 0) { f = fdopen(fd, mode); if (f == NULL) { int e = errno; close(fd); errno = e; } }
    }
    return f;
}
static FILE *ek_freopen(const char *p, const char *mode, FILE *f) { if (p == NULL) return freopen(p, mode, f); MAP(p, m); return freopen(m, mode, f); }
static DIR *ek_opendir(const char *p) { MAP(p, m); return opendir(m); }
static int ek_access(const char *p, int mode) { MAP(p, m); return access(m, mode); }
static int ek_faccessat(int dfd, const char *p, int mode, int flag) { MAPAT(dfd, p, m); return faccessat(dfd, m, mode, flag); }
static int ek_mkdir(const char *p, mode_t mode) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, mkdir(m, mode)); }
static int ek_mkdirat(int dfd, const char *p, mode_t mode) { MAPAT(dfd, p, m); return EK_ROOT_NAME_OP(dfd, m, mkdirat(dfd, m, mode)); }
static int ek_rmdir(const char *p) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, rmdir(m)); }
static int ek_unlink(const char *p) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, unlink(m)); }
static int ek_unlinkat(int dfd, const char *p, int flag) { MAPAT(dfd, p, m); return EK_ROOT_NAME_OP(dfd, m, unlinkat(dfd, m, flag)); }
static int ek_remove(const char *p) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, remove(m)); }
static int ek_rename(const char *a, const char *b)
{
    MAP(a, ma); MAP(b, mb);
    int r = EK_ROOT_RENAME_OP(AT_FDCWD, ma, AT_FDCWD, mb, rename(ma, mb));
    if (r == 0) { int e = errno; ek_rootless_index_written(mb); errno = e; }
    return r;
}
static int ek_renamex_np(const char *a, const char *b, unsigned int flags)
{
    MAP(a, ma); MAP(b, mb);
    int r = EK_ROOT_RENAME_OP(AT_FDCWD, ma, AT_FDCWD, mb, renamex_np(ma, mb, flags));
    if (r == 0) { int e = errno; ek_rootless_index_written(mb); errno = e; }
    return r;
}
static int ek_renameatx_np(int fa, const char *a, int fb, const char *b, unsigned int flags)
{
    MAPAT(fa, a, ma); MAPAT(fb, b, mb);
    int r = EK_ROOT_RENAME_OP(fa, ma, fb, mb, renameatx_np(fa, ma, fb, mb, flags));
    if (r == 0 && mb[0] == '/') { int e = errno; ek_rootless_index_written(mb); errno = e; }
    return r;
}
static int ek_renameat(int fa, const char *a, int fb, const char *b)
{
    MAPAT(fa, a, ma); MAPAT(fb, b, mb);
    int r = EK_ROOT_RENAME_OP(fa, ma, fb, mb, renameat(fa, ma, fb, mb));
    if (r == 0 && mb[0] == '/') { int e = errno; ek_rootless_index_written(mb); errno = e; }
    return r;
}
static int ek_link(const char *a, const char *b) { MAP(a, ma); MAP(b, mb); return EK_ROOT_NAME_OP(AT_FDCWD, mb, link(ma, mb)); }
static int ek_symlink(const char *target, const char *p) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, symlink(target, m)); }
static int ek_symlinkat(const char *target, int dfd, const char *p) { MAPAT(dfd, p, m); return EK_ROOT_NAME_OP(dfd, m, symlinkat(target, dfd, m)); }
static ssize_t ek_readlink(const char *p, char *buf, size_t size) { MAP(p, m); return readlink(m, buf, size); }
static ssize_t ek_readlinkat(int dfd, const char *p, char *buf, size_t size) { MAPAT(dfd, p, m); return readlinkat(dfd, m, buf, size); }
static int ek_chdir(const char *p) { MAP(p, m); return chdir(m); }
static int ek_truncate(const char *p, off_t len) { MAP(p, m); return truncate(m, len); }
static int ek_utimes(const char *p, const struct timeval t[2]) { MAP(p, m); return utimes(m, t); }
static int ek_lutimes(const char *p, const struct timeval t[2]) { MAP(p, m); return lutimes(m, t); }
static int ek_utimensat(int dfd, const char *p, const struct timespec t[2], int flag) { MAPAT(dfd, p, m); return utimensat(dfd, m, t, flag); }
static int ek_mkfifo(const char *p, mode_t mode) { MAP(p, m); return EK_ROOT_NAME_OP(AT_FDCWD, m, mkfifo(m, mode)); }
static int ek_statfs(const char *p, struct statfs *s) { MAP(p, m); return statfs(m, s); }
static char *ek_realpath(const char *p, char *out)
{
    MAP(p, m);
    return realpath(m, out);
}

static char *ek_map_template(char *tmpl, char *buf, size_t size)
{
    const char *m = ek_map_path(tmpl, buf, size);
    return m ? buf : NULL;
}

static void ek_unmap_template(char *tmpl, const char *mapped)
{
    // the random part was filled into the mapped copy: give it back to the caller's template
    size_t tl = strlen(tmpl), ml = strlen(mapped);
    if (ml >= tl) memcpy(tmpl, mapped + ml - tl, tl);
}

static int ek_mkstemp(char *tmpl)
{
    char buf[PATH_MAX];
    char *m = ek_map_template(tmpl, buf, sizeof(buf));
    if (m == NULL) return mkstemp(tmpl);
    int fd = mkstemp(m);
    if (fd >= 0) ek_unmap_template(tmpl, m);
    return fd;
}

static int ek_mkstemps(char *tmpl, int suffix)
{
    char buf[PATH_MAX];
    char *m = ek_map_template(tmpl, buf, sizeof(buf));
    if (m == NULL) return mkstemps(tmpl, suffix);
    int fd = mkstemps(m, suffix);
    if (fd >= 0) ek_unmap_template(tmpl, m);
    return fd;
}

static int ek_mkostemp(char *tmpl, int flags)
{
    char buf[PATH_MAX];
    char *m = ek_map_template(tmpl, buf, sizeof(buf));
    if (m == NULL) return mkostemp(tmpl, flags);
    int fd = mkostemp(m, flags);
    if (fd >= 0) ek_unmap_template(tmpl, m);
    return fd;
}

static char *ek_mkdtemp(char *tmpl)
{
    char buf[PATH_MAX];
    char *m = ek_map_template(tmpl, buf, sizeof(buf));
    if (m == NULL) return mkdtemp(tmpl);
    if (mkdtemp(m) == NULL) return NULL;
    ek_unmap_template(tmpl, m);
    return tmpl;
}

// ---- dlopen: guest libraries are signed by the kernel before dyld sees them ----

static bool ek_needs_prepare(const char *real)
{
    // Escapist's own files (the jbroot, rootfs, app data) are the user's to sign; system ones are not
    size_t hl = strlen(ek_proc.rootfs);
    const char *lib = strstr(ek_proc.rootfs, "/Library/Escapist/");
    if (lib) hl = (size_t)(lib - ek_proc.rootfs) + strlen("/Library/Escapist/");
    return strncmp(real, ek_proc.rootfs, hl) == 0;
}

static void ek_prepare_library(const char *path, const void *caller)
{
    if (path == NULL) return;
    char full[PATH_MAX];
    if (strncmp(path, "@loader_path/", 13) == 0 || strncmp(path, "@executable_path/", 17) == 0) {
        Dl_info info;
        const char *base = NULL;
        if (path[1] == 'l' && dladdr(caller, &info)) base = info.dli_fname;
        else base = ek_proc.path;
        if (base == NULL) return;
        char dir[PATH_MAX];
        strlcpy(dir, base, sizeof(dir));
        char *slash = strrchr(dir, '/');
        if (slash) *slash = '\0';
        snprintf(full, sizeof(full), "%s/%s", dir, strchr(path, '/') + 1);
        path = full;
    } else if (path[0] != '/') {
        return;
    }
    char real[PATH_MAX];
    if (realpath(path, real) == NULL) return;
    if (!ek_needs_prepare(real)) return;
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "path", real);
    int err = ek_call0(EK_OP_PREPARE, d, NULL);
    CFRelease(d);
    if (err) ek_log("cannot prepare %s: %d", real, err);
}

static void *(*gDlopen)(const char *, int) = dlopen;

static void *ek_dlopen(const char *path, int mode)
{
    void *libroot = ek_libroot_open(path);
    if (libroot) return libroot;
    ek_prepare_library(path, __builtin_return_address(0));
    static __thread char buf[PATH_MAX];   // not on this frame: the tail call leaves it
    const char *m = path ? ek_map_path(path, buf, sizeof(buf)) : NULL;
    if (m) path = m;
    // a tail call keeps the caller's image as dyld's "caller" (@loader_path, @rpath)
    __attribute__((musttail)) return gDlopen(path, mode);
}

static int ek_dlclose(void *handle)
{
    if (ek_libroot_is_handle(handle)) return 0;
    return dlclose(handle);
}

static bool ek_dlopen_preflight(const char *path)
{
    if (ek_libroot_open(path)) return true;
    ek_prepare_library(path, __builtin_return_address(0));
    return dlopen_preflight(path);
}

void ek_files_install(void)
{
    ek_rebind((void *)stat, (void *)ek_stat);
    ek_rebind((void *)lstat, (void *)ek_lstat);
    ek_rebind((void *)fstat, (void *)ek_fstat);
    ek_rebind((void *)fstatat, (void *)ek_fstatat);
    ek_rebind_named("stat64", (void *)ek_stat);
    ek_rebind_named("lstat64", (void *)ek_lstat);
    ek_rebind_named("fstat64", (void *)ek_fstat);
    ek_rebind_named("fstatat64", (void *)ek_fstatat);
    ek_rebind((void *)chown, (void *)ek_chown);
    ek_rebind((void *)lchown, (void *)ek_lchown);
    ek_rebind((void *)fchown, (void *)ek_fchown);
    ek_rebind((void *)fchownat, (void *)ek_fchownat);
    ek_rebind((void *)chmod, (void *)ek_chmod);
    ek_rebind((void *)fchmod, (void *)ek_fchmod);
    ek_rebind((void *)lchmod, (void *)ek_lchmod);
    ek_rebind((void *)fchmodat, (void *)ek_fchmodat);
    ek_rebind((void *)open, (void *)ek_open);
    ek_rebind((void *)openat, (void *)ek_openat);
    ek_rebind((void *)creat, (void *)ek_creat);
    ek_rebind((void *)fopen, (void *)ek_fopen);
    ek_rebind((void *)freopen, (void *)ek_freopen);
    ek_rebind((void *)opendir, (void *)ek_opendir);
    ek_rebind((void *)access, (void *)ek_access);
    ek_rebind((void *)faccessat, (void *)ek_faccessat);
    ek_rebind((void *)mkdir, (void *)ek_mkdir);
    ek_rebind((void *)mkdirat, (void *)ek_mkdirat);
    ek_rebind((void *)rmdir, (void *)ek_rmdir);
    ek_rebind((void *)unlink, (void *)ek_unlink);
    ek_rebind((void *)unlinkat, (void *)ek_unlinkat);
    ek_rebind((void *)remove, (void *)ek_remove);
    ek_rebind((void *)rename, (void *)ek_rename);
    ek_rebind((void *)renameat, (void *)ek_renameat);
    ek_rebind((void *)renamex_np, (void *)ek_renamex_np);
    ek_rebind((void *)renameatx_np, (void *)ek_renameatx_np);
    ek_rebind((void *)link, (void *)ek_link);
    ek_rebind((void *)symlink, (void *)ek_symlink);
    ek_rebind((void *)symlinkat, (void *)ek_symlinkat);
    ek_rebind((void *)readlink, (void *)ek_readlink);
    ek_rebind((void *)readlinkat, (void *)ek_readlinkat);
    ek_rebind((void *)chdir, (void *)ek_chdir);
    ek_rebind((void *)truncate, (void *)ek_truncate);
    ek_rebind((void *)utimes, (void *)ek_utimes);
    ek_rebind((void *)lutimes, (void *)ek_lutimes);
    ek_rebind((void *)utimensat, (void *)ek_utimensat);
    ek_rebind((void *)mkfifo, (void *)ek_mkfifo);
    ek_rebind((void *)statfs, (void *)ek_statfs);
    ek_rebind((void *)realpath, (void *)ek_realpath);
    ek_rebind_named("realpath$DARWIN_EXTSN", (void *)ek_realpath);
    ek_rebind((void *)mkstemp, (void *)ek_mkstemp);
    ek_rebind((void *)mkstemps, (void *)ek_mkstemps);
    ek_rebind((void *)mkostemp, (void *)ek_mkostemp);
    ek_rebind((void *)mkdtemp, (void *)ek_mkdtemp);
    // terminals
    ek_rebind((void *)isatty, (void *)ek_isatty);
    ek_rebind((void *)ttyname, (void *)ek_ttyname);
    ek_rebind((void *)ttyname_r, (void *)ek_ttyname_r);
    ek_rebind((void *)tcgetattr, (void *)ek_tcgetattr);
    ek_rebind((void *)tcsetattr, (void *)ek_tcsetattr);
    ek_rebind((void *)tcgetpgrp, (void *)ek_tcgetpgrp);
    ek_rebind((void *)tcsetpgrp, (void *)ek_tcsetpgrp);
    ek_rebind((void *)tcflush, (void *)ek_tcflush);
    ek_rebind((void *)tcdrain, (void *)ek_tcdrain);
    ek_rebind((void *)tcgetsid, (void *)ek_tcgetsid);
    ek_rebind((void *)ioctl, (void *)ek_ioctl);
    ek_rebind((void *)openpty, (void *)ek_openpty);
    ek_rebind((void *)login_tty, (void *)ek_login_tty);
    // libraries
    ek_rebind((void *)dlopen, (void *)ek_dlopen);
    ek_rebind((void *)dlopen_preflight, (void *)ek_dlopen_preflight);
    ek_rebind((void *)dlclose, (void *)ek_dlclose);
}
