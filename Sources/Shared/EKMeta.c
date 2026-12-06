// Escapist — virtual file ownership (see EKMeta.h).
#include "EKMeta.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/param.h>

bool ek_meta_default(const char *path, const char *jbroot, uid_t *uid, gid_t *gid)
{
    if (path == NULL || jbroot == NULL || jbroot[0] == '\0') return false;
    size_t n = strlen(jbroot);
    const char *p = path;
    // /var/... and /private/var/... spellings of the same container path
    if (strncmp(p, "/var/", 5) == 0 && strncmp(jbroot, "/private/var/", 13) == 0) {
        if (strncmp(p, jbroot + 8, n - 8) != 0) return false;
        p += n - 8;
    } else {
        if (strncmp(p, jbroot, n) != 0) return false;
        p += n;
    }
    if (*p != '\0' && *p != '/') return false;
    if (strncmp(p, "/var/mobile", 11) == 0 && (p[11] == '\0' || p[11] == '/')) {
        *uid = 501;
        *gid = 501;
    } else {
        *uid = 0;
        *gid = 0;
    }
    return true;
}

void ek_meta_read(const char *path, int fd, bool nofollow, const char *jbroot, ek_meta_t *out)
{
    out->known = false;
    out->setid = 0;
    char buf[64];
    ssize_t n;
    int saved = errno;
    if (path) n = getxattr(path, EK_META_XATTR, buf, sizeof(buf) - 1, 0, nofollow ? XATTR_NOFOLLOW : 0);
    else n = fgetxattr(fd, EK_META_XATTR, buf, sizeof(buf) - 1, 0, 0);
    if (n > 0) {
        buf[n] = '\0';
        unsigned u = 0, g = 0, s = 0;
        if (sscanf(buf, "%u %u %o", &u, &g, &s) >= 2) {
            out->uid = (uid_t)u;
            out->gid = (gid_t)g;
            out->setid = (mode_t)(s & 07000);
            out->known = true;
            errno = saved;
            return;
        }
    }
    char resolved[PATH_MAX];
    const char *p = path;
    if (p == NULL) {
        if (fcntl(fd, F_GETPATH, resolved) != 0) { errno = saved; return; }
        p = resolved;
    }
    if (ek_meta_default(p, jbroot, &out->uid, &out->gid)) {
        out->known = true;
        // set-id bits the real file system kept (chmod by the owner may keep them)
        struct stat st;
        int r = path ? (nofollow ? lstat(path, &st) : stat(path, &st)) : fstat(fd, &st);
        if (r == 0) out->setid = st.st_mode & 07000;
    }
    errno = saved;
}

int ek_meta_write(const char *path, int fd, bool nofollow, uid_t uid, gid_t gid, mode_t setid)
{
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%u %u %o", (unsigned)uid, (unsigned)gid, (unsigned)(setid & 07000));
    if (path) return setxattr(path, EK_META_XATTR, buf, (size_t)n, 0, nofollow ? XATTR_NOFOLLOW : 0);
    return fsetxattr(fd, EK_META_XATTR, buf, (size_t)n, 0, 0);
}
