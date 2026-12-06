// Escapist — virtual file ownership.
//
// Inside the app sandbox every file belongs to the app's own user (mobile, 501) and set-id bits
// cannot be set. A bootstrap's files are meant to be root's, and some programs check that
// (sudo, login, irisind's peer check, PAM). So the owner and set-id bits a file is meant to have
// are kept in an extended attribute, and stat() inside guests reports those:
//   - explicit: xattr EK_META_XATTR = "uid gid setid" (written by chown/chmod and by the installer)
//   - default: inside the jbroot, root:wheel — except var/mobile (mobile:mobile)
//   - anywhere else: what the real file system says.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define EK_META_XATTR "org.aquaappl.escapist.meta"

typedef struct {
    uid_t uid;
    gid_t gid;
    mode_t setid;      // S_ISUID | S_ISGID | S_ISVTX bits
    bool known;        // false: leave the real values
} ek_meta_t;

#ifdef __cplusplus
extern "C" {
#endif

/// `path` (or `fd` when path is NULL). `jbroot` may be NULL.
void ek_meta_read(const char *path, int fd, bool nofollow, const char *jbroot, ek_meta_t *out);
/// Stores owner / set-id bits. Returns 0 or -1 (errno).
int ek_meta_write(const char *path, int fd, bool nofollow, uid_t uid, gid_t gid, mode_t setid);
/// The default owner for a real path (no xattr), as above.
bool ek_meta_default(const char *path, const char *jbroot, uid_t *uid, gid_t *gid);

#ifdef __cplusplus
}
#endif
