#import <Foundation/Foundation.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>

// C-level bindfs: maps a set of path prefixes into the container's bindfs tree by
// interposing libc. Paths that do not exist in the mapped tree fall through to the
// real path, so only the configured prefixes change.

/// The real directory the mappings live in, for example <container>/Documents/bindfs.
const char *KGBindfsRoot(void);

/// Maps path into the bindfs tree. Returns buf, or path when no mapping applies.
/// forceCreate maps paths that do not exist yet (for writes).
const char *KGBindfsMapPath(const char *path, char *buf, size_t length, int forceCreate);

/// Installs the C rebinds: in guests and in this process.
void KGBindfsRebindCGuests(void);
void KGBindfsRebindCNow(void);
void KGBindfsRebindImageNow(void *header);

/// Resolves a symbol in a system image by name, for the interposed originals.
void *KGSym(const char *name);

/// Turns the mapping on from KAGURA_BINDFS; runs its self-test only when asked.
void sbh_bindfs_init(void);
void sbh_bindfs_selftest(void);

/// Links the bundled bootstrap into the mapped tree when it is missing.
void sbh_link_bundled_bootstrap(void);

/// __DATA,__interpose replacements for the libc calls above.
int sbh_fs_openat(int fd, const char *path, int flags, ...);
int sbh_fs_faccessat(int fd, const char *path, int mode, int flags);
int sbh_fs_fstatat(int fd, const char *path, struct stat *st, int flags);
int sbh_fs_statfs(const char *path, struct statfs *st);
ssize_t sbh_fs_readlinkat(int fd, const char *path, char *out, size_t length);
DIR *sbh_fs_opendir(const char *path);
int sbh_fs_mkdir(const char *path, mode_t mode);
int sbh_fs_unlinkat(int fd, const char *path, int flag);
int sbh_fs_renameat(int fromFd, const char *from, int toFd, const char *to);

/// Installs the Objective-C-level path rewrites (Foundation FileManager, NSData, NSString, ...).
void sbh_bindfs_objc_init(void);
