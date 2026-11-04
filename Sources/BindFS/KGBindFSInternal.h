#import <Foundation/Foundation.h>

// State and helpers shared by the C rebinds and the Objective-C file-manager shims
// in the host. Not part of the interface other files should use.

extern char g_bindfs_root[512];
extern char g_bindfs_prefixes[16][256];
extern int g_bindfs_n;

/// Prefix match with a boundary: "/var/jbfoo" does not match "/var/jb".
static inline int sbh_prefixof(const char *path, const char *prefix) {
    size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0) return 0;
    return path[n] == '\0' || path[n] == '/';
}

/// Paths the host hides from guests.
int sbh_hidden(const char *path);

/// Rootful layout mapping; writes the result into buf and returns it, or NULL.
const char *sbh_bind_rootful(const char *path, char *buf, size_t length, int forceCreate);

/// Maps a path into the bindfs tree for writes, creating the parent when needed.
const char *sbh_bind_w(const char *path, char *buf, size_t length);

/// Read-only mapping used by the Objective-C shims.
const char *sbh_bind(const char *path, char *buf, size_t length);
