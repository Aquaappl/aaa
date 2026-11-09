#define _XOPEN_SOURCE 700
// C-level bindfs: remaps a set of prefixes into <container>/bindfs by interposing libc.
// Non-existent mappings fall through to the real path, so nothing else changes.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <libkern/OSCacheControl.h>
#import <os/log.h>
#include "../litehook/src/litehook.h"
#import "KGBindFS.h"
#import "KGBindFSInternal.h"
#import "KGSharedPreferencesPath.h"
#import "KGEnvironmentStore.h"
#import "KGRuntime.h"

extern void CLOG(const char *format, ...);
extern char g_sbhHostAppBundle[1024];

// ==================== userland bindfs ========================================================
// Remap a set of prefixes into <container>/bindfs so SpringBoard's own state files and tweak
// preference paths resolve to our fabricated tree. Non-existent mappings fall through to the real
// path, so nothing else changes. Enabled with KAGURA_BINDFS (comma separated prefixes).
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>

char g_bindfs_root[512];
static const char* sbh_overlay(const char* p, char* buf, size_t n, int wantDir);
// Resolved in sbh_bindfs_rebind_c(); used by sbh_bind to test whether a mapped path exists. The
// __interpose originals (r_fstatat) never resolve on this OS, which silently disabled the mapping.
static int (*g_bindfs_real_stat)(const char*, struct stat*);
// Exposed to the guest side (LCGuestUI.m): the real directory the bindfs maps into, e.g.
// <app container>/Documents/bindfs. `/var/jb/...` becomes <root>/var/jb/... for spawned tools.
const char *KGBindfsRoot(void) { return g_bindfs_root; }
char g_bindfs_prefixes[16][256];
int g_bindfs_n = 0;

// Forward declaration: defined with the litehook rebinds below; used by both the
// rebind hooks (h_*) and the __interpose shims (sbh_fs_*) to trace entry points.
static void sbh_dbg_fs(const char* hook, const char* p, const char* q);

// Originals of the interposed calls, resolved once by sbh_bindfs_init.
static int (*r_openat)(int, const char*, int, ...);
static int (*r_faccessat)(int, const char*, int, int);
static int (*r_fstatat)(int, const char*, struct stat*, int);
static int (*r_statfs)(const char*, struct statfs*);
static ssize_t (*r_readlinkat)(int, const char*, char*, size_t);
static DIR* (*r_opendir)(const char*);
static int (*r_mkdir)(const char*, mode_t);
static int (*r_unlinkat)(int, const char*, int);
static int (*r_renameat)(int, const char*, int, const char*);

static const char* sbh_bind_data(const char* path, char* buf, size_t n) {
    static const char* kDataRoots[] = {
        "/var/jb/var/mobile", "/var/jb/var/containers", "/var/jb/var/tmp",
        "/var/jb/private/var/mobile", "/var/jb/private/var/containers",
        "/var/jb/private/var/tmp", NULL
    };
    if (!path) return NULL;
    for (int i = 0; kDataRoots[i]; i++) {
        if (!sbh_prefixof(path, kDataRoots[i])) continue;
        snprintf(buf, n, "%s", path + 7);   // strip "/var/jb" -> real host path
        return buf;
    }
    return NULL;
}

// Sileo switches between two layouts. With the rootless marker visible, CommandPath.prefix is
// "/var/jb" and every path it computes carries that prefix — which only our hooks can resolve.
// Its database goes through libsqlite3 and its files through Foundation, and NEITHER can be
// intercepted on this OS (the dyld shared cache resolves those calls without a GOT slot, so
// litehook rebinding and __DATA,__interpose both miss them). Those callers need paths the KERNEL
// can resolve, so Sileo runs in the ROOTFUL layout instead: /usr/bin, /etc/apt, /var/lib/apt,
// /Library/dpkg. The bootstrap still lives at <bindfs>/var/jb on disk; the roots below are
// bridged into it so read-only callers see the same tree as the hooks do.
static int sbh_rootful_forced(void);
static const char* kRootfulRoots[] = {
    // NOTE: "/usr/lib" is deliberately absent — mapping it would shadow the system dylib paths
    // for hooked callers. Only the tool/state subtrees the bootstrap actually owns are bridged.
    "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/share/",
    "/bin/", "/sbin/", "/etc/", "/Library/",
    "/var/lib/", "/var/cache/", "/var/log/", "/var/db/", NULL
};
const char* sbh_bind_rootful(const char* path, char* buf, size_t n, int force) {
    if (!g_bindfs_n || !path || path[0] != '/' || !g_bindfs_root[0]) return NULL;
    if (!sbh_rootful_forced()) return NULL;   // rootless is the default layout
    int managed = 0;
    for (int i = 0; kRootfulRoots[i]; i++) {
        size_t L = strlen(kRootfulRoots[i]);
        if (!strncmp(path, kRootfulRoots[i], L)) { managed = 1; break; }
    }
    if (!managed) return NULL;
    snprintf(buf, n, "%s/var/jb%s", g_bindfs_root, path);
    if (force) return buf;
    struct stat st;
    if (g_bindfs_real_stat && g_bindfs_real_stat(buf, &st) == 0) return buf;
    return NULL;
}

// The marker that selects the rootless layout. Rootless is the DEFAULT (Sileo's apt/dpkg paths
// must be /var/jb/...). KAGURA_FORCE_ROOTFUL=1 hides the marker instead, which switches Sileo to
// the rootful layout; that was the earlier workaround for a stock Sileo build whose database path
// could not be resolved by libsqlite3. Kept as a diagnostic fallback only.
static int sbh_rootful_forced(void) {
    static int forced = -1;
    if (forced < 0) forced = KGRGetenv("KAGURA_FORCE_ROOTFUL") ? 1 : 0;
    return forced;
}
int sbh_hidden(const char* p) {
    if (!p || !sbh_rootful_forced()) return 0;
    static const char* kHidden[] = {
        "/var/jb/.procursus_strapped", "/private/var/jb/.procursus_strapped", NULL
    };
    for (int i = 0; kHidden[i]; i++) if (!strcmp(p, kHidden[i])) { errno = ENOENT; return 1; }
    return 0;
}

const char* sbh_bind(const char* path, char* buf, size_t n) {
    if (!g_bindfs_n || !path) return path;
    if (path[0] == '/' && !strncasecmp(path, "/var/documents", 14)) {
        char normalized[PATH_MAX];
        snprintf(normalized, sizeof(normalized), "/var/mobile/Documents%s", path + 14);
        return sbh_bind(normalized, buf, n);
    }
    const char *preferences = KGMapSharedPreferencesPath(path, g_bindfs_root, buf, n);
    if (preferences) return preferences;
    // NOTE: sbh_bind_data writes into the buffer it is given and returns that same pointer;
    // it must be the CALLER's buffer, otherwise we return a pointer into a dead stack frame
    // and the subsequent syscall sees garbage (the data-container paths are exactly the ones
    // Sileo uses, so this broke every /var/jb/var/mobile/... operation).
    if (sbh_bind_data(path, buf, n)) return buf;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(path, g_bindfs_prefixes[i])) continue;
        {
            snprintf(buf, n, "%s%s", g_bindfs_root, path);
            struct stat st;
            int probe = -1;
            if (g_bindfs_real_stat) probe = g_bindfs_real_stat(buf, &st);
            else if (r_fstatat) probe = r_fstatat(AT_FDCWD, buf, &st, 0);
            // stat follows symlinks. A dangling link is still an existing directory
            // entry, and lstat/readlink/rename must operate on the mapped link rather
            // than accidentally falling back to the real /var/jb path.
            if (probe != 0 && r_fstatat) probe = r_fstatat(AT_FDCWD, buf, &st, AT_SYMLINK_NOFOLLOW);
            if (probe == 0) {
                if (strstr(path, "jb") || strstr(path, "procursus") || strstr(path, "dopamine")) {
                    static int nlog = 0;
                    if (nlog < 40) { nlog++; CLOG("[fs] map %s -> %s", path, buf); }
                }
                return buf;
            }
            // No bundle fallback: the bindfs mirrors the bundled ProcursusBootstrap with
            // symlink leaves (sbh_link_bundled_bootstrap), so a missing mapped path is a
            // genuine ENOENT — passing the original through keeps that semantic intact.
            if (strstr(path, "procursus") || strstr(path, "dopamine")) {
                static int nlog2 = 0;
                if (nlog2 < 20) { nlog2++; CLOG("[fs] MISS %s (looked for %s)", path, buf); }
            }
            return path;                 // not present in the fake tree -> use the real one
        }
    }
    {   // rootful layout: /usr/bin, /etc/apt, /var/lib/apt, /Library/dpkg -> <bindfs>/var/jb/...
        const char* r = sbh_bind_rootful(path, buf, n, 0);
        if (r) return r;
    }
    return path;
}

// Exposed so the EXEC BRIDGE (compiled into the main executable, whose own libc calls are NOT
// reliably intercepted by litehook/interpose) can map guest paths explicitly. Callers:
//   applyActions' fd actions, EBLOG file dump. forceCreate: with O_CREAT, always map a bindfs
// prefix path into the fake tree even when the file does not exist yet (writes must stay local).
const char* KGBindfsMapPath(const char* path, char* buf, size_t n, int forceCreate) {
    // Data containers are never inside the jailbreak root (see sbh_bind_data).
    {
        char db[1024];
        const char* d = sbh_bind_data(path, db, sizeof(db));
        if (d) { if (d != path) snprintf(buf, n, "%s", d); return buf; }
    }
    // forceCreate (write/create intent) must ALWAYS land inside the fake tree:
    // sbh_bind may hand back the bundled-bootstrap path for directories that exist
    // in the bundle (e.g. /var/jb/usr/bin), which is read-only — creating a file
    // there fails. Reads keep the bootstrap fallback (needed for bundled sh, etc.).
    if (forceCreate && path && g_bindfs_n) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (sbh_prefixof(path, g_bindfs_prefixes[i])) {
                snprintf(buf, n, "%s%s", g_bindfs_root, path);
                return buf;
            }
        }
    }
    // Tweak data under the simulated mobile home is shared with the extension
    // through the bindfs tree.
    if (g_bindfs_n && path &&
        (sbh_prefixof(path, "/var/mobile/Documents") ||
         sbh_prefixof(path, "/var/mobile/Library"))) {
        snprintf(buf, n, "%s%s", g_bindfs_root, path);
        struct stat st;
        int probe = g_bindfs_real_stat ? g_bindfs_real_stat(buf, &st) : -1;
        if (forceCreate || probe == 0) return buf;
    }
    const char* q = sbh_bind(path, buf, n);
    if (q == path && (forceCreate || !g_bindfs_real_stat) && path && g_bindfs_n) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (sbh_prefixof(path, g_bindfs_prefixes[i])) {
                snprintf(buf, n, "%s%s", g_bindfs_root, path);
                return buf;
            }
        }
    }
    if (q == path && path && g_bindfs_n) {
        // Rootful tool/state paths (/usr/bin/dpkg, /var/lib/dpkg, /etc/apt) live in the same
        // bootstrap tree; the exec bridge and spawned guests must resolve them too.
        const char* r = sbh_bind_rootful(path, buf, n, forceCreate);
        if (r) return r;
    }
    if (q == path && path && path[0] == '/') {
        // Paths the sandbox hides (notably /var) still resolve to the bindfs tree
        // when it has that subtree, so file managers can list / and reach /var/jb.
        const char* overlay = sbh_overlay(path, buf, n, 0);
        if (overlay) return overlay;
    }
    return q;
}
int sbh_fs_openat(int fd, const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    sbh_dbg_fs("sbh_fs_openat", p, NULL);
    if (!g_bindfs_n || !r_openat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    // O_CREAT on a not-yet-existing bindfs path MUST stay inside the fake tree: sbh_bind
    // returns the REAL path when the mapped file doesn't exist yet, which sends new-file
    // creation into the (read-only) bootstrap symlink. Force the mapped path for creates.
    if (q == p) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!sbh_prefixof(p, g_bindfs_prefixes[i])) continue;
            { snprintf(b, sizeof(b), "%s%s", g_bindfs_root, p); q = b; break; }
        }
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    } else CLOG("[fs] openat %s -> %s", p, q);
    return r_openat(fd, q, flags, m);
}
int sbh_fs_faccessat(int fd, const char* p, int mode, int flags) {
    sbh_dbg_fs("sbh_fs_faccessat", p, NULL);
    if (sbh_hidden(p)) return -1;
    if (!g_bindfs_n || !r_faccessat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_faccessat(fd, q, mode, flags);
}
int sbh_fs_fstatat(int fd, const char* p, struct stat* st, int flags) {
    sbh_dbg_fs("sbh_fs_fstatat", p, NULL);
    if (sbh_hidden(p)) return -1;
    if (!g_bindfs_n || !r_fstatat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_fstatat(fd, q, st, flags);
}
int sbh_fs_statfs(const char* p, struct statfs* st) {
    if (!g_bindfs_n || !r_statfs) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_statfs(q, st);
}
ssize_t sbh_fs_readlinkat(int fd, const char* p, char* out, size_t n) {
    if (!g_bindfs_n || !r_readlinkat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_readlinkat(fd, q, out, n);
}
DIR* sbh_fs_opendir(const char* p) {
    sbh_dbg_fs("sbh_fs_opendir", p, NULL);
    if (!g_bindfs_n || !r_opendir) { errno = ENOSYS; return NULL; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q != p) CLOG("[fs] opendir %s -> %s", p, q);
    return r_opendir(q);
}
int sbh_fs_mkdir(const char* p, mode_t m) {
    if (!g_bindfs_n || !r_mkdir) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q != p) { char dir[1024]; snprintf(dir, sizeof(dir), "%s", q);
                  for (char* c = dir + strlen(g_bindfs_root) + 1; *c; c++) if (*c == '/') { *c = 0; r_mkdir(dir, 0755); *c = '/'; } }
    return r_mkdir(q, m);
}
int sbh_fs_unlinkat(int fd, const char* p, int f) {
    if (!g_bindfs_n || !r_unlinkat) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return r_unlinkat(fd, q, f);
}
int sbh_fs_renameat(int a, const char* o, int b2, const char* nn) {
    if (!g_bindfs_n || !r_renameat) { errno = ENOSYS; return -1; }
    char bo[1024], bn[1024];
    const char* qo = sbh_bind(o, bo, sizeof(bo));
    const char* qn = sbh_bind(nn, bn, sizeof(bn));
    return r_renameat(a, qo, b2, qn);
}



// ============ bundled Procursus bootstrap =====================================================
// The app data container is recreated on every install, so the bootstrap ships inside the app
// bundle and is linked into the bindfs as <bindfs>/var/jb on first launch.
// Depth-limited mirror of the bundle's ProcursusBootstrap into the bindfs, matching the
// backings a real bootstrap tarball would produce:
//  - binaries (bin/, sbin/, usr/) keep symlink leaves pointing at the CURRENT bundle path
//    (read-only content, zero data cost when the bundle moves between installs),
//  - mutable trees (var/, etc/, Library/, ...) are COPIES — dpkg hardlinks/replaces state
//    files there (status, apt lists, conffiles) and a symlink into the read-only bundle
//    would make every write fail with EPERM,
//  - directories become REAL directories (dpkg must be able to create files in them),
//  - an existing REAL file (previously installed by dpkg) always wins and is left alone.
// Re-running repoints stale symlinks (bundle UUID changes on every app reinstall) and
// copies files that are missing; dpkg-owned real files are never touched.
static void sbh_bindfs_copy(NSString *src, NSString *dst);
static int sbh_bindfs_mirror(NSString *src, NSString *dst, int depth, BOOL copyMode) {
    if (depth > 12) return 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *e = nil;
    NSArray *ents = [fm contentsOfDirectoryAtPath:src error:&e];
    if (!ents) return 0;
    int n = 0;
    for (NSString *name in ents) {
        NSString *s = [src stringByAppendingPathComponent:name];
        NSString *d = [dst stringByAppendingPathComponent:name];
        NSDictionary *ft = [fm attributesOfItemAtPath:s error:nil];
        if (!ft) continue;
        NSString *dtype = [fm attributesOfItemAtPath:d error:nil][NSFileType];
        if ([ft[NSFileType] isEqual: NSFileTypeDirectory]) {
            if (dtype && ![dtype isEqual: NSFileTypeDirectory]) {
                [fm removeItemAtPath:d error:nil];   // symlink/file in the way of a real dir
                dtype = nil;
            }
            if (!dtype && ![fm createDirectoryAtPath:d withIntermediateDirectories:NO attributes:nil error:nil]) continue;
            // policy: copies under var/, etc/, Library/, ... ; symlinks under bin/, sbin/, usr/
            BOOL subCopy = copyMode || (depth == 0 && ![name isEqual:@"usr"] &&
                                       ![name isEqual:@"bin"] && ![name isEqual:@"sbin"]);
            n += sbh_bindfs_mirror(s, d, depth + 1, subCopy);
        } else if (copyMode) {
            // mutable leaf: real file in the bindfs; dpkg-owned real files win, stale
            // symlinks from a previous run are replaced by a fresh copy.
            if (dtype && ![dtype isEqual: NSFileTypeSymbolicLink]) continue;
            if (dtype) [fm removeItemAtPath:d error:nil];
            if (![fm copyItemAtPath:s toPath:d error:nil]) continue;
            n++;
        } else {
            // read-only leaf (file or symlink in the bundle): real dpkg-installed files
            // win; stale symlinks from a previous bundle path are repointed; missing
            // entries are linked.
            if (dtype && ![dtype isEqual: NSFileTypeSymbolicLink]) continue;
            if (dtype) [fm removeItemAtPath:d error:nil];
            if (![fm createSymbolicLinkAtPath:d withDestinationPath:s error:nil]) continue;
            n++;
        }
    }
    return n;
}

static void sbh_bindfs_copy(NSString *src, NSString *dst) { sbh_bindfs_mirror(src, dst, 0, YES); }
__attribute__((unused)) static void sbh_bindfs_copy_unused_marker(void);   // keep the helper referenced
static void sbh_bindfs_copy_unused_marker(void) { if (0) sbh_bindfs_copy(@"x", @"y"); }

// True bindfs: the bundle's ProcursusBootstrap tree is materialized into the bindfs with
// symlink leaves, so /var/jb/... is a single self-contained tree — no union fallback needed,
// and reads of bundled tools resolve through the same mapping as writes.
void sbh_link_bundled_bootstrap(void) {
    if (!g_bindfs_n || !g_sbhHostAppBundle[0]) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dst = [NSString stringWithFormat:@"%s/var/jb", g_bindfs_root];
    NSString *src = [KGEnvironmentStore componentPath:@"ProcursusBootstrap"];
    // /var/jb must be a REAL directory inside the bindfs: a symlink to the (per-install,
    // read-only) bundle breaks every write under /var/jb.
    NSDictionary *attr = [fm attributesOfItemAtPath:dst error:nil];
    if (attr && [attr[NSFileType] isEqual: NSFileTypeSymbolicLink]) {
        [fm removeItemAtPath:dst error:nil];
        attr = nil;
        CLOG("[fs] removed /var/jb symlink (writes must live in the bindfs)");
    }
    if (!attr) {
        [fm createDirectoryAtPath:dst withIntermediateDirectories:YES attributes:nil error:nil];
    }
    // Marker records the bundle path the symlinks point at. Reinstalling the app changes the
    // bundle UUID, so a mismatch (or a missing marker) triggers a full re-link.
    NSString *marker = [dst stringByAppendingPathComponent:@".sbh-bindfs-bundle.txt"];
    NSString *bundle = [NSString stringWithUTF8String:g_sbhHostAppBundle];
    NSString *expect = [NSString stringWithFormat:@"%@ %@ bindfs-v2", bundle, src];
    NSString *stored = [NSString stringWithContentsOfFile:marker encoding:NSUTF8StringEncoding error:nil];
    int nLinked = 0;
    if (![stored isEqualToString:expect]) {
        // relink: symlink mode needs the CURRENT bundle path; copy mode refreshes missing
        // state files and replaces stale symlinks from older policy runs.
        nLinked = sbh_bindfs_mirror(src, dst, 0, NO);
        [expect writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CLOG("[fs] bindfs bootstrap relinked v2: %d entries -> %s", nLinked, src.UTF8String);
    }
    // The bridge registers /var/jb/bin/busybox (in-process busy_entry), but the SHELL's PATH
    // search stat()s the path before exec'ing. The Procursus bundle does not ship busybox, so
    // point the path at libBusyBox.dylib by hand — the exec itself is intercepted by the
    // bridge, so the symlink's content never runs.
    {
        NSString *bin = [dst stringByAppendingPathComponent:@"bin"];
        [fm createDirectoryAtPath:bin withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *bb = [bin stringByAppendingPathComponent:@"busybox"];
        // Always (re)point at the CURRENT bundle: reinstalling the app changes the bundle
        // UUID, which leaves the old symlink dangling and the shell's stat() rejects it.
        NSString *target = [[NSString stringWithUTF8String:g_sbhHostAppBundle]
                            stringByAppendingPathComponent:@"libBusyBox.dylib"];
        NSString *oldTarget = [fm destinationOfSymbolicLinkAtPath:bb error:nil];
        if (oldTarget && ![oldTarget isEqualToString:target]) {
            [fm removeItemAtPath:bb error:nil];
            oldTarget = nil;
        }
        if (!oldTarget && [fm fileExistsAtPath:target]) {
            [fm createSymbolicLinkAtPath:bb withDestinationPath:target error:nil];
            CLOG("[fs] /var/jb/bin/busybox -> %s", target.UTF8String);
        }
    }
}

// ============ bindfs C API rebinding (litehook) ===============================================
// The __interpose table above is not applied by dyld for the main executable, so the common C file
// APIs are rebound explicitly. This is what makes /var/jb (and the SpringBoard prefixes) resolve for
// Swift/Foundation code that talks to stat()/access()/fopen() directly.

static int (*o_stat)(const char*, struct stat*);
static int (*o_lstat)(const char*, struct stat*);
static int (*o_access)(const char*, int);
static FILE* (*o_fopen)(const char*, const char*);
static int (*o_open)(const char*, int, ...);
static int (*o_openat)(int, const char*, int, ...);
static int (*o_unlink)(const char*);
static int (*o_mkdir)(const char*, mode_t);
static int (*o_mkdirat)(int, const char*, mode_t);
static int (*o_rmdir)(const char*);
static DIR* (*o_opendir)(const char*);
static ssize_t (*o_readlink)(const char*, char*, size_t);
// AT-variants. BusyBox and other ported tools resolve paths through the *at calls on
// Darwin; they are absent from the broken __interpose table (whose r_* originals never
// resolve here), so they need the same litehook rebinds as the plain names.
static int (*o_fstatat)(int, const char*, struct stat*, int);
static int (*o_faccessat)(int, const char*, int, int);
static int (*o_statfs)(const char*, struct statfs*);
static int (*o_statvfs)(const char*, struct statvfs*);
static ssize_t (*o_readlinkat)(int, const char*, char*, size_t);
static int (*o_unlinkat)(int, const char*, int);
static int (*o_renameat)(int, const char*, int, const char*);
static int (*o_chdir)(const char*);
static char* (*o_getcwd)(char*, size_t);
// apt canonicalizes every list/status path with realpath() and then adjusts ownership and
// mode with chmod(); neither went through the bindfs translation, so "update" ended with
// "flAbsPath on /var/jb/var/lib/dpkg/status failed" and a pile of chmod warnings.
static char* (*o_realpath)(const char*, char*);
static char* (*o_realpath_extsn)(const char*, char*);   // realpath$DARWIN_EXTSN: what libapt binds
static int (*o_utimes)(const char*, const struct timeval[2]);
static int (*o_mkstemp)(char*);
static int (*o_mkstemps)(char*, int);
static int (*o_select)(int, fd_set*, fd_set*, fd_set*, struct timeval*);
static int (*o_chmod)(const char*, mode_t);
static int (*o_fchmod)(int, mode_t);
static int (*o_rename)(const char*, const char*);
// dpkg / tar / Foundation need these to operate on the mapped tree. They were
// missing, so ownership, atomic writes, link handling and metadata queries
// silently used the real /var/jb path or the host's own files.
static int (*o_chown)(const char*, uid_t, gid_t);
static int (*o_lchown)(const char*, uid_t, gid_t);
static int (*o_fchownat)(int, const char*, uid_t, gid_t, int);
static int (*o_fchmodat)(int, const char*, mode_t, int);
static int (*o_linkat)(int, const char*, int, const char*, int);
static int (*o_symlinkat)(const char*, int, const char*);
static int (*o_getattrlist)(const char*, void*, void*, size_t, unsigned long);
static int (*o_renamex_np)(const char*, const char*, unsigned int);
static int (*o_renameatx_np)(int, const char*, int, const char*, unsigned int);
static int (*o_copyfile)(const char*, const char*, void*, uint32_t);
static int (*o_clonefile)(const char*, const char*, int);
static ssize_t (*o_getxattr)(const char*, const char*, void*, size_t, uint32_t, int);
static int (*o_setxattr)(const char*, const char*, const void*, size_t, uint32_t, int);
static ssize_t (*o_listxattr)(const char*, char*, size_t, int);
static int (*o_removexattr)(const char*, const char*, int);
static int (*o_chflags)(const char*, uint32_t);
static int (*o_lchflags)(const char*, uint32_t);
static int (*o_mkfifo)(const char*, mode_t);
static int (*o_mknod)(const char*, mode_t, dev_t);
static int (*o_truncate)(const char*, off_t);

// Write-mode mapping: bindfs-prefix paths ALWAYS resolve into the fake tree for
// writers (create) even when the file/dir does not exist yet — otherwise dpkg's
// fopen("w")/mkdir()/rename() on a fresh bindfs path is handed the ORIGINAL
// /var/jb/... string to a real POSIX layer where it cannot exist.
const char* sbh_bind_w(const char* path, char* buf, size_t n) {
    if (!g_bindfs_n || !path) return path;
    // See sbh_bind: the buffer passed to sbh_bind_data must be the caller's (never a local),
    // otherwise the returned pointer dangles and the write syscall targets garbage.
    if (sbh_bind_data(path, buf, n)) return buf;
    for (int i = 0; i < g_bindfs_n; i++) {
        if (!sbh_prefixof(path, g_bindfs_prefixes[i])) continue;
        snprintf(buf, n, "%s%s", g_bindfs_root, path);
        return buf;
    }
    {   // rootful write: /usr/bin, /etc/apt, /var/lib/apt -> <bindfs>/var/jb/...
        const char* r = sbh_bind_rootful(path, buf, n, 1);
        if (r) return r;
    }
    return path;
}

// Small dedicated trace: the full host log is too large to pull off-device, and
// these lines are what identify a path-mapping failure during an install.
// The guest hooks run with a hooked getenv(), so HOME inside a guest is not the
// host container. Capture the log path once, at installation time.
static char g_kgfslog_path[768];
static int g_kgfslog_count;

static void KGFSLog(const char* format, ...) {
    if (!g_kgfslog_path[0] || g_kgfslog_count > 400) return;
    g_kgfslog_count++;
    const char* path = g_kgfslog_path;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    struct stat fst;
    if (fstat(fd, &fst) == 0 && fst.st_size > 1024 * 1024) ftruncate(fd, 0);
    char buffer[1200];
    va_list args; va_start(args, format);
    int n = vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    write(fd, "[fsx] ", 6);
    if (n > 0) { size_t len = (size_t)n < sizeof(buffer) ? (size_t)n : sizeof(buffer) - 1; write(fd, buffer, len); write(fd, "\n", 1); }
    close(fd);
}

static void sbh_dbg_fs(const char* hook, const char* p, const char* q) {
    // Focus on bindfs paths so PATH-search noise does not hide the interesting calls.
    if (!p || !strstr(p, "var/jb")) {
        if (!q || !strstr(q, "var/jb")) return;
    }
    static int n = 0;
    if (n++ > 3000) return;
    CLOG("[fsd] %s %s -> %s", hook, p ?: "-", q ?: "-");
}
// A guest that believes it created a directory (Sileo does
// FileManager.createDirectory, whose mkdir never reaches our hooks) will then open() a file
// inside it. Rather than let that fail with ENOENT, mirror the guest's intent: when a write
// create is going to land on a mapped path, make sure the parent chain exists first.
static void sbh_ensure_parent(const char* q) {
    if (!q || !o_mkdir) return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", q);
    char* s = strrchr(tmp, '/');
    if (!s || s == tmp) return;
    *s = 0;
    for (char* c = tmp + 1; *c; c++) {
        if (*c != '/') continue;
        *c = 0;
        o_mkdir(tmp, 0777);
        *c = '/';
    }
    o_mkdir(tmp, 0777);
}
// Same overlay rule for the host: an unreadable real directory still shows the
// bindfs tree under it (/var -> <bindfs>/var).
static const char* sbh_overlay(const char* p, char* buf, size_t n, int wantDir) {
    if (!g_bindfs_n || !p || p[0] != '/') return NULL;
    if (strcmp(p, "/var") && strcmp(p, "/private/var") &&
        strncmp(p, "/var/", 5) && strncmp(p, "/private/var/", 13)) return NULL;

    char strip[1024];
    const char* norm = p;
    if (!strncmp(p, "/private/var", 12)) {
        snprintf(strip, sizeof(strip), "%s", p + 8);
        norm = strip;
    }
    snprintf(buf, n, "%s%s", g_bindfs_root, norm);
    struct stat st;
    int rc = g_bindfs_real_stat ? g_bindfs_real_stat(buf, &st) : -1;
    if (rc != 0) return NULL;
    if (wantDir && !S_ISDIR(st.st_mode)) return NULL;
    return buf;
}

static int h_stat(const char* p, struct stat* st) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_stat", p, q);
    {
        static int n = 0;
        if (n++ < 12 && p && strstr(p, "var/jb")) {
            Dl_info di; const char* f = "?";
            if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
                const char* s = strrchr(di.dli_fname, '/');
                f = s ? s + 1 : di.dli_fname;
            }
            CLOG("[fsd] h_stat caller=%s", f);
        }
    }
    int rc = o_stat ? o_stat(q, st) : (errno = ENOSYS, -1);
    if (rc != 0) {
        char alt[1024];
        const char* overlay = sbh_overlay(p, alt, sizeof(alt), 0);
        if (overlay) rc = o_stat(overlay, st);
    }
    return rc;
}
static int h_lstat(const char* p, struct stat* st) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_lstat", p, q);
    int rc = o_lstat ? o_lstat(q, st) : (errno = ENOSYS, -1);
    if (rc != 0) {
        char alt[1024];
        const char* overlay = sbh_overlay(p, alt, sizeof(alt), 0);
        if (overlay) rc = o_lstat(overlay, st);
    }
    return rc;
}
static int h_access(const char* p, int m) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q == p && (m & W_OK)) q = sbh_bind_w(p, b, sizeof(b));   // writability asks about the fake tree
    sbh_dbg_fs("h_access", p, q);
    return o_access ? o_access(q, m) : (errno = ENOSYS, -1);
}
static FILE* h_fopen(const char* p, const char* mode) {
    char b[1024];
    const char* q = (mode && (mode[0] == 'w' || mode[0] == 'a')) ? sbh_bind_w(p, b, sizeof(b))
                                                                : sbh_bind(p, b, sizeof(b));
    if (mode && (mode[0] == 'w' || mode[0] == 'a') && q != p) sbh_ensure_parent(q);
    static int nlog = 0;
    if (nlog < 40) { nlog++; fprintf(stderr, "[fs] fopen %s (%s) -> %s\n", p, mode, q); }
    return o_fopen ? o_fopen(q, mode) : NULL;
}
static int h_open(const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_open", p, q);
    if (strstr(p, "dpkg-new") || strstr(p, "AltList"))
        KGFSLog("open flags=%d %s -> %s", flags, p, q);
    { static int n = 0; if (n++ < 40) {
        Dl_info di = {0}; const char* f = "?";
        if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
            const char* s = strrchr(di.dli_fname, '/'); f = s ? s + 1 : di.dli_fname;
        }
        CLOG("[fsd] h_open %s -> %s flags=0x%x caller=%s", p ?: "-", q ?: "-", flags, f);
    } }
    if (q == p && (flags & O_CREAT)) {
        q = sbh_bind_w(p, b, sizeof(b));
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    }
    if (q != p && (flags & O_CREAT)) sbh_ensure_parent(q);
    return o_open ? o_open(q, flags, m) : (errno = ENOSYS, -1);
}
static int h_openat(int fd, const char* p, int flags, ...) {
    mode_t m = 0; if (flags & O_CREAT) { va_list a; va_start(a, flags); m = va_arg(a, int); va_end(a); }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_openat", p, q);
    if (fd == AT_FDCWD && q != p && (flags & O_CREAT)) sbh_ensure_parent(q);
    if (strstr(p, "dpkg-new") || strstr(p, "AltList"))
        KGFSLog("openat fd=%d flags=%d %s -> %s", fd, flags, p, q);
    if (q == p && (flags & O_CREAT)) {
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!sbh_prefixof(p, g_bindfs_prefixes[i])) continue;
            snprintf(b, sizeof(b), "%s%s", g_bindfs_root, p); q = b; break;
        }
        if (q != p) CLOG("[fs] creat %s -> %s", p, q);
    }
    return o_openat ? o_openat(fd, q, flags, m) : (errno = ENOSYS, -1);
}
static int h_unlink(const char* p) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_unlink ? o_unlink(q) : (errno = ENOSYS, -1);
}
static int h_mkdir(const char* p, mode_t m) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    static int n = 0; if (n++ < 200) CLOG("[fsd] h_mkdir %s -> %s", p ?: "-", q ?: "-");
    return o_mkdir ? o_mkdir(q, m) : (errno = ENOSYS, -1);
}
// Foundation's -[NSFileManager createDirectoryAtPath:] reaches the kernel through mkdirat,
// not mkdir — so without this the guest can never create its own directories and Sileo's
// data tree (Library/Sileo/{Database,Downloads,Networking}) is never made.
static int h_mkdirat(int fd, const char* p, mode_t m) {
    if (!p || fd != AT_FDCWD) return o_mkdirat ? o_mkdirat(fd, p, m) : (errno = ENOSYS, -1);
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    static int n = 0; if (n++ < 200) CLOG("[fsd] h_mkdirat %s -> %s", p ?: "-", q ?: "-");
    return o_mkdirat ? o_mkdirat(fd, q, m) : (errno = ENOSYS, -1);
}
static int h_rmdir(const char* p) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    sbh_dbg_fs("h_rmdir", p, q);
    return o_rmdir ? o_rmdir(q) : (errno = ENOSYS, -1);
}
// `cd` goes through chdir, which was not hooked: `ls /var/jb` worked (opendir is mapped) but
// `cd /var/jb && ...` failed with ENOENT because the kernel was handed the real /var/jb.
// getcwd is reverse-mapped so $PWD and the shell prompt show the guest-facing path.
static int h_chdir(const char* p) {
    if (sbh_hidden(p)) return -1;
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_chdir", p, q);
    return o_chdir ? o_chdir(q) : (errno = ENOSYS, -1);
}
static char* h_getcwd(char* buf, size_t n) {
    char* r = o_getcwd ? o_getcwd(buf, n) : NULL;
    if (r && g_bindfs_root[0]) {
        size_t L = strlen(g_bindfs_root);
        if (!strncmp(r, g_bindfs_root, L)) {
            size_t rl = strlen(r + L);
            if (rl + 1 <= n) memmove(r, r + L, rl + 1);
        }
    }
    return r;
}
// realpath() must answer in the guest's own namespace: map on the way in, strip the bindfs
// root on the way out. apt stores the result and reopens it, and both open() and stat() are
// translated anyway, so either form works -- the guest view keeps logs and error messages
// readable and keeps path comparisons inside apt consistent.
static char* h_realpath(const char* p, char* resolved) {
    if (!o_realpath) { errno = ENOSYS; return NULL; }
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    char* r = o_realpath(q, NULL);
    if (!r) return NULL;
    const char* out = r;
    size_t L = g_bindfs_root[0] ? strlen(g_bindfs_root) : 0;
    if (L && !strncmp(r, g_bindfs_root, L)) out = r + L;
    char* result = NULL;
    if (resolved) {
        strlcpy(resolved, out, PATH_MAX);
        result = resolved;
    } else {
        result = strdup(out);
    }
    free(r);
    return result;
}
static int h_chmod(const char* p, mode_t m) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_chmod ? o_chmod(q, m) : (errno = ENOSYS, -1);
}
// mkstemp() must both create in the bindfs tree and hand back a name apt can reuse. Run it
// on the mapped template, then strip the root again: the guest and mapped names differ only
// by that prefix, so the caller's buffer (sized for the original template) is never
// overrun -- mkstemp's random suffix has the same length either way.
static int sbh_mkstemp_common(char* tmpl, int suffixlen) {
    if (!tmpl) { errno = EINVAL; return -1; }
    char b[1024];
    const char* q = sbh_bind_w(tmpl, b, sizeof(b));
    if (suffixlen == 0 ? !o_mkstemp : !o_mkstemps) { errno = ENOSYS; return -1; }
    if (q == tmpl) return suffixlen == 0 ? o_mkstemp(tmpl) : o_mkstemps(tmpl, suffixlen);
    char work[1024];
    strlcpy(work, q, sizeof(work));
    sbh_ensure_parent(work);
    int fd = suffixlen == 0 ? o_mkstemp(work) : o_mkstemps(work, suffixlen);
    if (fd < 0) return fd;
    const char* out = work;
    size_t L = g_bindfs_root[0] ? strlen(g_bindfs_root) : 0;
    if (L && !strncmp(work, g_bindfs_root, L)) out = work + L;
    strlcpy(tmpl, out, strlen(tmpl) + 1);
    return fd;
}
// apt blocks in select() until a method's pipe is readable; when a fetch wedges, the only
// way to tell "fd not in the set" from "data lost" is to see the set itself.
static int h_select(int nfds, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv) {
    static int n = 0;
    int k = __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED);
    if (k < 40) {
        char rb[600] = {0}, wb[600] = {0};
        size_t ro = 0, wo = 0;
        for (int fd = 0; fd < nfds && fd < FD_SETSIZE; fd++) {
            if (r && FD_ISSET(fd, r) && ro < sizeof(rb) - 8)
                ro += (size_t)snprintf(rb + ro, sizeof(rb) - ro, "%d ", fd);
            if (w && FD_ISSET(fd, w) && wo < sizeof(wb) - 8)
                wo += (size_t)snprintf(wb + wo, sizeof(wb) - wo, "%d ", fd);
        }
        Dl_info di = {0};
        const char *cf = "?";
        long co = -1;
        if (dladdr(__builtin_return_address(0), &di) && di.dli_fname) {
            const char *bn = strrchr(di.dli_fname, '/');
            cf = bn ? bn + 1 : di.dli_fname;
            if (di.dli_fbase)
                co = (long)((uintptr_t)__builtin_return_address(0) - (uintptr_t)di.dli_fbase);
        }
        CLOG("[sel] #%d caller=%s+%ld n=%d tv=%ld.%06d R={%s} W={%s}", k, cf, co, nfds,
             tv ? (long)tv->tv_sec : -1L, tv ? (int)tv->tv_usec : -1, rb, wb);
    }
    return o_select ? o_select(nfds, r, w, e, tv) : (errno = ENOSYS, -1);
}
static int h_mkstemp(char* tmpl) { return sbh_mkstemp_common(tmpl, 0); }
static int h_mkstemps(char* tmpl, int suffixlen) { return sbh_mkstemp_common(tmpl, suffixlen); }
static int (*o_symlink)(const char*, const char*);
static int (*o_link)(const char*, const char*);

// dpkg extracts symlinks with symlink(2), which the C path shim never mapped:
// the link was created at the real /var/jb (absent) or left dangling, and the
// following utimensat then failed with ENOENT. Map both sides and store targets
// under /var/jb as relative paths so the kernel's own resolution stays inside
// the container (a physical absolute target would break on reinstall).
static const char* sbh_relative_virtual_target(const char* linkPath, const char* target,
                                               char* buffer, size_t size) {
    if (!linkPath || !target || strncmp(target, "/var/jb/", 8) != 0) return target;
    const char* linkRel = linkPath;
    if (!strncmp(linkRel, "/var/jb/", 8)) linkRel += 8;
    int depth = 0;
    for (const char* c = linkRel; *c; c++) if (*c == '/') depth++;
    NSMutableString* relative = [NSMutableString string];
    for (int i = 0; i < depth; i++) [relative appendString:@"../"];
    [relative appendString:@(target + 8)];
    if (relative.length >= size) return target;
    strlcpy(buffer, relative.UTF8String, size);
    return buffer;
}

static int h_symlink(const char* target, const char* p) {
    if (!o_symlink) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    char tb[1024];
    const char* t = sbh_relative_virtual_target(p, target, tb, sizeof(tb));
    int rc = o_symlink(t, q);
    KGFSLog("symlink %s -> %s (target %s) rc=%d errno=%d", p, q, t, rc, rc < 0 ? errno : 0);
    return rc;
}

static int h_link(const char* from, const char* to) {
    if (!o_link) { errno = ENOSYS; return -1; }
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_link(q1, q2);
}

static int (*o_lutimes)(const char*, const struct timeval[2]);

// dpkg sets symlink timestamps with lutimes(); it never calls utimensat. Without
// the path map the link under /var/jb is invisible and unpack aborts with
// "error setting timestamps".
static int h_lutimes(const char* p, const struct timeval tv[2]) {
    if (!o_lutimes) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_lutimes(q, tv);
    if (rc < 0 && errno == ENOENT && q != p) {
        int e = errno;
        rc = o_lutimes(p, tv);
        KGFSLog("lutimes %s -> %s rc=%d errno=%d", p, q, rc, rc < 0 ? e : 0);
    } else {
        KGFSLog("lutimes %s -> %s rc=%d", p, q, rc);
    }
    return rc;
}

static int h_utimes(const char* p, const struct timeval tv[2]) {
    if (!o_utimes) { errno = ENOSYS; return -1; }
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_utimes(q, tv);
    if (rc < 0 && errno == ENOENT && q != p) {
        int mappedErrno = errno;
        rc = o_utimes(p, tv);
        struct stat st1, st2;
        int e1 = stat(p, &st1), e2 = stat(q, &st2);
        if (rc == 0) KGFSLog("utimes fallback ok %s", p);
        else KGFSLog("utimes ENOENT %s(e=%d) -> %s(e=%d) errno=%d", p, e1, q, e2, mappedErrno);
    }
    return rc;
}
static int (*o_utimensat)(int, const char*, const struct timespec[2], int);
static int (*o_utimensat_extsn)(int, const char*, const struct timespec[2], int);
// dpkg restores archive timestamps with utimensat(); without the path map it
// looks at the real /var/jb and fails with ENOENT after a successful unpack.
static int h_utimensat(int dirfd, const char* p, const struct timespec ts[2], int flags) {
    if (!o_utimensat) { errno = ENOSYS; return -1; }
    if (dirfd != AT_FDCWD || !p) return o_utimensat(dirfd, p, ts, flags);
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    int rc = o_utimensat(dirfd, q, ts, flags);
    if (rc < 0 && errno == ENOENT && q != p) {
        int mappedErrno = errno;
        rc = o_utimensat(dirfd, p, ts, flags);
        struct stat st1, st2;
        int e1 = stat(p, &st1), e2 = stat(q, &st2);
        if (rc == 0) KGFSLog("utimens fallback ok %s", p);
        else KGFSLog("utimens ENOENT %s(e=%d) -> %s(e=%d) errno=%d", p, e1, q, e2, mappedErrno);
    }
    return rc;
}
static int h_fchmod(int fd, mode_t m) {
    return o_fchmod ? o_fchmod(fd, m) : (errno = ENOSYS, -1);
}
static int h_rename(const char* from, const char* to) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind_w(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    if (q1 != from || q2 != to) sbh_ensure_parent(q2);
    return o_rename ? o_rename(q1, q2) : (errno = ENOSYS, -1);
}
static DIR* h_opendir(const char* p) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_opendir", p, q);
    DIR* dir = o_opendir ? o_opendir(q) : NULL;
    if (!dir) {
        char alt[1024];
        const char* overlay = sbh_overlay(p, alt, sizeof(alt), 1);
        if (overlay) dir = o_opendir(overlay);
    }
    return dir;
}
static ssize_t h_readlink(const char* p, char* out, size_t n) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return o_readlink ? o_readlink(q, out, n) : (errno = ENOSYS, -1);
}

static int h_fstatat(int fd, const char* p, struct stat* st, int flags) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_fstatat", p, q);
    return o_fstatat ? o_fstatat(fd, q, st, flags) : (errno = ENOSYS, -1);
}
static int h_faccessat(int fd, const char* p, int m, int flags) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    if (q == p && (m & W_OK)) q = sbh_bind_w(p, b, sizeof(b));
    sbh_dbg_fs("h_faccessat", p, q);
    return o_faccessat ? o_faccessat(fd, q, m, flags) : (errno = ENOSYS, -1);
}
static int h_statfs(const char* p, struct statfs* st) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_statfs", p, q);
    return o_statfs ? o_statfs(q, st) : (errno = ENOSYS, -1);
}
// apt asks statvfs() for free space on the archives directory before downloading.
static int h_statvfs(const char* p, struct statvfs* st) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_statvfs", p, q);
    return o_statvfs ? o_statvfs(q, st) : (errno = ENOSYS, -1);
}
static ssize_t h_readlinkat(int fd, const char* p, char* out, size_t n) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    sbh_dbg_fs("h_readlinkat", p, q);
    return o_readlinkat ? o_readlinkat(fd, q, out, n) : (errno = ENOSYS, -1);
}
static int h_unlinkat(int fd, const char* p, int f) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_unlinkat ? o_unlinkat(fd, q, f) : (errno = ENOSYS, -1);
}
static int h_renameat(int a, const char* o, int b2, const char* nn) {
    char bo[1024], bn[1024];
    const char* qo = sbh_bind_w(o, bo, sizeof(bo));
    const char* qn = sbh_bind_w(nn, bn, sizeof(bn));
    return o_renameat ? o_renameat(a, qo, b2, qn) : (errno = ENOSYS, -1);
}

static int h_chown(const char* p, uid_t u, gid_t g) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_chown ? o_chown(q, u, g) : (errno = ENOSYS, -1);
}
static int h_lchown(const char* p, uid_t u, gid_t g) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_lchown ? o_lchown(q, u, g) : (errno = ENOSYS, -1);
}
static int h_fchownat(int fd, const char* p, uid_t u, gid_t g, int flags) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_fchownat ? o_fchownat(fd, q, u, g, flags) : (errno = ENOSYS, -1);
}
static int h_fchmodat(int fd, const char* p, mode_t m, int flags) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_fchmodat ? o_fchmodat(fd, q, m, flags) : (errno = ENOSYS, -1);
}
static int h_linkat(int oldfd, const char* oldp, int newfd, const char* newp, int flags) {
    char bo[1024], bn[1024];
    const char* qo = sbh_bind(oldp, bo, sizeof(bo));
    const char* qn = sbh_bind_w(newp, bn, sizeof(bn));
    return o_linkat ? o_linkat(oldfd, qo, newfd, qn, flags) : (errno = ENOSYS, -1);
}
static int h_symlinkat(const char* target, int fd, const char* linkp) {
    char b[1024]; const char* q = sbh_bind_w(linkp, b, sizeof(b));
    return o_symlinkat ? o_symlinkat(target, fd, q) : (errno = ENOSYS, -1);
}
static int h_getattrlist(const char* p, void* al, void* buf, size_t n, unsigned long opt) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return o_getattrlist ? o_getattrlist(q, al, buf, n, opt) : (errno = ENOSYS, -1);
}
static int h_renamex_np(const char* from, const char* to, unsigned int flags) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind_w(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_renamex_np ? o_renamex_np(q1, q2, flags) : (errno = ENOSYS, -1);
}
static int h_renameatx_np(int fromfd, const char* from, int tofd, const char* to, unsigned int flags) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind_w(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_renameatx_np ? o_renameatx_np(fromfd, q1, tofd, q2, flags) : (errno = ENOSYS, -1);
}
static int h_copyfile(const char* from, const char* to, void* state, uint32_t flags) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_copyfile ? o_copyfile(q1, q2, state, flags) : (errno = ENOSYS, -1);
}
static int h_clonefile(const char* from, const char* to, int flags) {
    char b1[1024], b2[1024];
    const char* q1 = sbh_bind(from, b1, sizeof(b1));
    const char* q2 = sbh_bind_w(to, b2, sizeof(b2));
    return o_clonefile ? o_clonefile(q1, q2, flags) : (errno = ENOSYS, -1);
}
static ssize_t h_getxattr(const char* p, const char* name, void* value, size_t size, uint32_t pos, int opt) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return o_getxattr ? o_getxattr(q, name, value, size, pos, opt) : (errno = ENOSYS, -1);
}
static int h_setxattr(const char* p, const char* name, const void* value, size_t size, uint32_t pos, int opt) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_setxattr ? o_setxattr(q, name, value, size, pos, opt) : (errno = ENOSYS, -1);
}
static ssize_t h_listxattr(const char* p, char* buf, size_t size, int opt) {
    char b[1024]; const char* q = sbh_bind(p, b, sizeof(b));
    return o_listxattr ? o_listxattr(q, buf, size, opt) : (errno = ENOSYS, -1);
}
static int h_removexattr(const char* p, const char* name, int opt) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_removexattr ? o_removexattr(q, name, opt) : (errno = ENOSYS, -1);
}
static int h_chflags(const char* p, uint32_t flags) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_chflags ? o_chflags(q, flags) : (errno = ENOSYS, -1);
}
static int h_lchflags(const char* p, uint32_t flags) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_lchflags ? o_lchflags(q, flags) : (errno = ENOSYS, -1);
}
static int h_mkfifo(const char* p, mode_t m) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    if (q != p) sbh_ensure_parent(q);
    return o_mkfifo ? o_mkfifo(q, m) : (errno = ENOSYS, -1);
}
static int h_mknod(const char* p, mode_t m, dev_t d) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    if (q != p) sbh_ensure_parent(q);
    return o_mknod ? o_mknod(q, m, d) : (errno = ENOSYS, -1);
}
static int h_truncate(const char* p, off_t length) {
    char b[1024]; const char* q = sbh_bind_w(p, b, sizeof(b));
    return o_truncate ? o_truncate(q, length) : (errno = ENOSYS, -1);
}

// Resolve the ORIGINAL implementation, skipping this image. The app has a
// __DATA,__interpose table whose replacees (sbh_fs_*) are themselves broken (their r_*
// originals are NULL), and dlsym(RTLD_DEFAULT) can hand those back — so use RTLD_NEXT,
// which searches the images after the main executable and lands on libsystem.
static void* sbh_real_fn(const char* name) {
    void* p = dlsym(RTLD_NEXT, name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static void sbh_bindfs_rebind_c(void) {
    if (!g_bindfs_n) return;
    {
        // Which image do the resolved "real" functions come from? If they land on OUR interposers
        // instead of libsystem, the rebind replacee can never match a shared-cache GOT slot.
        const char* nm[8] = { "stat", "open", "fopen", "opendir", "mkdir", "openat", "fstatat", "lstat" };
        for (int i = 0; i < 8; i++) {
            void* fn = dlsym(RTLD_NEXT, nm[i]);
            Dl_info di = {0};
            const char* img = "?"; const char* sym = "-";
            if (fn && dladdr(fn, &di) && di.dli_fname) {
                const char* s = strrchr(di.dli_fname, '/');
                img = s ? s + 1 : di.dli_fname;
                if (di.dli_sname) sym = di.dli_sname;
            }
            CLOG("[fs] fn %-9s = %p img=%s sym=%s", nm[i], fn, img, sym);
        }
    }
    o_stat = sbh_real_fn("stat");
    g_bindfs_real_stat = o_stat;
    o_lstat = sbh_real_fn("lstat");
    o_access = sbh_real_fn("access");
    o_fopen = sbh_real_fn("fopen");
    o_open = sbh_real_fn("open");
    o_openat = sbh_real_fn("openat");
    o_unlink = sbh_real_fn("unlink");
    o_mkdir = sbh_real_fn("mkdir");
    o_mkdirat = sbh_real_fn("mkdirat");
    o_rmdir = sbh_real_fn("rmdir");
    o_opendir = sbh_real_fn("opendir");
    o_readlink = sbh_real_fn("readlink");
    o_fstatat = sbh_real_fn("fstatat");
    o_faccessat = sbh_real_fn("faccessat");
    o_statfs = sbh_real_fn("statfs");
    o_statvfs = sbh_real_fn("statvfs");
    o_readlinkat = sbh_real_fn("readlinkat");
    o_unlinkat = sbh_real_fn("unlinkat");
    o_renameat = sbh_real_fn("renameat");
    o_chdir = sbh_real_fn("chdir");
    o_getcwd = sbh_real_fn("getcwd");
    o_realpath = sbh_real_fn("realpath");
    // libapt-pkg binds the Darwin extension variant, so rebinding plain "realpath" alone
    // leaves flAbsPath() unmapped and apt cannot find /var/jb/var/lib/dpkg/status.
    o_realpath_extsn = sbh_real_fn("realpath$DARWIN_EXTSN");
    o_lutimes = sbh_real_fn("lutimes");
    o_symlink = sbh_real_fn("symlink");
    o_link = sbh_real_fn("link");
    o_utimes = sbh_real_fn("utimes");
    o_utimensat = sbh_real_fn("utimensat");
    // libapt-pkg/dpkg bind the Darwin extension spelling for several syscalls
    // (realpath already needed this), so hook that variant as well.
    o_utimensat_extsn = sbh_real_fn("utimensat$DARWIN_EXTSN");
    o_mkstemp = sbh_real_fn("mkstemp");
    o_mkstemps = sbh_real_fn("mkstemps");
    o_select = sbh_real_fn("select");
    o_chmod = sbh_real_fn("chmod");
    o_fchmod = sbh_real_fn("fchmod");
    o_rename = sbh_real_fn("rename");
    o_chown = sbh_real_fn("chown");
    o_lchown = sbh_real_fn("lchown");
    o_fchownat = sbh_real_fn("fchownat");
    o_fchmodat = sbh_real_fn("fchmodat");
    o_linkat = sbh_real_fn("linkat");
    o_symlinkat = sbh_real_fn("symlinkat");
    o_getattrlist = sbh_real_fn("getattrlist");
    o_renamex_np = sbh_real_fn("renamex_np");
    o_renameatx_np = sbh_real_fn("renameatx_np");
    o_copyfile = sbh_real_fn("copyfile");
    o_clonefile = sbh_real_fn("clonefile");
    o_getxattr = sbh_real_fn("getxattr");
    o_setxattr = sbh_real_fn("setxattr");
    o_listxattr = sbh_real_fn("listxattr");
    o_removexattr = sbh_real_fn("removexattr");
    o_chflags = sbh_real_fn("chflags");
    o_lchflags = sbh_real_fn("lchflags");
    o_mkfifo = sbh_real_fn("mkfifo");
    o_mknod = sbh_real_fn("mknod");
    o_truncate = sbh_real_fn("truncate");
    {
        Dl_info di = {0};
        if (o_opendir && dladdr((void *)o_opendir, &di))
            CLOG("[fs] o_opendir=%p from %s", o_opendir, di.dli_fname ?: "?");
    }
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_stat, (void *)h_stat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lstat, (void *)h_lstat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_access, (void *)h_access, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fopen, (void *)h_fopen, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_open, (void *)h_open, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_openat, (void *)h_openat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_unlink, (void *)h_unlink, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkdir, (void *)h_mkdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkdirat, (void *)h_mkdirat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_rmdir, (void *)h_rmdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_opendir, (void *)h_opendir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_readlink, (void *)h_readlink, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fstatat, (void *)h_fstatat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_faccessat, (void *)h_faccessat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_statfs, (void *)h_statfs, NULL);
    if (o_statvfs) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_statvfs, (void *)h_statvfs, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_readlinkat, (void *)h_readlinkat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_unlinkat, (void *)h_unlinkat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_renameat, (void *)h_renameat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chdir, (void *)h_chdir, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_getcwd, (void *)h_getcwd, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_realpath, (void *)h_realpath, NULL);
    if (o_realpath_extsn && o_realpath_extsn != o_realpath)
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_realpath_extsn, (void *)h_realpath, NULL);
    if (o_lutimes) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lutimes, (void *)h_lutimes, NULL);
    KGFSLog("resolve symlink=%p lutimes=%p utimes=%p link=%p", o_symlink, o_lutimes, o_utimes, o_link);
    if (o_symlink) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_symlink, (void *)h_symlink, NULL);
    if (o_link) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_link, (void *)h_link, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimes, (void *)h_utimes, NULL);
    if (o_utimensat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimensat, (void *)h_utimensat, NULL);
    if (o_utimensat_extsn && o_utimensat_extsn != o_utimensat)
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_utimensat_extsn, (void *)h_utimensat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkstemp, (void *)h_mkstemp, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkstemps, (void *)h_mkstemps, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_select, (void *)h_select, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chmod, (void *)h_chmod, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fchmod, (void *)h_fchmod, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_rename, (void *)h_rename, NULL);
    if (o_chown) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chown, (void *)h_chown, NULL);
    if (o_lchown) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lchown, (void *)h_lchown, NULL);
    if (o_fchownat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fchownat, (void *)h_fchownat, NULL);
    if (o_fchmodat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_fchmodat, (void *)h_fchmodat, NULL);
    if (o_linkat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_linkat, (void *)h_linkat, NULL);
    if (o_symlinkat) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_symlinkat, (void *)h_symlinkat, NULL);
    if (o_getattrlist) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_getattrlist, (void *)h_getattrlist, NULL);
    if (o_renamex_np) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_renamex_np, (void *)h_renamex_np, NULL);
    if (o_renameatx_np) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_renameatx_np, (void *)h_renameatx_np, NULL);
    if (o_copyfile) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_copyfile, (void *)h_copyfile, NULL);
    if (o_clonefile) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_clonefile, (void *)h_clonefile, NULL);
    if (o_getxattr) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_getxattr, (void *)h_getxattr, NULL);
    if (o_setxattr) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_setxattr, (void *)h_setxattr, NULL);
    if (o_listxattr) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_listxattr, (void *)h_listxattr, NULL);
    if (o_removexattr) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_removexattr, (void *)h_removexattr, NULL);
    if (o_chflags) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_chflags, (void *)h_chflags, NULL);
    if (o_lchflags) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_lchflags, (void *)h_lchflags, NULL);
    if (o_mkfifo) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mkfifo, (void *)h_mkfifo, NULL);
    if (o_mknod) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_mknod, (void *)h_mknod, NULL);
    if (o_truncate) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)o_truncate, (void *)h_truncate, NULL);
    if (!g_kgfslog_path[0]) {
        const char* hostHome = getenv("HOME");
        if (hostHome) snprintf(g_kgfslog_path, sizeof(g_kgfslog_path),
                               "%s/tmp/kagura-fs.log", hostHome);
        KGFSLog("hooks installed (symlink/lutimes tracing on)");
    }
    CLOG("[fs] C rebinds installed (stat=%p access=%p fopen=%p open=%p opendir=%p fstatat=%p faccessat=%p statfs=%p)",
         o_stat, o_access, o_fopen, o_open, o_opendir, o_fstatat, o_faccessat, o_statfs);
    {
        litehook_rebind_stats_t st = {0};
        litehook_get_rebind_stats(&st);
        CLOG("[fs] rebind stats attempts=%llu misses=%llu registered=%llu addImage=%llu applied=%llu sectionMatches=%llu writes=%llu unprotectFailures=%llu",
             st.attempts, st.sourceHeaderMisses, st.registered, st.addImageCallbacks,
             st.rebindApplications, st.sectionMatches, st.writes, st.unprotectFailures);
    }
    // Probe: rebind open/stat per image and report which images actually carry the slot.
    {
        // Full scan: in which (seg,sect) does a pointer to o_stat/o_open actually live?
        uint32_t nimg = _dyld_image_count();
        unsigned long long mStat = 0, mOpen = 0, scanned = 0, mHStat = 0;
        char seen[24][40]; int nSeen = 0;
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            if (!mh) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    {
                        const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                        for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                            if (sec->size < 8 || sec->size > (1u << 24)) continue;
                            uint8_t* data = NULL;
                            unsigned long sz = 0;
                            data = getsectiondata(mh, sg->segname, sec->sectname, &sz);
                            if (!data || sz < 8) continue;
                            scanned += sz;
                            unsigned long long localStat = 0, localOpen = 0, localHStat = 0;
                            for (unsigned long k = 0; k + 8 <= sz; k += 8) {
                                void* v = *(void**)(data + k);
                                if (v == o_stat) { mStat++; localStat++; }
                                else if (v == o_open) { mOpen++; localOpen++; }
                                else if (v == (void*)h_stat) localHStat++;
                            }
                            if (localStat || localOpen || localHStat) {
                                char key[40];
                                snprintf(key, sizeof(key), "%.16s.%.16s", sg->segname, sec->sectname);
                                int found = 0;
                                for (int q = 0; q < nSeen; q++) if (!strcmp(seen[q], key)) { found = 1; break; }
                                if (!found && nSeen < 24) snprintf(seen[nSeen++], 40, "%s", key);
                            }
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        CLOG("[fs] fullscan: images=%u scanned=%lluMB statPts=%llu openPts=%llu hStatPts=%llu", nimg,
             scanned >> 20, mStat, mOpen, mHStat);
        for (int q = 0; q < nSeen; q++) CLOG("[fs]   ptr lives in %s", seen[q]);
    }
    {
        // Which libsystem FS entry points do Foundation/libsqlite3 reference through a GOT slot?
        uint32_t nimg = _dyld_image_count();
        char seen[80][96]; int nSeen = 0;
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            const char* nm = _dyld_get_image_name(i);
            if (!mh || !nm) continue;
            const char* base = strrchr(nm, '/');
            base = base ? base + 1 : nm;
            if (!strstr(base, "Foundation") && !strstr(base, "sqlite") && !strstr(base, "UIKitCore")) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        const char* sn = sec->sectname;
                        if (strncmp(sn, "__got", 5) && strncmp(sn, "__auth_got", 10) &&
                            strncmp(sn, "__la_symbol_ptr", 15) && strncmp(sn, "__nl_symbol_ptr", 15)) continue;
                        unsigned long sz = 0;
                        uint8_t* data = getsectiondata(mh, sg->segname, sec->sectname, &sz);
                        if (!data) continue;
                        for (unsigned long k = 0; k + 8 <= sz; k += 8) {
                            void* v = *(void**)(data + k);
                            if (!v) continue;
                            Dl_info di = {0};
                            if (!dladdr(v, &di) || !di.dli_sname) continue;
                            const char* sym = di.dli_sname;
                            if (!strstr(sym, "open") && !strstr(sym, "stat") && !strstr(sym, "mkdir") &&
                                !strstr(sym, "access") && !strstr(sym, "readlink") && !strstr(sym, "unlink") &&
                                !strstr(sym, "rmdir")) continue;
                            char key[96];
                            snprintf(key, sizeof(key), "%s: %s", base, sym);
                            int dup = 0;
                            for (int q = 0; q < nSeen; q++) if (!strcmp(seen[q], key)) { dup = 1; break; }
                            if (!dup && nSeen < 80) snprintf(seen[nSeen++], 96, "%s", key);
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        CLOG("[fs] fs symbols referenced from Foundation/sqlite/UIKitCore (%d):", nSeen);
        for (int q = 0; q < nSeen; q++) CLOG("[fs]   %s", seen[q]);
    }
    {
        // Raw syscall: bypass every hook and ask the kernel whether /var/jb exists for real.
        errno = 0;
        int rfd = (int)syscall(SYS_open, "/var/jb", O_RDONLY, 0);
        int rerr = errno;
        CLOG("[fs] raw open(/var/jb) = %d errno=%d (%s)", rfd, rerr, strerror(rerr));
        if (rfd >= 0) {
            char p[PATH_MAX];
            if (fcntl(rfd, F_GETPATH, p) == 0) CLOG("[fs] raw /var/jb -> %s", p);
            close(rfd);
        }
        errno = 0;
        int cfd = (int)syscall(SYS_open, "/var/jb/.sbh_raw", O_CREAT | O_WRONLY, 0644);
        CLOG("[fs] raw create /var/jb/.sbh_raw = %d errno=%d (%s)", cfd, errno, strerror(errno));
        if (cfd >= 0) { close(cfd); syscall(SYS_unlink, "/var/jb/.sbh_raw"); }
        errno = 0;
        int ofd = (int)syscall(SYS_open, "/var/mobile/Containers/Data/Application", O_RDONLY, 0);
        CLOG("[fs] raw open(/var/mobile/Containers/Data/Application) = %d errno=%d (%s)", ofd, errno, strerror(errno));
        if (ofd >= 0) close(ofd);
    }
    {
        // Can the sandbox create /var/jb for real? If yes, every unhooked caller (Foundation,
        // libsqlite3, ...) resolves /var/jb paths and the whole mapping problem disappears.
        struct stat st;
        errno = 0;
        int r1 = lstat("/var/jb", &st);
        CLOG("[fs] probe lstat(/var/jb)=%d mode=%o uid=%d gid=%d errno=%d", r1,
             r1 == 0 ? (unsigned)st.st_mode : 0, r1 == 0 ? st.st_uid : -1,
             r1 == 0 ? st.st_gid : -1, errno);
        char rp[PATH_MAX]; errno = 0;
        char* rr = realpath("/var/jb", rp);
        CLOG("[fs] probe realpath(/var/jb)=%s errno=%d", rr ? rp : "(null)", errno);
        errno = 0;
        int fd = open("/var/jb/.sbh_probe", O_CREAT | O_WRONLY, 0644);
        CLOG("[fs] probe create /var/jb/.sbh_probe = %d errno=%d (%s)", fd, errno, strerror(errno));
        if (fd >= 0) { close(fd); unlink("/var/jb/.sbh_probe"); }
        DIR* d = opendir("/var/jb");
        if (d) {
            struct dirent* e; int n = 0;
            while ((e = readdir(d)) != NULL && n < 16) { CLOG("[fs]   /var/jb entry: %s", e->d_name); n++; }
            closedir(d);
        } else CLOG("[fs] probe opendir(/var/jb) failed errno=%d", errno);
        errno = 0;
        int sl = symlink("/var/mobile", "/var/jb/.sbh_probe_link");
        CLOG("[fs] probe symlink in /var/jb = %d errno=%d (%s)", sl, errno, strerror(errno));
        if (sl == 0) unlink("/var/jb/.sbh_probe_link");
    }
    {
        // Dump Foundation's section layout so we can see where its pointers actually live.
        uint32_t nimg = _dyld_image_count();
        for (uint32_t i = 0; i < nimg; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            const char* nm = _dyld_get_image_name(i);
            if (!mh || !nm) continue;
            const char* base = strrchr(nm, '/');
            base = base ? base + 1 : nm;
            if (strcmp(base, "Foundation") && !strstr(base, "sqlite")) continue;
            CLOG("[fs] image %s ncmds=%u", nm, mh->ncmds);
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            int printed = 0;
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        if (printed++ < 40)
                            CLOG("[fs]   %.16s.%.16s size=%llu", sg->segname, sec->sectname,
                                 (unsigned long long)sec->size);
                    }
                }
                lcp += lc->cmdsize;
            }
        }
    }
    {
        // Which actual symbol do Foundation/sqlite call? Count GOT slots per candidate spelling.
        static const char* cands[] = {
            "open", "openat", "open$NOCANCEL", "openat$NOCANCEL", "__open_nocancel",
            "__openat_nocancel", "guarded_open_np", "open_dprotected_np",
            "openat_dprotected_np", "fopen_dprotected_np",
            "mkdir", "mkdirat", "mkdir$NOCANCEL", "mkdirat$NOCANCEL",
            "stat", "stat$INODE64", "lstat", "lstat$INODE64", "fstatat", "fstatat$INODE64",
            "access", "access$NOCANCEL", "faccessat",
            "unlink", "unlink$NOCANCEL", "unlinkat", "rmdir", "rmdir$NOCANCEL",
            "opendir", "opendir$INODE64", "readdir", "readdir$INODE64",
            "fopen", "statfs", "statfs$INODE64", "readlink", "readlinkat",
            "getattrlist", "getattrlistbulk", "openat$NOCANCEL", "realpath"
        };
        enum { NC = (int)(sizeof(cands) / sizeof(cands[0])) };
        void* addrs[NC] = {0};
        unsigned long long counts[NC] = {0};
        for (int i = 0; i < NC; i++) addrs[i] = dlsym(RTLD_DEFAULT, cands[i]);
        uint32_t nimg2 = _dyld_image_count();
        for (uint32_t i = 0; i < nimg2; i++) {
            const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
            if (!mh) continue;
            const uint8_t* lcp = (const uint8_t*)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                const struct load_command* lc = (const struct load_command*)lcp;
                if (lc->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* sg = (const struct segment_command_64*)lc;
                    const struct section_64* sec = (const struct section_64*)((const uint8_t*)sg + sizeof(struct segment_command_64));
                    for (uint32_t s = 0; s < sg->nsects; s++, sec++) {
                        const char* sn = sec->sectname;
                        if (strncmp(sn, "__got", 5) && strncmp(sn, "__auth_got", 10) &&
                            strncmp(sn, "__la_symbol_ptr", 15) && strncmp(sn, "__nl_symbol_ptr", 15)) continue;
                        unsigned long szs = 0;
                        uint8_t* data = getsectiondata(mh, sg->segname, sec->sectname, &szs);
                        if (!data) continue;
                        for (unsigned long k = 0; k + 8 <= szs; k += 8) {
                            void* v = *(void**)(data + k);
                            if (!v) continue;
                            for (int ci = 0; ci < NC; ci++) if (addrs[ci] && v == addrs[ci]) counts[ci]++;
                        }
                    }
                }
                lcp += lc->cmdsize;
            }
        }
        for (int i = 0; i < NC; i++)
            CLOG("[fs] sym %-24s = %p got=%llu", cands[i], addrs[i], counts[i]);
    }
    {
        void* probes[2] = { (void*)o_open, (void*)o_stat };
        void* repls[2]  = { (void*)h_open, (void*)h_stat };
        const char* names[2] = { "open", "stat" };
        for (int pi = 0; pi < 2; pi++) {
            if (!probes[pi]) continue;
            int hit = 0;
            for (uint32_t i = 0; i < _dyld_image_count(); i++) {
                const struct mach_header* mh = _dyld_get_image_header(i);
                if (!mh) continue;
                litehook_rebind_stats_t before = {0}, after = {0};
                litehook_get_rebind_stats(&before);
                litehook_rebind_symbol((const mach_header_u*)mh, probes[pi], repls[pi], NULL);
                litehook_get_rebind_stats(&after);
                if (after.writes > before.writes) {
                    const char* nm = _dyld_get_image_name(i);
                    const char* base = nm ? strrchr(nm, '/') : NULL;
                    if (hit < 12) CLOG("[fs] probe %s MATCH %s (+%llu)", names[pi], base ? base + 1 : (nm ?: "?"), after.writes - before.writes);
                    hit++;
                }
            }
            CLOG("[fs] probe %s matched %d images", names[pi], hit);
        }
    }
}

// Re-runs the C-API rebinds AFTER the guest tool dylib (KGTools) has been
// dlopen'ed. litehook only patches the bindings of images that were loaded when
// the rebind ran: SJHTools lazy-binds stat/fopen/open/mkdir/... on first use and
// so would bypass this mapping for every guest that lives in that dylib (dpkg
// failed exactly like that: fopen("/var/jb/...") went to the real libc).
// Called with g_bindfs_prefixes already initialized by the startup rebind.
void KGBindfsRebindCGuests(void) {
    static int applied = 0;
    if (applied) return;
    applied = 1;
    if (!g_bindfs_n && (KGRGetenv("KAGURA_BINDFS") ?: KGRGetenv("KAGURA_FAKEFS")) && getenv("HOME"))
        sbh_bindfs_init();   // env was set but the constructor saw nothing
    else
        sbh_bindfs_rebind_c();
}

// Re-apply the registered global rebinds to every image currently loaded. The exec bridge
// calls this right after a late dlopen (libBusyBox.dylib) so the busybox GOT entries for
// open/stat/opendir/... are redirected too; relying on the dyld add-image callback alone
// missed that image on iOS 27.
void KGBindfsRebindCNow(void) {
    if (!g_bindfs_n) return;
    sbh_bindfs_rebind_c();
}

// litehook's GLOBAL pass does not reach every late dlopen'd tool image on this
// OS. Patch one image explicitly (used for the dpkg/apt guest copies). Without
// this, open/stat happened to work through the add-image callback while the
// less common entries (symlink, lutimes) stayed bound to libc and packages with
// symlinks failed to unpack.
static void* sbh_real_symbol(const char* lib, const char* sym);

void KGBindfsRebindImageNow(void *header) {
    if (!header || !g_bindfs_n) return;
    const mach_header_u *mh = (const mach_header_u *)header;
    struct { void *from, *to; } pairs[] = {
        { (void *)o_open, (void *)h_open }, { (void *)o_openat, (void *)h_openat },
        { (void *)o_stat, (void *)h_stat }, { (void *)o_lstat, (void *)h_lstat },
        { (void *)o_access, (void *)h_access }, { (void *)o_fopen, (void *)h_fopen },
        { (void *)o_mkdir, (void *)h_mkdir }, { (void *)o_mkdirat, (void *)h_mkdirat },
        { (void *)o_unlink, (void *)h_unlink }, { (void *)o_rename, (void *)h_rename },
        { (void *)o_chmod, (void *)h_chmod }, { (void *)o_readlink, (void *)h_readlink },
        { (void *)o_symlink, (void *)h_symlink }, { (void *)o_link, (void *)h_link },
        { (void *)o_lutimes, (void *)h_lutimes }, { (void *)o_utimes, (void *)h_utimes },
        { (void *)o_utimensat, (void *)h_utimensat },
        { (void *)o_chown, (void *)h_chown }, { (void *)o_lchown, (void *)h_lchown },
        { (void *)o_fchownat, (void *)h_fchownat }, { (void *)o_fchmodat, (void *)h_fchmodat },
        { (void *)o_linkat, (void *)h_linkat }, { (void *)o_symlinkat, (void *)h_symlinkat },
        { (void *)o_getattrlist, (void *)h_getattrlist },
        { (void *)o_renamex_np, (void *)h_renamex_np }, { (void *)o_renameatx_np, (void *)h_renameatx_np },
        { (void *)o_copyfile, (void *)h_copyfile }, { (void *)o_clonefile, (void *)h_clonefile },
        { (void *)o_chflags, (void *)h_chflags }, { (void *)o_lchflags, (void *)h_lchflags },
        { (void *)o_mkfifo, (void *)h_mkfifo }, { (void *)o_mknod, (void *)h_mknod },
        { (void *)o_truncate, (void *)h_truncate },
    };
    // libSystem.B re-exports these from libsystem_kernel; the guest image may
    // bind the kernel implementation directly, which is a different address.
    // Patch that spelling too or the call never reaches the hook.
    struct { const char *name; void *to; } kernelPairs[] = {
        { "symlink", (void *)h_symlink }, { "link", (void *)h_link },
        { "lutimes", (void *)h_lutimes }, { "utimes", (void *)h_utimes },
        { "utimensat", (void *)h_utimensat },
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        if (!pairs[i].from || !pairs[i].to || pairs[i].from == pairs[i].to) continue;
        litehook_rebind_symbol(mh, pairs[i].from, pairs[i].to, NULL);
    }
    for (size_t i = 0; i < sizeof(kernelPairs) / sizeof(kernelPairs[0]); i++) {
        void *from = sbh_real_symbol("libsystem_kernel.dylib", kernelPairs[i].name);
        if (!from || from == kernelPairs[i].to) continue;
        litehook_rebind_symbol(mh, from, kernelPairs[i].to, NULL);
    }
    KGFSLog("image rebind applied to %p", header);
}

// ============ resolve the ORIGINAL address of a symbol (interpose gives no other way) =========
// Parses the dyld export trie of the image that defines the symbol. Works for shared-cache images.
static uint64_t sbh_rd_uleb(const uint8_t** pp) {
    uint64_t r = 0; int sh = 0; const uint8_t* p = *pp;
    while (1) { uint8_t b = *p++; r |= (uint64_t)(b & 0x7f) << sh; if (!(b & 0x80)) break; sh += 7; }
    *pp = p; return r;
}
static int sbh_trie_lookup(const uint8_t* start, const char* sym, uint64_t* out) {
    const uint8_t* p = start;
    const uint8_t* children = p + 1 + *p;      // terminal-size uleb (usually 1 byte) + terminal
    (void)children;
    const uint8_t* cur = start;
    const char* s = sym;
    while (1) {
        uint8_t term = *cur++;
        const uint8_t* ch = cur + term;
        if (!*s) {
            const uint8_t* t = cur;
            uint64_t flags = sbh_rd_uleb(&t);
            if (flags & 0x08) return 0;         // REEXPORT -> unsupported
            if (flags & 0x10) return 0;         // STUB_AND_RESOLVER
            *out = sbh_rd_uleb(&t);
            return 1;
        }
        int found = 0;
        while (*ch) {
            if (*ch == (uint8_t)*s) {
                ch++;                            // past the matching char
                while (*ch) ch++;                // rest of the edge label
                ch++;                            // NUL
                uint64_t off = sbh_rd_uleb(&ch);
                cur = start + off;
                found = 1;
                break;
            }
            while (*ch) ch++;                    // skip this edge label
            ch++;                                // NUL
            (void)sbh_rd_uleb(&ch);              // skip its child offset
        }
        if (!found) return 0;
        s++;
    }
}
static void* sbh_real_symbol(const char* lib, const char* sym) {
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char* nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, lib)) continue;
        const struct mach_header_64* mh = (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!mh) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t textva = 0, textfoff = 0, trie_off = 0, trie_size = 0, info_off = 0, info_size = 0;
        const uint8_t* p = (const uint8_t*)(mh + 1);
        for (uint32_t k = 0; k < mh->ncmds; k++) {
            const struct load_command* lc = (const struct load_command*)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* sc = (const struct segment_command_64*)lc;
                if (!strcmp(sc->segname, "__TEXT")) { textva = sc->vmaddr; textfoff = sc->fileoff; }
            } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
                const struct linkedit_data_command* ld = (const struct linkedit_data_command*)lc;
                trie_off = ld->dataoff; trie_size = ld->datasize;
            } else if (lc->cmd == LC_DYLD_INFO_ONLY) {
                const struct dyld_info_command* di = (const struct dyld_info_command*)lc;
                info_off = di->export_off; info_size = di->export_size;
            }
            p += lc->cmdsize;
        }
        if (!trie_size) { trie_off = info_off; trie_size = info_size; }
        if (!textva || !trie_size) continue;
        // in the dyld shared cache, LC_* file offsets are relative to the CACHE file start, while mh
        // sits at __TEXT.fileoff inside it. Convert.
        const uint8_t* trie = (const uint8_t*)mh + (trie_off - textfoff);
        uint64_t unslid = 0;
        if (sbh_trie_lookup(trie, sym, &unslid)) {
            void* addr = (void*)(uintptr_t)(unslid + slide);
            CLOG("[res] %s!%s = %p (unslid %#llx slide %#llx)", lib, sym, addr,
                 (unsigned long long)unslid, (unsigned long long)slide);
            return addr;
        }
        CLOG("[res] %s is loaded but %s not in its export trie", lib, sym);
    }
    return NULL;
}

static void* sbh_sym(const char* n) {
    static void* hk = NULL, *hc = NULL;
    if (!hk) hk = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOW|RTLD_LOCAL);
    if (!hc) hc = dlopen("/usr/lib/system/libsystem_c.dylib", RTLD_NOW|RTLD_LOCAL);
    // NOTE: dlsym returns our own interposer here (that is what caused the recursion), so use the
    // export-trie resolver to get the real implementation.
    // dlsym (even with RTLD_FIRST) returns OUR interposer -- the only way to the original is to
    // parse the defining image's export trie ourselves.
    static struct { const char* path; void* h; } libs_unused[] = {
        {"/usr/lib/system/libsystem_kernel.dylib", NULL},
        {"/usr/lib/system/libsystem_c.dylib", NULL},
        {"/usr/lib/libSystem.B.dylib", NULL},
        {NULL, NULL},
    };
    (void)libs_unused;
    const char* libs[] = {"libsystem_kernel.dylib","libsystem_c.dylib","libsystem_platform.dylib",NULL};
    void* p = NULL;
    for (int i = 0; libs[i] && !p; i++) {
        p = sbh_real_symbol(libs[i], n);
        if (!p) { char b[128]; snprintf(b, sizeof(b), "%s$INODE64", n); p = sbh_real_symbol(libs[i], b); }
    }
    CLOG("[fs] real %s = %p", n, p);
    return p;
}

// Exposed to the guest side (LCGuestUI.m) so it can resolve real implementations too.
void *KGSym(const char *name) { return sbh_sym(name); }

void sbh_bindfs_init(void) __attribute__((constructor));
void sbh_bindfs_init(void) {
    const char* pre = KGRGetenv("KAGURA_BINDFS") ?: KGRGetenv("KAGURA_FAKEFS");
    const char* home = getenv("HOME");
    if (pre && *pre && home) {
        snprintf(g_bindfs_root, sizeof(g_bindfs_root), "%s/Documents/bindfs", home);
        g_bindfs_n = 0;
        char tmp[512]; snprintf(tmp, sizeof(tmp), "%s", pre);
        for (char* t = strtok(tmp, ","); t && g_bindfs_n < 16; t = strtok(NULL, ","))
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "%s", t);
        int hasApplicationsPrefix = 0, hasJB = 0;
        for (int i = 0; i < g_bindfs_n; i++) {
            if (!strcmp(g_bindfs_prefixes[i], "/Applications")) hasApplicationsPrefix = 1;
            if (!strcmp(g_bindfs_prefixes[i], "/var/jb")) hasJB = 1;
        }
        if (!hasApplicationsPrefix && g_bindfs_n < 16)
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "/Applications");
        // The Procursus bootstrap always lives in the bindfs (deployed by hand); map it regardless of
        // how the host was launched so Sileo's rootless detection sees it.
        if (!hasJB && g_bindfs_n < 16)
            snprintf(g_bindfs_prefixes[g_bindfs_n++], 256, "/var/jb");
    }
    if (g_bindfs_root[0]) {
        for (int i = 0; i < 2; i++) {
            const char *sub = i == 0 ? "var/mobile/Documents" : "var/mobile/Library";
            char dir[768];
            snprintf(dir, sizeof(dir), "%s/%s", g_bindfs_root, sub);
            [[NSFileManager defaultManager] createDirectoryAtPath:@(dir)
                                      withIntermediateDirectories:YES attributes:nil error:nil];
        }
    }
    r_openat      = sbh_real_fn("openat");
    r_faccessat   = sbh_real_fn("faccessat");
    r_fstatat     = sbh_real_fn("fstatat");
    r_statfs      = sbh_real_fn("statfs");
    r_readlinkat  = sbh_real_fn("readlinkat");
    r_opendir     = sbh_real_fn("opendir");
    r_mkdir       = sbh_real_fn("mkdir");
    r_unlinkat    = sbh_real_fn("unlinkat");
    r_renameat    = sbh_real_fn("renameat");
    CLOG("[fs] bindfs root=%s prefixes=%d", g_bindfs_root, g_bindfs_n);
    for (int i = 0; i < g_bindfs_n; i++) CLOG("[fs]   prefix %s", g_bindfs_prefixes[i]);
    sbh_bindfs_rebind_c();
}


void sbh_bindfs_selftest(void) {
    const char* p = "/var/mobile/Library/SpringBoard/IconState.plist";
    struct stat st;
    int r = sbh_fs_fstatat(AT_FDCWD, p, &st, 0);
    CLOG("[fs-test] fstatat(%s) = %d size=%lld", p, r, r==0 ? (long long)st.st_size : -1LL);
    NSError* e = nil; NSArray* ls = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var/mobile/Library/SpringBoard" error:&e];
    CLOG("[fs-test] NSFileManager contentsOfDirectory => %lu (err=%s)", (unsigned long)ls.count, e?e.localizedDescription.UTF8String:"-");
    BOOL ex = [[NSFileManager defaultManager] fileExistsAtPath:@"/var/mobile/Library/SpringBoard/IconState.plist"];
    CLOG("[fs-test] fileExistsAtPath => %d", (int)ex);
    DIR* d = sbh_fs_opendir("/var/mobile/Library/SpringBoard");
    CLOG("[fs-test] opendir => %p", d);
    if (d) { struct dirent* e; int n=0; while ((e = readdir(d)) && n < 8) { CLOG("[fs-test]   %s", e->d_name); n++; } closedir(d); }
}
