//
//  KGAppexBindfs.m
//  KAGURA
//
//  The guest in LiveProcess.appex is a separate process; the host's bindfs hooks do not
//  exist there. Sileo therefore saw no /var/jb (or apt lists/dpkg status) and displayed
//  “package unavailable” for every package. This file installs the same path namespace
//  in the extension, using the host's bindfs tree via a security-scoped bookmark.
//
//  This is intentionally independent from the host's main.m bindfs so the stable host
//  behaviour cannot regress. It maps:
//    /var/jb/...        -> <host bindfs>/var/jb/...
//    /Applications/...  -> <host bindfs>/Applications/...
//    /var[/private]/mobile/... -> the extension's simulated data container
//
#import "KGAppexBindfs.h"
#import "../Sources/Runtime/KGSharedPreferencesPath.h"
#import "../Sources/Runtime/KGSharedPreferenceDomains.h"

#import <dirent.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <objc/runtime.h>
#import <stdarg.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/statvfs.h>
#import <unistd.h>

#include "../Sources/litehook/src/litehook.h"

extern void KGGuestLogf(const char *format, ...) NS_FORMAT_FUNCTION(1, 2);

static char g_root[PATH_MAX];
static char g_home[PATH_MAX];
static char g_data_root[PATH_MAX];
static char g_host_home[PATH_MAX];
static const char *ab_overlay(const char *path, char *buf, size_t n, int wantDir);
static const char *ab_write_overlay(const char *path, char *buf, size_t n);
static int  g_ready = 0;

static void ab_install_libc_hooks(void);

static void ABLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    KGGuestLogf("appex-bindfs: %s", message.UTF8String);
}

static inline int ab_prefix(const char *path, const char *prefix) {
    size_t len = strlen(prefix);
    return len && strncmp(path, prefix, len) == 0 && (path[len] == '/' || path[len] == 0);
}

static int (*g_real_stat)(const char *, struct stat *);
static int (*g_real_lstat)(const char *, struct stat *);

static int ab_exists(const char *path) {
    struct stat st;
    if (g_real_lstat) return g_real_lstat(path, &st) == 0;
    if (g_real_stat) return g_real_stat(path, &st) == 0;
    return access(path, F_OK) == 0;
}

// ---- path mapping ---------------------------------------------------------------------------

// Collapse /var/jb/var/mobile... and /private/var/mobile... to /var/mobile... so
// comparisons against a container path work whatever prefix the caller used.
static const char *ab_normalize_mobile(const char *path) {
    const char *p = path;
    if (ab_prefix(p, "/var/jb")) p += 7;
    if (ab_prefix(p, "/private")) p += 8;
    return p;
}

// Sileo computes paths relative to its (simulated) HOME. In this process HOME is an
// extension container, while the guest expects a /var/mobile/... or /var/jb/var/mobile/...
// data path. Collapse both forms into <home>/Documents/Data/Application/<uuid>.
static const char *ab_data_map(const char *path, char *buf, size_t n) {
    if (!g_data_root[0] || !path) return NULL;
    // Never remap paths that already point into the host bindfs tree: apt's physical
    // APT_CONFIG uses these, and treating them as simulated data paths would send the
    // read into the extension container (where the tree does not exist).
    if (strstr(path, "/Documents/bindfs/") || strstr(path, "/Documents/aptpayload/"))
        return NULL;
    // The host's Settings directory holds the wallpaper the guest previews. Keep
    // reads of that one directory on the real path so a stale copy left in the
    // simulated container cannot shadow it. Guest data containers and app groups
    // must still map into the simulated container: they are writable there.
    if (g_host_home[0]) {
        const char *homePath = ab_normalize_mobile(g_host_home);
        const char *target = ab_normalize_mobile(path);
        size_t homeLength = strlen(homePath);
        if (homeLength && strncmp(target, homePath, homeLength) == 0 &&
            (target[homeLength] == '/' || target[homeLength] == '\0') &&
            strncmp(target + homeLength, "/Documents/Library/KAGURA/Settings/",
                    strlen("/Documents/Library/KAGURA/Settings/")) == 0)
            return NULL;
    }
    // A file manager opening /var directly (open + getdirentries, not opendir)
    // must see the bindfs tree: <root>/var holds jb and mobile. Only these exact
    // roots are redirected; deeper paths keep their existing mapping.
    for (int i = 0; i < 2; i++) {
        const char *root = i == 0 ? "/var" : "/private/var";
        size_t len = strlen(root);
        if (strncmp(path, root, len) == 0 &&
            (path[len] == '\0' || (path[len] == '/' && path[len + 1] == '\0'))) {
            snprintf(buf, n, "%s/var", g_root);
            if (ab_exists(buf)) return buf;
        }
    }
    const char *p = path;
    if (ab_prefix(p, "/var/jb")) p += 7;          // "/var/jb/var/mobile..."
    if (ab_prefix(p, "/private")) p += 8;         // "/private/var/mobile..."
    if (!ab_prefix(p, "/var/mobile")) return NULL;

    const char *app = strstr(p, "/Containers/Data/Application/");
    if (app) {
        const char *uuid = app + strlen("/Containers/Data/Application/");
        const char *slash = strchr(uuid, '/');
        snprintf(buf, n, "%s%s", g_data_root, slash ? slash : "");
        return buf;
    }
    const char *appGroup = strstr(p, "/Containers/Shared/AppGroup/");
    if (appGroup) {
        const char *uuid = appGroup + strlen("/Containers/Shared/AppGroup/");
        const char *slash = strchr(uuid, '/');
        snprintf(buf, n, "%s%s", g_data_root, slash ? slash : "");
        return buf;
    }
    return NULL;
}

static const char *ab_map(const char *path, char *buf, size_t n, int force) {
    if (!g_ready || !path || !path[0]) return path;
    // Packages (and dpkg) address the user tree relative to the working
    // directory as "./var/mobile/...". Resolve that form to the absolute path
    // the rest of the mapper understands; otherwise it lands on the device's
    // real /var/mobile and fails with EPERM.
    char normalized[PATH_MAX];
    if (path[0] == '.' && path[1] == '/') {
        const char *rest = path + 2;
        if (!strncasecmp(rest, "var/documents", 13)) {
            // Some packages address the mobile home as ./var/documents/<id>.
            snprintf(normalized, sizeof(normalized), "/var/mobile/Documents%s", rest + 13);
            path = normalized;
        } else if (!strncmp(rest, "var/", 4)) {
            snprintf(normalized, sizeof(normalized), "/%s", rest);
            path = normalized;
        }
    }
    if (!strncasecmp(path, "/var/documents", 14)) {
        snprintf(normalized, sizeof(normalized), "/var/mobile/Documents%s", path + 14);
        path = normalized;
    }
    const char *preferences = KGMapSharedPreferencesPath(path, g_root, buf, n);
    if (preferences) return preferences;
    BOOL statusPath = strstr(path, "status") != NULL;
    if (statusPath) ABLog(@"c status read %@", @(path));

    const char *data = ab_data_map(path, buf, n);
    if (data && (force || ab_exists(data))) return data;

    // Sileo rewrites sileolists aggressively and can leave it empty while it
    // rebuilds the package tab. Reads of that directory always come from the
    // complete apt lists; writes keep their own directory.
    if (!force) {
        const char *rest = NULL;
        if (ab_prefix(path, "/var/jb/var/lib/apt/sileolists"))
            rest = path + strlen("/var/jb/var/lib/apt/sileolists");
        else if (ab_prefix(path, "/var/lib/apt/sileolists"))
            rest = path + strlen("/var/lib/apt/sileolists");
        if (rest) {
            snprintf(buf, n, "%s/var/jb/var/lib/apt/lists%s", g_root, rest);
            if (ab_exists(buf)) return buf;
        }
    }

    // The guest's "mobile user" tree (/var/mobile/Documents, /var/mobile/Library)
    // lives in this extension's container. Packages that write there otherwise
    // hit the real /var/mobile and are refused by the sandbox.
    if (ab_prefix(path, "/var/mobile/Documents") || ab_prefix(path, "/var/mobile/Library")) {
        // Share these with the host: tweaks running in the host process read their
        // data (e.g. BatteryBuddy's images) from /var/mobile/Documents. The
        // bindfs tree is the one place both processes can write.
        snprintf(buf, n, "%s%s", g_root, path);
        if (force || ab_exists(buf)) {
            ABLog(@"map mobile %@ -> %@", @(path), @(buf));
            return buf;
        }
    }

    if (ab_prefix(path, "/var/jb")) {
        snprintf(buf, n, "%s%s", g_root, path);   // <root>/var/jb/...
        if (force || ab_exists(buf)) {
            if (strstr(path, "/var/lib/apt") || strstr(path, "/var/lib/dpkg")) {
                static int nlog = 0;
                if (nlog++ < 80) ABLog(@"map %@ -> %@", @(path), @(buf));
            }
            return buf;
        }
        return path;
    }
    if (ab_prefix(path, "/Applications")) {
        snprintf(buf, n, "%s%s", g_root, path);   // <root>/Applications/...
        if (force || ab_exists(buf)) return buf;
        return path;
    }

    // Sileo may run its apt/dpkg layer in the rootful layout even though the host
    // exposes /var/jb: its install operations then move indexes to /var/lib/apt and
    // read /etc/apt. Bridge those roots into the same bootstrap tree.
    {
        const char *p = path;
        if (ab_prefix(p, "/private/var/")) p += 8;
        else if (ab_prefix(p, "/private/etc/")) p += 8;
        static const char *kRootful[] = {
            "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/share",
            "/bin", "/sbin", "/etc", "/Library",
            "/var/lib", "/var/cache", "/var/log", "/var/db", NULL
        };
        for (int i = 0; kRootful[i]; i++) {
            if (!ab_prefix(p, kRootful[i])) continue;
            snprintf(buf, n, "%s/var/jb%s", g_root, p);
            if (force || ab_exists(buf)) return buf;
            return path;
        }
    }
    return path;
}

static void ab_reset_sileo_data_once(void) {
    if (!g_data_root[0] || !g_home[0]) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *marker = [@(g_home) stringByAppendingPathComponent:@".kagura-sileo-data-reset-v1"];
    if ([fm fileExistsAtPath:marker]) return;
    [fm removeItemAtPath:@(g_data_root) error:nil];
    [fm createDirectoryAtPath:[@(g_data_root) stringByAppendingPathComponent:@"Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtPath:[@(g_data_root) stringByAppendingPathComponent:@"Documents"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [@"" writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:nil];
    ABLog(@"reset Sileo data container once (fresh index)");
}

static void ab_rebuild_sileo_db_once(void) {    if (!g_data_root[0]) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *data = @(g_data_root);
    NSString *marker = [data stringByAppendingPathComponent:@".kagura-sileo-rebuild-v3"];
    if ([fm fileExistsAtPath:marker]) return;
    NSString *main = [data stringByAppendingPathComponent:@"Library/Sileo/Database/sileo.sqlite3"];
    [fm removeItemAtPath:main error:nil];
    [@"" writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:nil];
    ABLog(@"removed Sileo main DB once for schema rebuild");
}

static void ab_prepare_apt_views(void) {    if (!g_root[0]) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *jb = [@(g_root) stringByAppendingPathComponent:@"var/jb"];
    if (![fm fileExistsAtPath:jb]) return;

    // Sileo mixes rootless (/var/jb/...) and rootful (/var/lib/apt) spellings.
    // With a physical APT_CONFIG root of <bindfs>/var/jb, an absolute option such
    // as /var/jb/etc/apt/preferences.d becomes <bindfs>/var/jb/var/jb/...; make
    // that spelling resolve to the same tree.
    NSString *doubleJb = [jb stringByAppendingPathComponent:@"var/jb"];
    NSString *oldTarget = [fm destinationOfSymbolicLinkAtPath:doubleJb error:nil];
    if ((oldTarget && ![oldTarget isEqualToString:jb]) ||
        (!oldTarget && [fm fileExistsAtPath:doubleJb])) {
        [fm removeItemAtPath:doubleJb error:nil];
        oldTarget = nil;
    }
    if (!oldTarget) {
        if (symlink(jb.fileSystemRepresentation, doubleJb.fileSystemRepresentation) == 0)
            ABLog(@"apt: linked %@ -> %@", doubleJb, jb);
    }

    // Sileo writes its own repository indexes into Dir::State::lists=/var/lib/apt/
    // sileolists. That must be a REAL directory it can rewrite; a symlink to the
    // apt lists prevents a successful source refresh (red repository badge and an
    // empty package tab). Seed it from the full apt lists so the first render has
    // Release/Packages metadata, then let Sileo replace the files.
    NSString *lists = [jb stringByAppendingPathComponent:@"var/lib/apt/lists"];
    NSString *sileo = [jb stringByAppendingPathComponent:@"var/lib/apt/sileolists"];
    [fm createDirectoryAtPath:lists withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *oldLink = [fm destinationOfSymbolicLinkAtPath:sileo error:nil];
    if (oldLink) {
        [fm removeItemAtPath:sileo error:nil];
        oldLink = nil;
    }
    [fm createDirectoryAtPath:sileo withIntermediateDirectories:YES attributes:nil error:nil];
    for (NSString *name in [fm contentsOfDirectoryAtPath:lists error:nil]) {
        if ([name isEqualToString:@"partial"]) continue;
        NSString *src = [lists stringByAppendingPathComponent:name];
        NSString *dst = [sileo stringByAppendingPathComponent:name];
        NSDictionary *srcAttrs = [fm attributesOfItemAtPath:src error:nil];
        NSDictionary *dstAttrs = [fm attributesOfItemAtPath:dst error:nil];
        if (!srcAttrs || ![srcAttrs[NSFileType] isEqual:NSFileTypeRegular]) continue;
        if (dstAttrs && [dstAttrs[NSFileType] isEqual:NSFileTypeRegular] &&
            [dstAttrs[NSFileSize] isEqual:srcAttrs[NSFileSize]]) continue;
        [fm removeItemAtPath:dst error:nil];
        [fm copyItemAtPath:src toPath:dst error:nil];
    }
    NSError *viewError = nil;
    NSArray *view = [fm contentsOfDirectoryAtPath:sileo error:&viewError];
    ABLog(@"apt: sileolists dir view=%lu err=%@", (unsigned long)view.count,
          viewError.localizedDescription ?: @"-");

    // KAGURA used to add kagura-havoc.sources even when Sileo already has
    // sileo.sources for the same URI. apt reports duplicate Packages targets and
    // Sileo cannot associate the package index with a named repository.
    NSString *sourcesDir = [jb stringByAppendingPathComponent:@"etc/apt/sources.list.d"];
    NSString *sileoSource = [sourcesDir stringByAppendingPathComponent:@"sileo.sources"];
    NSString *kaguraHavoc = [sourcesDir stringByAppendingPathComponent:@"kagura-havoc.sources"];
    if ([fm fileExistsAtPath:sileoSource] && [fm fileExistsAtPath:kaguraHavoc]) {
        NSString *a = [NSString stringWithContentsOfFile:kaguraHavoc encoding:NSUTF8StringEncoding error:nil];
        if ([a containsString:@"havoc.app"]) {
            [fm removeItemAtPath:kaguraHavoc error:nil];
            ABLog(@"apt: removed duplicate kagura-havoc.sources");
        }
    }
}

const char *KGAppexBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate) {
    return ab_map(path, buf, n, forceCreate);
}

const char *KGAppexBindfsRoot(void) {
    return g_root;
}

// Re-apply the libc rebinds to every image currently loaded. KGExecBridge and the apt
// payload dlopen after startup; without this their GOT slots for open/stat/fopen still
// point at libsystem and /var/jb paths bypass the namespace.
void KGAppexBindfsRebind(void) {
    if (!g_ready) return;
    ab_install_libc_hooks();
}

// ---- libc hooks -----------------------------------------------------------------------------

static int (*o_stat)(const char *, struct stat *);
static int (*o_lstat)(const char *, struct stat *);
static int (*o_access)(const char *, int);
static int (*o_faccessat)(int, const char *, int, int);
static int (*o_fstatat)(int, const char *, struct stat *, int);
static FILE *(*o_fopen)(const char *, const char *);
static int (*o_open)(const char *, int, ...);
static int (*o_creat)(const char *, mode_t);
static int (*o_openat)(int, const char *, int, ...);
static int (*o_unlink)(const char *);
static int (*o_unlinkat)(int, const char *, int);
static int (*o_mkdir)(const char *, mode_t);
static int (*o_mkdirat)(int, const char *, mode_t);
static int (*o_rmdir)(const char *);
static DIR *(*o_opendir)(const char *);
static ssize_t (*o_readlink)(const char *, char *, size_t);
static ssize_t (*o_readlinkat)(int, const char *, char *, size_t);
static int (*o_rename)(const char *, const char *);
static int (*o_renameat)(int, const char *, int, const char *);
static int (*o_chdir)(const char *);
static char *(*o_getcwd)(char *, size_t);
static char *(*o_realpath)(const char *, char *);
static int (*o_statfs)(const char *, struct statfs *);
static int (*o_statvfs)(const char *, struct statvfs *);
static int (*o_chmod)(const char *, mode_t);
static int (*o_utimes)(const char *, const struct timeval[2]);
static int (*o_lutimes)(const char *, const struct timeval[2]);
static int (*o_utimensat)(int, const char *, const struct timespec[2], int);

static void ab_ensure_parent(const char *path) {
    if (!path || !o_mkdir) return;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        o_mkdir(tmp, 0777);
        *p = '/';
    }
    o_mkdir(tmp, 0777);
}

// Overlay fallback: when the real path is unreadable (e.g. /var under the app
// sandbox), expose what the bindfs tree contains: <root>/var has jb, so a guest
// file manager can list / and /var and reach /var/jb.
static const char *ab_overlay(const char *path, char *buf, size_t n, int wantDir) {
    if (!g_root[0] || !path || path[0] != '/') return NULL;
    if (strcmp(path, "/var") && strcmp(path, "/private/var") &&
        strncmp(path, "/var/", 5) && strncmp(path, "/private/var/", 13)) return NULL;

    char normalized[PATH_MAX];
    const char *p = path;
    if (!strncmp(path, "/private/var", 12)) {
        snprintf(normalized, sizeof(normalized), "%s", path + 8);
        p = normalized;
    }
    snprintf(buf, n, "%s%s", g_root, p);
    struct stat st;
    int rc = o_lstat ? o_lstat(buf, &st) : -1;
    if (rc != 0) return NULL;
    if (wantDir && !S_ISDIR(st.st_mode)) return NULL;
    return buf;
}

// Write overlay: any absolute path can be saved into the bindfs tree. The real
// file outside the sandbox is never opened for writing, so nothing outside is
// overwritten; reads prefer the bindfs copy (see the /var overlay in ab_map).
static const char *ab_write_overlay(const char *path, char *buf, size_t n) {
    if (!g_root[0] || !path || path[0] != '/') return NULL;
    const char *p = path;
    char stripped[PATH_MAX];
    if (!strncmp(path, "/private/", 9)) {
        snprintf(stripped, sizeof(stripped), "%s", path + 8);
        p = stripped;
    }
    snprintf(buf, n, "%s%s", g_root, p);
    return buf;
}

static int ab_is_write(int flags) {
    return (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0;
}

static int ab_try_overlay_write(const char *path, int flags, mode_t mode) {
    char alt[PATH_MAX];
    const char *overlay = ab_write_overlay(path, alt, sizeof(alt));
    if (!overlay) return -1;
    ab_ensure_parent(overlay);
    return o_open ? o_open(overlay, flags, mode) : -1;
}

static int h_stat(const char *path, struct stat *st) {
    if (!o_stat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    int rc = o_stat(ab_map(path, buf, sizeof(buf), 0), st);
    if (rc != 0) {
        char alt[PATH_MAX];
        const char *overlay = ab_overlay(path, alt, sizeof(alt), 0);
        if (overlay) rc = o_stat(overlay, st);
    }
    return rc;
}

static int h_lstat(const char *path, struct stat *st) {
    if (!o_lstat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    int rc = o_lstat(ab_map(path, buf, sizeof(buf), 0), st);
    if (rc != 0) {
        char alt[PATH_MAX];
        const char *overlay = ab_overlay(path, alt, sizeof(alt), 0);
        if (overlay) rc = o_lstat(overlay, st);
    }
    return rc;
}

static int h_access(const char *path, int mode) {
    if (!o_access) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), (mode & W_OK) != 0);
    return o_access(mapped, mode);
}

static int h_faccessat(int fd, const char *path, int mode, int flags) {
    if (!o_faccessat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_faccessat(fd, ab_map(path, buf, sizeof(buf), (mode & W_OK) != 0), mode, flags);
}

static int h_fstatat(int fd, const char *path, struct stat *st, int flags) {
    if (!o_fstatat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_fstatat(fd, ab_map(path, buf, sizeof(buf), 0), st, flags);
}

static int h_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, int);
        va_end(args);
    }
    if (!o_open) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), (flags & O_CREAT) != 0);
    if (mapped != path && (flags & O_CREAT)) ab_ensure_parent(mapped);
    int fd = o_open(mapped, flags, mode);
    if (fd < 0 && ab_is_write(flags) &&
        (errno == EACCES || errno == EPERM || errno == EROFS || errno == ENOENT)) {
        int saved = errno;
        fd = ab_try_overlay_write(path, flags, mode);
        if (fd < 0) errno = saved;
    }
    if (flags & O_CREAT)
        ABLog(@"open create %@ flags=0x%x -> %d errno=%d", @(path), flags, fd, fd < 0 ? errno : 0);
    else if (fd < 0 && ab_is_write(flags))
        ABLog(@"open failed %@ flags=0x%x errno=%d", @(path), flags, errno);
    return fd;
}

static int h_creat(const char *path, mode_t mode) {
    if (!o_creat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), 1);
    ab_ensure_parent(mapped);
    int fd = o_creat(mapped, mode);
    if (fd < 0 && (errno == EACCES || errno == EPERM || errno == EROFS || errno == ENOENT))
        fd = ab_try_overlay_write(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    ABLog(@"creat %@ -> %d errno=%d", @(path), fd, fd < 0 ? errno : 0);
    return fd;
}

static int h_openat(int fd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, int);
        va_end(args);
    }
    if (!o_openat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), (flags & O_CREAT) != 0);
    if (mapped != path && (flags & O_CREAT)) ab_ensure_parent(mapped);
    int result = o_openat(fd, mapped, flags, mode);
    if (result < 0 && ab_is_write(flags) && path && path[0] == '/' &&
        (errno == EACCES || errno == EPERM || errno == EROFS || errno == ENOENT)) {
        int saved = errno;
        result = ab_try_overlay_write(path, flags, mode);
        if (result < 0) errno = saved;
    }
    if (result < 0 && ab_is_write(flags))
        ABLog(@"openat failed fd=%d %@ flags=0x%x errno=%d", fd, @(path ?: "-"), flags, errno);
    return result;
}

static FILE *h_fopen(const char *path, const char *mode) {
    if (!o_fopen) { errno = ENOSYS; return NULL; }
    char buf[PATH_MAX];
    int writing = mode && (mode[0] == 'w' || mode[0] == 'a' || mode[0] == 'r');
    // "r+" is a writer as well; "r" alone is a reader.
    if (mode && mode[0] == 'r' && mode[1] == '+') writing = 1;
    const char *mapped = ab_map(path, buf, sizeof(buf), writing);
    if (mapped != path && writing) ab_ensure_parent(mapped);
    return o_fopen(mapped, mode);
}

static int h_unlink(const char *path) {
    if (!o_unlink) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_unlink(ab_map(path, buf, sizeof(buf), 1));
}

static int h_unlinkat(int fd, const char *path, int flags) {
    if (!o_unlinkat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_unlinkat(fd, ab_map(path, buf, sizeof(buf), 1), flags);
}

static int h_mkdir(const char *path, mode_t mode) {
    if (!o_mkdir) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), 1);
    int rc = o_mkdir(mapped, mode);
    if (rc != 0 && (errno == EACCES || errno == EPERM || errno == EROFS || errno == ENOENT)) {
        int saved = errno;
        char alt[PATH_MAX];
        const char *overlay = ab_write_overlay(path, alt, sizeof(alt));
        if (overlay) {
            ab_ensure_parent(overlay);
            rc = o_mkdir(overlay, mode);
        }
        if (rc != 0) errno = saved;
    }
    ABLog(@"mkdir %@ -> %d errno=%d", @(path), rc, rc != 0 ? errno : 0);
    return rc;
}

static int h_mkdirat(int fd, const char *path, mode_t mode) {
    if (!o_mkdirat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_mkdirat(fd, ab_map(path, buf, sizeof(buf), 1), mode);
}

static int h_rmdir(const char *path) {
    if (!o_rmdir) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_rmdir(ab_map(path, buf, sizeof(buf), 1));
}

static DIR *h_opendir(const char *path) {
    if (!o_opendir) { errno = ENOSYS; return NULL; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), 0);
    DIR *dir = o_opendir(mapped);
    if (!dir) {
        char alt[PATH_MAX];
        const char *overlay = ab_overlay(path, alt, sizeof(alt), 1);
        if (overlay) dir = o_opendir(overlay);
    }
    if (!dir && mapped != path) {
        // Some package tools probe /var/jb/var/lib/apt/lists before it exists; an empty
        // mapped tree is more useful than a hard ENOENT.
        if (ab_prefix(path, "/var/jb") && strstr(path, "/var/lib/apt/lists")) {
            ab_ensure_parent(mapped);
            o_mkdir(mapped, 0755);
            dir = o_opendir(mapped);
        }
    }
    return dir;
}

static ssize_t h_readlink(const char *path, char *out, size_t n) {
    if (!o_readlink) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_readlink(ab_map(path, buf, sizeof(buf), 0), out, n);
}

static ssize_t h_readlinkat(int fd, const char *path, char *out, size_t n) {
    if (!o_readlinkat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_readlinkat(fd, ab_map(path, buf, sizeof(buf), 0), out, n);
}

static int h_rename(const char *from, const char *to) {
    if (!o_rename) { errno = ENOSYS; return -1; }
    char b1[PATH_MAX], b2[PATH_MAX];
    const char *a = ab_map(from, b1, sizeof(b1), 1);
    const char *b = ab_map(to, b2, sizeof(b2), 1);
    if (b != to) ab_ensure_parent(b);
    return o_rename(a, b);
}

static int h_renameat(int fromfd, const char *from, int tofd, const char *to) {
    if (!o_renameat) { errno = ENOSYS; return -1; }
    char b1[PATH_MAX], b2[PATH_MAX];
    const char *a = ab_map(from, b1, sizeof(b1), 1);
    const char *b = ab_map(to, b2, sizeof(b2), 1);
    if (b != to) ab_ensure_parent(b);
    return o_renameat(fromfd, a, tofd, b);
}

static int h_chdir(const char *path) {
    if (!o_chdir) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_chdir(ab_map(path, buf, sizeof(buf), 0));
}

static char *h_getcwd(char *buf, size_t n) {
    if (!o_getcwd) { errno = ENOSYS; return NULL; }
    char *result = o_getcwd(buf, n);
    if (result && g_root[0]) {
        size_t len = strlen(g_root);
        if (strncmp(result, g_root, len) == 0) {
            size_t rest = strlen(result + len);
            memmove(result, result + len, rest + 1);
        }
    }
    return result;
}

static char *h_realpath(const char *path, char *resolved) {
    if (!o_realpath) { errno = ENOSYS; return NULL; }
    char buf[PATH_MAX];
    const char *mapped = ab_map(path, buf, sizeof(buf), 0);
    char *real = o_realpath(mapped, NULL);
    if (!real) return NULL;
    const char *out = real;
    size_t len = g_root[0] ? strlen(g_root) : 0;
    if (len && strncmp(real, g_root, len) == 0) out = real + len;
    char *result = NULL;
    if (resolved) {
        strlcpy(resolved, out, PATH_MAX);
        result = resolved;
    } else {
        result = strdup(out);
    }
    free(real);
    return result;
}

static int h_statfs(const char *path, struct statfs *st) {
    if (!o_statfs) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_statfs(ab_map(path, buf, sizeof(buf), 0), st);
}

static int h_statvfs(const char *path, struct statvfs *st) {
    if (!o_statvfs) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_statvfs(ab_map(path, buf, sizeof(buf), 0), st);
}

static int h_chmod(const char *path, mode_t mode) {
    if (!o_chmod) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_chmod(ab_map(path, buf, sizeof(buf), 1), mode);
}

static int h_utimes(const char *path, const struct timeval tv[2]) {
    if (!o_utimes) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_utimes(ab_map(path, buf, sizeof(buf), 1), tv);
}

static int h_lutimes(const char *path, const struct timeval tv[2]) {
    if (!o_lutimes) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_lutimes(ab_map(path, buf, sizeof(buf), 1), tv);
}

static int h_utimensat(int fd, const char *path, const struct timespec ts[2], int flags) {
    if (!o_utimensat) { errno = ENOSYS; return -1; }
    char buf[PATH_MAX];
    return o_utimensat(fd, ab_map(path, buf, sizeof(buf), 1), ts, flags);
}

// Bash can bind directly to kernel entry points whose addresses differ from
// the libSystem addresses used by the ordinary pointer-matching rebinder.
__attribute__((used, visibility("default")))
void *KGAppexBindfsPathHook(const char *name) {
    if (!name) return NULL;
    if (!strcmp(name, "stat")) return (void *)h_stat;
    if (!strcmp(name, "lstat")) return (void *)h_lstat;
    if (!strcmp(name, "faccessat")) return (void *)h_faccessat;
    if (!strcmp(name, "open")) return (void *)h_open;
    if (!strcmp(name, "fopen")) return (void *)h_fopen;
    if (!strcmp(name, "opendir")) return (void *)h_opendir;
    return NULL;
}

static void *ab_real_symbol(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static void ab_install_libc_hooks(void) {
    o_stat = (int (*)(const char *, struct stat *))ab_real_symbol("stat");
    o_lstat = (int (*)(const char *, struct stat *))ab_real_symbol("lstat");
    o_access = (int (*)(const char *, int))ab_real_symbol("access");
    o_faccessat = (int (*)(int, const char *, int, int))ab_real_symbol("faccessat");
    o_fstatat = (int (*)(int, const char *, struct stat *, int))ab_real_symbol("fstatat");
    o_fopen = (FILE *(*)(const char *, const char *))ab_real_symbol("fopen");
    o_open = (int (*)(const char *, int, ...))ab_real_symbol("open");
    o_openat = (int (*)(int, const char *, int, ...))ab_real_symbol("openat");
    o_unlink = (int (*)(const char *))ab_real_symbol("unlink");
    o_unlinkat = (int (*)(int, const char *, int))ab_real_symbol("unlinkat");
    o_mkdir = (int (*)(const char *, mode_t))ab_real_symbol("mkdir");
    o_mkdirat = (int (*)(int, const char *, mode_t))ab_real_symbol("mkdirat");
    o_rmdir = (int (*)(const char *))ab_real_symbol("rmdir");
    o_opendir = (DIR *(*)(const char *))ab_real_symbol("opendir");
    o_readlink = (ssize_t (*)(const char *, char *, size_t))ab_real_symbol("readlink");
    o_readlinkat = (ssize_t (*)(int, const char *, char *, size_t))ab_real_symbol("readlinkat");
    o_rename = (int (*)(const char *, const char *))ab_real_symbol("rename");
    o_renameat = (int (*)(int, const char *, int, const char *))ab_real_symbol("renameat");
    o_chdir = (int (*)(const char *))ab_real_symbol("chdir");
    o_getcwd = (char *(*)(char *, size_t))ab_real_symbol("getcwd");
    o_realpath = (char *(*)(const char *, char *))ab_real_symbol("realpath");
    o_statfs = (int (*)(const char *, struct statfs *))ab_real_symbol("statfs");
    o_statvfs = (int (*)(const char *, struct statvfs *))ab_real_symbol("statvfs");
    o_chmod = (int (*)(const char *, mode_t))ab_real_symbol("chmod");
    o_utimes = (int (*)(const char *, const struct timeval[2]))ab_real_symbol("utimes");
    o_lutimes = (int (*)(const char *, const struct timeval[2]))ab_real_symbol("lutimes");
    o_utimensat = (int (*)(int, const char *, const struct timespec[2], int))ab_real_symbol("utimensat");
    g_real_stat = o_stat;
    g_real_lstat = o_lstat;

#define AB_REBIND(real, hook) \
    do { if (real) litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)(real), (void *)(hook), NULL); } while (0)
    AB_REBIND(o_stat, h_stat);
    AB_REBIND(o_lstat, h_lstat);
    AB_REBIND(o_access, h_access);
    AB_REBIND(o_faccessat, h_faccessat);
    AB_REBIND(o_fstatat, h_fstatat);
    AB_REBIND(o_fopen, h_fopen);
    AB_REBIND(o_open, h_open);
    AB_REBIND(o_creat, h_creat);
    AB_REBIND(o_openat, h_openat);
    AB_REBIND(o_unlink, h_unlink);
    AB_REBIND(o_unlinkat, h_unlinkat);
    AB_REBIND(o_mkdir, h_mkdir);
    AB_REBIND(o_mkdirat, h_mkdirat);
    AB_REBIND(o_rmdir, h_rmdir);
    AB_REBIND(o_opendir, h_opendir);
    AB_REBIND(o_readlink, h_readlink);
    AB_REBIND(o_readlinkat, h_readlinkat);
    AB_REBIND(o_rename, h_rename);
    AB_REBIND(o_renameat, h_renameat);
    AB_REBIND(o_chdir, h_chdir);
    AB_REBIND(o_getcwd, h_getcwd);
    AB_REBIND(o_realpath, h_realpath);
    AB_REBIND(o_statfs, h_statfs);
    AB_REBIND(o_statvfs, h_statvfs);
    AB_REBIND(o_chmod, h_chmod);
    AB_REBIND(o_utimes, h_utimes);
    AB_REBIND(o_lutimes, h_lutimes);
    AB_REBIND(o_utimensat, h_utimensat);
#undef AB_REBIND
    ABLog(@"libc hooks installed (root=%@)", @(g_root));
}

// ---- Objective-C / Foundation hooks ---------------------------------------------------------

static Method ab_find_method(Class cls, const char *selname) {
    SEL sel = sel_registerName(selname);
    for (Class c = cls; c; c = class_getSuperclass(c)) {
        Method method = class_getInstanceMethod(c, sel);
        if (method) return method;
        unsigned int count = 0;
        Method *methods = class_copyMethodList(c, &count);
        for (unsigned int i = 0; i < count; i++) {
            if (method_getName(methods[i]) == sel) {
                Method result = methods[i];
                free(methods);
                return result;
            }
        }
        free(methods);
        Class meta = object_getClass(c);
        methods = class_copyMethodList(meta, &count);
        for (unsigned int i = 0; i < count; i++) {
            if (method_getName(methods[i]) == sel) {
                Method result = methods[i];
                free(methods);
                return result;
            }
        }
        free(methods);
    }
    return NULL;
}

static void ab_swizzle_any(Class cls, const char *selname, IMP imp, IMP *out) {
    if (!cls) return;
    Method method = ab_find_method(cls, selname);
    if (!method) {
        ABLog(@"missing method %s on %@", selname, cls);
        return;
    }
    if (out) *out = method_getImplementation(method);
    method_setImplementation(method, imp);
}

static void ab_swizzle_class(Class cls, const char *selname, IMP imp, IMP *out) {
    if (!cls) return;
    Method method = class_getClassMethod(cls, sel_registerName(selname));
    if (!method) {
        ABLog(@"missing class method %s on %@", selname, cls);
        return;
    }
    if (out) *out = method_getImplementation(method);
    method_setImplementation(method, imp);
}

static IMP o_fm_contents, o_fm_exists, o_fm_exists_dir, o_fm_attrs, o_fm_contents_path;
static IMP o_fm_create_dir, o_fm_remove, o_fm_move, o_fm_copy, o_fm_create_file;
static IMP o_fm_symlink, o_fm_destsym, o_fm_enumerator, o_fm_subpaths, o_fm_setattrs;
static IMP o_fm_contents_url, o_fm_enumerator_url, o_fm_create_dir_url, o_fm_remove_url;
static IMP o_fm_move_url, o_fm_copy_url, o_fm_symlink_url;
static IMP o_data_file, o_data_file_opt, o_dict_file, o_arr_file;
static IMP o_data_url, o_data_url_opt;
static IMP o_data_init_file, o_data_init_file_opt, o_data_init_url, o_data_init_url_opt;
static IMP o_str_init_file_enc, o_str_init_file_used, o_str_init_url_enc, o_str_init_url_used;
static IMP o_str_class_file_enc, o_str_class_file_used, o_str_class_url_enc, o_str_class_url_used;
static IMP o_fh_read_path, o_fh_write_path, o_fh_update_path, o_fh_read_url, o_fh_write_url, o_fh_update_url;
static IMP o_data_w1, o_data_w2, o_data_w3, o_data_w4;
static IMP o_str_w1, o_str_w2, o_dict_w, o_arr_w;

static NSString *ab_map_string(NSString *path) {
    if (!path || !g_ready) return path;
    const char *c = path.UTF8String;
    char buf[PATH_MAX];
    const char *mapped = ab_map(c, buf, sizeof(buf), 0);
    if (strstr(c, "dpkg/status") || strstr(c, "/status") || strstr(c, "Sileo.app")) {
        ABLog(@"foundation path read %@ -> %@", path, @(mapped));
    }
    return mapped == c ? path : @(mapped);
}

static NSString *ab_map_string_write(NSString *path) {
    if (!path || !g_ready) return path;
    const char *c = path.UTF8String;
    char buf[PATH_MAX];
    const char *mapped = ab_map(c, buf, sizeof(buf), 1);
    return mapped == c ? path : @(mapped);
}

static NSURL *ab_map_url_read(NSURL *url) {
    if (!url.isFileURL) return url;
    NSString *mapped = ab_map_string(url.path);
    return mapped == url.path ? url : [NSURL fileURLWithPath:mapped];
}

static NSURL *ab_map_url_write(NSURL *url) {
    if (!url.isFileURL) return url;
    NSString *mapped = ab_map_string_write(url.path);
    return mapped == url.path ? url : [NSURL fileURLWithPath:mapped];
}

static NSArray *h_fm_contents(id self, SEL _cmd, NSString *path, NSError **error) {
    return ((NSArray *(*)(id, SEL, NSString *, NSError **))o_fm_contents)
        (self, _cmd, ab_map_string(path), error);
}
static BOOL h_fm_exists(id self, SEL _cmd, NSString *path) {
    return ((BOOL (*)(id, SEL, NSString *))o_fm_exists)(self, _cmd, ab_map_string(path));
}
static BOOL h_fm_exists_dir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL *))o_fm_exists_dir)
        (self, _cmd, ab_map_string(path), isDir);
}
static NSDictionary *h_fm_attrs(id self, SEL _cmd, NSString *path, NSError **error) {
    return ((NSDictionary *(*)(id, SEL, NSString *, NSError **))o_fm_attrs)
        (self, _cmd, ab_map_string(path), error);
}
static NSData *h_fm_contents_path(id self, SEL _cmd, NSString *path) {
    return ((NSData *(*)(id, SEL, NSString *))o_fm_contents_path)(self, _cmd, ab_map_string(path));
}
static BOOL h_fm_create_dir(id self, SEL _cmd, NSString *path, BOOL inter, NSDictionary *attrs, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL, NSDictionary *, NSError **))o_fm_create_dir)
        (self, _cmd, ab_map_string_write(path), inter, attrs, error);
}
static BOOL h_fm_remove(id self, SEL _cmd, NSString *path, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, NSError **))o_fm_remove)
        (self, _cmd, ab_map_string_write(path), error);
}
static BOOL h_fm_move(id self, SEL _cmd, NSString *from, NSString *to, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, NSString *, NSError **))o_fm_move)
        (self, _cmd, ab_map_string_write(from), ab_map_string_write(to), error);
}
static BOOL h_fm_copy(id self, SEL _cmd, NSString *from, NSString *to, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, NSString *, NSError **))o_fm_copy)
        (self, _cmd, ab_map_string(from), ab_map_string_write(to), error);
}
static BOOL h_fm_create_file(id self, SEL _cmd, NSString *path, NSData *data, NSDictionary *attrs) {
    return ((BOOL (*)(id, SEL, NSString *, NSData *, NSDictionary *))o_fm_create_file)
        (self, _cmd, ab_map_string_write(path), data, attrs);
}
static BOOL h_fm_symlink(id self, SEL _cmd, NSString *path, NSString *dest, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, NSString *, NSError **))o_fm_symlink)
        (self, _cmd, ab_map_string_write(path), dest, error);
}
static NSString *h_fm_destsym(id self, SEL _cmd, NSString *path, NSError **error) {
    return ((NSString *(*)(id, SEL, NSString *, NSError **))o_fm_destsym)
        (self, _cmd, ab_map_string(path), error);
}
static id h_fm_enumerator(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_fm_enumerator)(self, _cmd, ab_map_string(path));
}
static NSArray *h_fm_subpaths(id self, SEL _cmd, NSString *path) {
    return ((NSArray *(*)(id, SEL, NSString *))o_fm_subpaths)(self, _cmd, ab_map_string(path));
}
static BOOL h_fm_setattrs(id self, SEL _cmd, NSDictionary *attrs, NSString *path, NSError **error) {
    return ((BOOL (*)(id, SEL, NSDictionary *, NSString *, NSError **))o_fm_setattrs)
        (self, _cmd, attrs, ab_map_string_write(path), error);
}
static NSArray *h_fm_contents_url(id self, SEL _cmd, NSURL *url, NSArray *keys, NSInteger options, NSError **error) {
    return ((NSArray *(*)(id, SEL, NSURL *, NSArray *, NSInteger, NSError **))o_fm_contents_url)
        (self, _cmd, ab_map_url_read(url), keys, options, error);
}
static id h_fm_enumerator_url(id self, SEL _cmd, NSURL *url, NSArray *keys, NSInteger options, void *handler) {
    return ((id (*)(id, SEL, NSURL *, NSArray *, NSInteger, void *))o_fm_enumerator_url)
        (self, _cmd, ab_map_url_read(url), keys, options, handler);
}
static BOOL h_fm_create_dir_url(id self, SEL _cmd, NSURL *url, BOOL inter, NSDictionary *attrs, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, BOOL, NSDictionary *, NSError **))o_fm_create_dir_url)
        (self, _cmd, ab_map_url_write(url), inter, attrs, error);
}
static BOOL h_fm_remove_url(id self, SEL _cmd, NSURL *url, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, NSError **))o_fm_remove_url)
        (self, _cmd, ab_map_url_write(url), error);
}
static BOOL h_fm_move_url(id self, SEL _cmd, NSURL *from, NSURL *to, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, NSURL *, NSError **))o_fm_move_url)
        (self, _cmd, ab_map_url_read(from), ab_map_url_write(to), error);
}
static BOOL h_fm_copy_url(id self, SEL _cmd, NSURL *from, NSURL *to, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, NSURL *, NSError **))o_fm_copy_url)
        (self, _cmd, ab_map_url_read(from), ab_map_url_write(to), error);
}
static BOOL h_fm_symlink_url(id self, SEL _cmd, NSURL *url, NSURL *dest, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, NSURL *, NSError **))o_fm_symlink_url)
        (self, _cmd, ab_map_url_write(url), dest, error);
}

static id h_data_file(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_data_file)(self, _cmd, ab_map_string(path));
}
static id h_data_file_opt(id self, SEL _cmd, NSString *path, NSInteger options, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSInteger, NSError **))o_data_file_opt)
        (self, _cmd, ab_map_string(path), options, error);
}
static id h_dict_file(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_dict_file)(self, _cmd, ab_map_string(path));
}
static id h_arr_file(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_arr_file)(self, _cmd, ab_map_string(path));
}
static id h_data_url(id self, SEL _cmd, NSURL *url) {
    return ((id (*)(id, SEL, NSURL *))o_data_url)(self, _cmd, ab_map_url_read(url));
}
static id h_data_url_opt(id self, SEL _cmd, NSURL *url, NSInteger options, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSInteger, NSError **))o_data_url_opt)
        (self, _cmd, ab_map_url_read(url), options, error);
}
static id h_data_init_file(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_data_init_file)(self, _cmd, ab_map_string(path));
}
static id h_data_init_file_opt(id self, SEL _cmd, NSString *path, NSInteger options, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSInteger, NSError **))o_data_init_file_opt)
        (self, _cmd, ab_map_string(path), options, error);
}
static id h_data_init_url(id self, SEL _cmd, NSURL *url) {
    return ((id (*)(id, SEL, NSURL *))o_data_init_url)(self, _cmd, ab_map_url_read(url));
}
static id h_data_init_url_opt(id self, SEL _cmd, NSURL *url, NSInteger options, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSInteger, NSError **))o_data_init_url_opt)
        (self, _cmd, ab_map_url_read(url), options, error);
}
static id h_str_init_file_enc(id self, SEL _cmd, NSString *path, NSUInteger encoding, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSUInteger, NSError **))o_str_init_file_enc)
        (self, _cmd, ab_map_string(path), encoding, error);
}
static id h_str_init_file_used(id self, SEL _cmd, NSString *path, NSUInteger *encoding, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSUInteger *, NSError **))o_str_init_file_used)
        (self, _cmd, ab_map_string(path), encoding, error);
}
static id h_str_init_url_enc(id self, SEL _cmd, NSURL *url, NSUInteger encoding, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSUInteger, NSError **))o_str_init_url_enc)
        (self, _cmd, ab_map_url_read(url), encoding, error);
}
static id h_str_init_url_used(id self, SEL _cmd, NSURL *url, NSUInteger *encoding, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSUInteger *, NSError **))o_str_init_url_used)
        (self, _cmd, ab_map_url_read(url), encoding, error);
}
static id h_str_class_file_enc(id self, SEL _cmd, NSString *path, NSUInteger encoding, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSUInteger, NSError **))o_str_class_file_enc)
        (self, _cmd, ab_map_string(path), encoding, error);
}
static id h_str_class_file_used(id self, SEL _cmd, NSString *path, NSUInteger *encoding, NSError **error) {
    return ((id (*)(id, SEL, NSString *, NSUInteger *, NSError **))o_str_class_file_used)
        (self, _cmd, ab_map_string(path), encoding, error);
}
static id h_str_class_url_enc(id self, SEL _cmd, NSURL *url, NSUInteger encoding, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSUInteger, NSError **))o_str_class_url_enc)
        (self, _cmd, ab_map_url_read(url), encoding, error);
}
static id h_str_class_url_used(id self, SEL _cmd, NSURL *url, NSUInteger *encoding, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSUInteger *, NSError **))o_str_class_url_used)
        (self, _cmd, ab_map_url_read(url), encoding, error);
}
static id h_fh_read_path(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_fh_read_path)(self, _cmd, ab_map_string(path));
}
static id h_fh_write_path(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_fh_write_path)(self, _cmd, ab_map_string_write(path));
}
static id h_fh_update_path(id self, SEL _cmd, NSString *path) {
    return ((id (*)(id, SEL, NSString *))o_fh_update_path)(self, _cmd, ab_map_string_write(path));
}
static id h_fh_read_url(id self, SEL _cmd, NSURL *url, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSError **))o_fh_read_url)
        (self, _cmd, ab_map_url_read(url), error);
}
static id h_fh_write_url(id self, SEL _cmd, NSURL *url, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSError **))o_fh_write_url)
        (self, _cmd, ab_map_url_write(url), error);
}
static id h_fh_update_url(id self, SEL _cmd, NSURL *url, NSError **error) {
    return ((id (*)(id, SEL, NSURL *, NSError **))o_fh_update_url)
        (self, _cmd, ab_map_url_write(url), error);
}
static BOOL h_data_w1(id self, SEL _cmd, NSString *path, BOOL atomically) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL))o_data_w1)(self, _cmd, ab_map_string_write(path), atomically);
}
static BOOL h_data_w2(id self, SEL _cmd, NSString *path, NSInteger options, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, NSInteger, NSError **))o_data_w2)
        (self, _cmd, ab_map_string_write(path), options, error);
}
static BOOL h_data_w3(id self, SEL _cmd, NSURL *url, BOOL atomically) {
    return ((BOOL (*)(id, SEL, NSURL *, BOOL))o_data_w3)(self, _cmd, ab_map_url_write(url), atomically);
}
static BOOL h_data_w4(id self, SEL _cmd, NSURL *url, NSInteger options, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, NSInteger, NSError **))o_data_w4)
        (self, _cmd, ab_map_url_write(url), options, error);
}
static BOOL h_str_w1(id self, SEL _cmd, NSString *path, BOOL atomically, NSUInteger encoding, NSError **error) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL, NSUInteger, NSError **))o_str_w1)
        (self, _cmd, ab_map_string_write(path), atomically, encoding, error);
}
static BOOL h_str_w2(id self, SEL _cmd, NSURL *url, BOOL atomically, NSUInteger encoding, NSError **error) {
    return ((BOOL (*)(id, SEL, NSURL *, BOOL, NSUInteger, NSError **))o_str_w2)
        (self, _cmd, ab_map_url_write(url), atomically, encoding, error);
}
static BOOL h_dict_w(id self, SEL _cmd, NSString *path, BOOL atomically) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL))o_dict_w)(self, _cmd, ab_map_string_write(path), atomically);
}
static BOOL h_arr_w(id self, SEL _cmd, NSString *path, BOOL atomically) {
    return ((BOOL (*)(id, SEL, NSString *, BOOL))o_arr_w)(self, _cmd, ab_map_string_write(path), atomically);
}

static void ab_install_objc_hooks(void) {
    Class fm = NSFileManager.class;
    Class fmReal = object_getClass(NSFileManager.defaultManager);

    ab_swizzle_any(fm, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, &o_fm_contents);
    if (fmReal != fm) ab_swizzle_any(fmReal, "contentsOfDirectoryAtPath:error:", (IMP)h_fm_contents, NULL);
    ab_swizzle_any(fm, "fileExistsAtPath:", (IMP)h_fm_exists, &o_fm_exists);
    ab_swizzle_any(fm, "fileExistsAtPath:isDirectory:", (IMP)h_fm_exists_dir, &o_fm_exists_dir);
    ab_swizzle_any(fm, "attributesOfItemAtPath:error:", (IMP)h_fm_attrs, &o_fm_attrs);
    ab_swizzle_any(fm, "contentsAtPath:", (IMP)h_fm_contents_path, &o_fm_contents_path);
    ab_swizzle_any(fm, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_create_dir, &o_fm_create_dir);
    if (fmReal != fm) ab_swizzle_any(fmReal, "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", (IMP)h_fm_create_dir, NULL);
    ab_swizzle_any(fm, "removeItemAtPath:error:", (IMP)h_fm_remove, &o_fm_remove);
    ab_swizzle_any(fm, "moveItemAtPath:toPath:error:", (IMP)h_fm_move, &o_fm_move);
    ab_swizzle_any(fm, "copyItemAtPath:toPath:error:", (IMP)h_fm_copy, &o_fm_copy);
    ab_swizzle_any(fm, "createFileAtPath:contents:attributes:", (IMP)h_fm_create_file, &o_fm_create_file);
    ab_swizzle_any(fm, "createSymbolicLinkAtPath:withDestinationPath:error:", (IMP)h_fm_symlink, &o_fm_symlink);
    ab_swizzle_any(fm, "destinationOfSymbolicLinkAtPath:error:", (IMP)h_fm_destsym, &o_fm_destsym);
    ab_swizzle_any(fm, "enumeratorAtPath:", (IMP)h_fm_enumerator, &o_fm_enumerator);
    ab_swizzle_any(fm, "subpathsAtPath:", (IMP)h_fm_subpaths, &o_fm_subpaths);
    ab_swizzle_any(fm, "setAttributes:ofItemAtPath:error:", (IMP)h_fm_setattrs, &o_fm_setattrs);
    ab_swizzle_any(fm, "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)h_fm_contents_url, &o_fm_contents_url);
    ab_swizzle_any(fm, "enumeratorAtURL:includingPropertiesForKeys:options:errorHandler:", (IMP)h_fm_enumerator_url, &o_fm_enumerator_url);
    ab_swizzle_any(fm, "createDirectoryAtURL:withIntermediateDirectories:attributes:error:", (IMP)h_fm_create_dir_url, &o_fm_create_dir_url);
    ab_swizzle_any(fm, "removeItemAtURL:error:", (IMP)h_fm_remove_url, &o_fm_remove_url);
    ab_swizzle_any(fm, "moveItemAtURL:toURL:error:", (IMP)h_fm_move_url, &o_fm_move_url);
    ab_swizzle_any(fm, "copyItemAtURL:toURL:error:", (IMP)h_fm_copy_url, &o_fm_copy_url);
    ab_swizzle_any(fm, "createSymbolicLinkAtURL:withDestinationURL:error:", (IMP)h_fm_symlink_url, &o_fm_symlink_url);

    ab_swizzle_class(NSData.class, "dataWithContentsOfFile:", (IMP)h_data_file, &o_data_file);
    ab_swizzle_class(NSData.class, "dataWithContentsOfFile:options:error:", (IMP)h_data_file_opt, &o_data_file_opt);
    ab_swizzle_class(NSDictionary.class, "dictionaryWithContentsOfFile:", (IMP)h_dict_file, &o_dict_file);
    ab_swizzle_class(NSArray.class, "arrayWithContentsOfFile:", (IMP)h_arr_file, &o_arr_file);
    ab_swizzle_class(NSData.class, "dataWithContentsOfURL:", (IMP)h_data_url, &o_data_url);
    ab_swizzle_class(NSData.class, "dataWithContentsOfURL:options:error:", (IMP)h_data_url_opt, &o_data_url_opt);

    // Swift `Data(contentsOf:)` and `String(contentsOfFile:)` use Foundation's
    // initializers, not the class convenience methods above. Sileo reads its sources,
    // Release files, and dpkg status through these.
    ab_swizzle_any(NSData.class, "initWithContentsOfFile:", (IMP)h_data_init_file, &o_data_init_file);
    ab_swizzle_any(NSData.class, "initWithContentsOfFile:options:error:", (IMP)h_data_init_file_opt, &o_data_init_file_opt);
    ab_swizzle_any(NSData.class, "initWithContentsOfURL:", (IMP)h_data_init_url, &o_data_init_url);
    ab_swizzle_any(NSData.class, "initWithContentsOfURL:options:error:", (IMP)h_data_init_url_opt, &o_data_init_url_opt);
    ab_swizzle_any(NSString.class, "initWithContentsOfFile:encoding:error:", (IMP)h_str_init_file_enc, &o_str_init_file_enc);
    ab_swizzle_any(NSString.class, "initWithContentsOfFile:usedEncoding:error:", (IMP)h_str_init_file_used, &o_str_init_file_used);
    ab_swizzle_any(NSString.class, "initWithContentsOfURL:encoding:error:", (IMP)h_str_init_url_enc, &o_str_init_url_enc);
    ab_swizzle_any(NSString.class, "initWithContentsOfURL:usedEncoding:error:", (IMP)h_str_init_url_used, &o_str_init_url_used);
    ab_swizzle_class(NSString.class, "stringWithContentsOfFile:encoding:error:", (IMP)h_str_class_file_enc, &o_str_class_file_enc);
    ab_swizzle_class(NSString.class, "stringWithContentsOfFile:usedEncoding:error:", (IMP)h_str_class_file_used, &o_str_class_file_used);
    ab_swizzle_class(NSString.class, "stringWithContentsOfURL:encoding:error:", (IMP)h_str_class_url_enc, &o_str_class_url_enc);
    ab_swizzle_class(NSString.class, "stringWithContentsOfURL:usedEncoding:error:", (IMP)h_str_class_url_used, &o_str_class_url_used);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForReadingAtPath:", (IMP)h_fh_read_path, &o_fh_read_path);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForWritingAtPath:", (IMP)h_fh_write_path, &o_fh_write_path);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForUpdatingAtPath:", (IMP)h_fh_update_path, &o_fh_update_path);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForReadingFromURL:error:", (IMP)h_fh_read_url, &o_fh_read_url);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForWritingToURL:error:", (IMP)h_fh_write_url, &o_fh_write_url);
    ab_swizzle_class(NSFileHandle.class, "fileHandleForUpdatingURL:error:", (IMP)h_fh_update_url, &o_fh_update_url);

    ab_swizzle_any(NSData.class, "writeToFile:atomically:", (IMP)h_data_w1, &o_data_w1);
    ab_swizzle_any(NSData.class, "writeToFile:options:error:", (IMP)h_data_w2, &o_data_w2);
    ab_swizzle_any(NSData.class, "writeToURL:atomically:", (IMP)h_data_w3, &o_data_w3);
    ab_swizzle_any(NSData.class, "writeToURL:options:error:", (IMP)h_data_w4, &o_data_w4);
    ab_swizzle_any(NSString.class, "writeToFile:atomically:encoding:error:", (IMP)h_str_w1, &o_str_w1);
    ab_swizzle_any(NSString.class, "writeToURL:atomically:encoding:error:", (IMP)h_str_w2, &o_str_w2);
    ab_swizzle_any(NSDictionary.class, "writeToFile:atomically:", (IMP)h_dict_w, &o_dict_w);
    ab_swizzle_any(NSArray.class, "writeToFile:atomically:", (IMP)h_arr_w, &o_arr_w);

    ABLog(@"Foundation hooks installed (NSFileManager=%@ real=%@)", fm, fmReal);
}

// ---- entry point ----------------------------------------------------------------------------

static NSSet *ab_preference_domains;
static NSString *ab_preference_container;
static IMP ab_original_preference_source;
static id ab_shared_preference_source(id self, SEL command, CFStringRef domain,
                                     CFStringRef user, BOOL byHost, CFStringRef container, id preferences) {
    if (domain && [ab_preference_domains containsObject:(__bridge NSString *)domain]) {
        user = kCFPreferencesCurrentUser;
        container = (__bridge CFStringRef)ab_preference_container;
        KGGuestLogf("preferences: shared domain=%s", [(__bridge NSString *)domain UTF8String]);
    }
    return ((id(*)(id,SEL,CFStringRef,CFStringRef,BOOL,CFStringRef,id))ab_original_preference_source)
        (self, command, domain, user, byHost, container, preferences);
}
static void ab_share_preference_domains(NSString *root, NSString *home) {
    ab_preference_domains = KGInstalledPreferenceDomains(root);
    ab_preference_container = [root stringByAppendingPathComponent:@"var/mobile"];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *domain in ab_preference_domains) {
        NSString *relative = [NSString stringWithFormat:@"Library/Preferences/%@.plist", domain];
        NSString *source = [home stringByAppendingPathComponent:relative];
        NSString *destination = [ab_preference_container stringByAppendingPathComponent:relative];
        // Preserve isolated preferences as a backup, and never replace an
        // existing shared configuration with an older per-process copy.
        if (![fm fileExistsAtPath:destination] && [fm fileExistsAtPath:source]) {
            NSError *error = nil;
            BOOL copied = [fm copyItemAtPath:source toPath:destination error:&error];
            KGGuestLogf("preferences: initial copy domain=%s success=%d", domain.UTF8String, copied);
        }
    }
    Class cls = NSClassFromString(@"CFPrefsPlistSource");
    SEL selector = sel_registerName("initWithDomain:user:byHost:containerPath:containingPreferences:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 7) return;
    char type[32];
    method_getReturnType(method, type, sizeof(type));
    if (type[0] != '@') return;
    for (unsigned i = 2; i < 7; i++) {
        method_getArgumentType(method, i, type, sizeof(type));
        if (i == 4 ? (type[0] != 'B' && type[0] != 'c') : (type[0] != '@' && type[0] != '^')) return;
    }
    ab_swizzle_any(cls, sel_getName(selector), (IMP)ab_shared_preference_source, &ab_original_preference_source);
    KGGuestLogf("preferences: sharing %lu installed domains", (unsigned long)ab_preference_domains.count);
    for (NSString *domain in ab_preference_domains) {
        NSString *path = [[ab_preference_container stringByAppendingPathComponent:@"Library/Preferences"]
            stringByAppendingPathComponent:[domain stringByAppendingString:@".plist"]];
        NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:path];
        if (![saved isKindOfClass:NSDictionary.class] || !saved.count) continue;
        NSUserDefaults *defaults = [[NSUserDefaults alloc] initWithSuiteName:domain];
        BOOL matches = YES;
        for (NSString *key in saved) {
            if (![[defaults objectForKey:key] isEqual:saved[key]]) { matches = NO; break; }
        }
        KGGuestLogf("preferences: shared readback domain=%s matches=%d keys=%lu", domain.UTF8String,
            matches, (unsigned long)saved.count);
    }
}

void KGAppexBindfsSetHostHome(NSString *hostHome) {
    if (!hostHome.length) return;
    strlcpy(g_host_home, hostHome.fileSystemRepresentation, sizeof(g_host_home));
}

void KGAppexBindfsStart(NSString *root, NSString *home, NSString *dataUUID) {
    if (g_ready) return;
    if (root.length == 0 || home.length == 0) {
        ABLog(@"not starting (root=%@ home=%@)", root, home);
        return;
    }
    strlcpy(g_root, root.fileSystemRepresentation, sizeof(g_root));
    [NSFileManager.defaultManager createDirectoryAtPath:
        [root stringByAppendingPathComponent:@"var/mobile/Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    ab_share_preference_domains(root, home);
    strlcpy(g_home, home.fileSystemRepresentation, sizeof(g_home));
    NSString *uuid = dataUUID.length ? dataUUID : @"SileoData";
    NSString *data = [[home stringByAppendingPathComponent:@"Documents/Data/Application"]
        stringByAppendingPathComponent:uuid];
    strlcpy(g_data_root, data.fileSystemRepresentation, sizeof(g_data_root));
    [NSFileManager.defaultManager createDirectoryAtPath:data
                           withIntermediateDirectories:YES attributes:nil error:nil];
    for (NSString *shared in @[@"var/mobile/Documents", @"var/mobile/Library"]) {
        [NSFileManager.defaultManager createDirectoryAtPath:
            [root stringByAppendingPathComponent:shared]
            withIntermediateDirectories:YES attributes:nil error:nil];
    }
    g_ready = 1;

    ab_install_libc_hooks();
    ab_install_objc_hooks();
    ab_prepare_apt_views();

    ABLog(@"ready root=%@ home=%@ data=%@", @(g_root), @(g_home), @(g_data_root));
    char probe[PATH_MAX];
    const char *mapped = ab_map("/var/jb/var/lib/dpkg/status", probe, sizeof(probe), 0);
    struct stat st;
    int rc = g_real_stat ? g_real_stat(mapped, &st) : -1;
    ABLog(@"probe /var/jb/var/lib/dpkg/status -> %@ rc=%d size=%lld",
          @(mapped), rc, rc == 0 ? (long long)st.st_size : -1LL);
    NSError *listError = nil;
    NSArray *lists = [NSFileManager.defaultManager contentsOfDirectoryAtPath:@"/var/jb/var/lib/apt/lists"
                                                                       error:&listError];
    ABLog(@"probe /var/jb/var/lib/apt/lists -> %lu entries (err=%@)",
          (unsigned long)lists.count, listError.localizedDescription ?: @"-");
    if (lists.count) {
        NSString *first = [@"/var/jb/var/lib/apt/lists" stringByAppendingPathComponent:lists.firstObject];
        NSData *data = [NSData dataWithContentsOfFile:first];
        ABLog(@"probe %@ -> %lu bytes", first, (unsigned long)data.length);
    }
    {
        char rootful[PATH_MAX];
        const char *mappedRootful = ab_map("/var/lib/apt/lists", rootful, sizeof(rootful), 1);
        ABLog(@"probe rootful /var/lib/apt/lists -> %@", @(mappedRootful));
    }
}
