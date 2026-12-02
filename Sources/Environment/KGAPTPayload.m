//
//  KGAPTPayload.m
//  KAGURA
//
//  apt-get/apt as in-process programs.
//
//  iOS denies fork/posix_spawn, so the bootstrap's apt binaries cannot be launched as processes.
//  They are shipped as MH_DYLIB images instead (Tools/apt/package-apt.sh: filetype 2 -> 6,
//  LC_LOAD_DYLINKER -> LC_ID_DYLIB, "@loader_path" rpath, every @rpath dependency copied next to
//  them, re-signed with the host identity) and dlopen()ed here. The exec bridge then routes any
//  spawn of /var/jb/usr/bin/apt-get or apt to their `main`, exactly like dpkg.
//

#import "KGAPTPayload.h"
#import "KGRuntime.h"
#import "KGAPTMethods.h"
#import "KGExecBridge.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <mach-o/dyld.h>
#include <sys/stat.h>
#import <mach/mach.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

extern char g_sbhHostHome[1024];

static void KGAPTPLog(const char *fmt, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
    if (getenv("KAGURA_LOG_STDERR")) write(2, line, (size_t)n);

    // getenv("TMPDIR") is not reliable here (the bridge rebinds getenv), so ask Foundation.
    const char *tmp = NSTemporaryDirectory().fileSystemRepresentation;
    if (!tmp) tmp = "/tmp";
    char p[512];
    snprintf(p, sizeof(p), "%s/kagura.log", tmp);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, line, (size_t)n);
        close(fd);
    }
}

static NSString *KGAptStageDir(void) {
    NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome]
                                      : NSHomeDirectory();
    return [[home stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:@"aptpayload"];
}

// Copy the bundled payload into the container once per payload version. The stamp is the payload
// binary's size plus modification time, because a rebuilt payload can keep the same byte count.
static BOOL KGAptStage(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *src = [KGEnvironmentStore componentPath:@"APTPayload"];
    NSString *srcBin = [src stringByAppendingPathComponent:@"apt-get"];
    NSDictionary *attrs = [fm attributesOfItemAtPath:srcBin error:nil];
    if (!attrs) {
        KGAPTPLog("[apt] payload missing at %s\n", src.UTF8String);
        return NO;
    }

    NSString *dst = KGAptStageDir();
    NSString *dstBin = [dst stringByAppendingPathComponent:@"apt-get"];
    NSString *stampPath = [[dst stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@".aptpayload.stamp"];
    NSString *want = [NSString stringWithFormat:@"%@-g%lu-%@-%llu-%.0f", src, (unsigned long)KGCSigner.signerGeneration,
                      [KGEnvironmentStore signingInfo][@"fingerprint"] ?: @"bundled",
                      [attrs[NSFileSize] unsignedLongLongValue],
                      [attrs[NSFileModificationDate] timeIntervalSince1970]];
    NSString *have = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    if (want && [want isEqualToString:have] && [fm fileExistsAtPath:dstBin]) return YES;

    [fm removeItemAtPath:dst error:nil];
    NSError *e = nil;
    if (![fm copyItemAtPath:src toPath:dst error:&e]) {
        KGAPTPLog("[apt] staging failed: %s\n", (e.localizedDescription.UTF8String ?: "?"));
        return NO;
    }
    if ([KGEnvironmentStore hasImportedIdentity] && ![KGEnvironmentStore signMachOFilesAt:dst error:&e]) {
        KGAPTPLog("[apt] signing failed\n");
        [fm removeItemAtPath:dst error:nil];
        return NO;
    }
    [want writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    KGAPTPLog("[apt] staged payload -> %s\n", dst.UTF8String);
    return YES;
}

static void KGAptRebindImages(void) {
    const char *stage = KGAptStageDir().fileSystemRepresentation;
    NSString *bundlePath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"APTPayload"];
    const char *bundle = bundlePath.fileSystemRepresentation;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || (!strstr(name, stage) && !strstr(name, bundle))) continue;
        KGExecBridgeRebindGuestImage((void *)_dyld_get_image_header(i));
        KGAPTPLog("[apt] rebound spawn hooks in %s\n", name);
    }
}

static void **g_aptConfiguration;
static void (*g_aptClearConfiguration)(void *);

static void *KGAptLoadMain(const char *name) {
    NSString *component = [NSString stringWithUTF8String:name];
    NSString *path = [[[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"APTPayload"]
                       stringByAppendingPathComponent:component] copy];
    void *h = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        path = [KGAptStageDir() stringByAppendingPathComponent:component];
        h = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    }
    if (!h) {
        KGAPTPLog("[apt] dlopen %s failed: %s\n", path.UTF8String, dlerror());
        return NULL;
    }
    void *m = dlsym(h, "main");
    g_aptConfiguration = (void **)dlsym(h, "_config");
    g_aptClearConfiguration = (void (*)(void *))dlsym(h, "_ZN13Configuration5ClearEv");
    KGAPTPLog("[apt] loaded %s handle=%p main=%p\n", name, h, m);
    // apt's libc++ file calls (open/stat) were not present when the bindfs hooks were
    // first installed. Re-apply them to the freshly loaded image before the first run.
    extern void KGBindfsRebindCNow(void);
    KGBindfsRebindCNow();
    KGAptRebindImages();
    extern void KGExecBridgeRebindSessionStdio(void *anyAddrInImage);
    KGExecBridgeRebindSessionStdio(m);
    return m;
}

static int (*g_aptGetMain)(int, char **, char **);
static int (*g_aptMain)(int, char **, char **);
static int (*g_aptConfigMain)(int, char **, char **);
static int g_gpgvSlot = 0;
extern int KGGpgvVerifyMain(int, char **, char **);
extern int KGGpgvProbe(void);

static int KGAptGetEntry(int argc, char **argv, char **envp) {
    if (!g_aptGetMain) g_aptGetMain = (int (*)(int, char **, char **))KGAptLoadMain("apt-get");
    if (!g_aptGetMain) return 100;
    // A normal apt process starts with an empty Configuration. Re-entering main
    // otherwise retains --version, --simulate, and previous package operands.
    if (g_aptConfiguration && *g_aptConfiguration && g_aptClearConfiguration)
        g_aptClearConfiguration(*g_aptConfiguration);
    return g_aptGetMain(argc, argv, envp);
}

static int KGAptEntry(int argc, char **argv, char **envp) {
    if (!g_aptMain) g_aptMain = (int (*)(int, char **, char **))KGAptLoadMain("apt");
    if (!g_aptMain) return 100;
    if (g_aptConfiguration && *g_aptConfiguration && g_aptClearConfiguration)
        g_aptClearConfiguration(*g_aptConfiguration);
    return g_aptMain(argc, argv, envp);
}

// Session entry: libapt keeps process-global state (config, caches, error stack),
// so invocations are serialized; std::cout/cerr are redirected to the calling
// session's fd 1/2 for the duration (see KGStdioRedirect).
extern int KGStdioRedirectBegin(void);
extern void KGStdioRedirectEnd(void);
extern int KGAptRunLock(void);
extern void KGAptRunUnlock(void);
static int KGAptConfigEntry(int argc, char **argv, char **envp);
static void KGAptSessionCleanup(void *context) {
    (void)context;
    KGStdioRedirectEnd();
    KGAptRunUnlock();
}
static int KGAptSessionEntry(int argc, char **argv, char **envp) {
    const char *base = argv && argv[0] ? strrchr(argv[0], '/') : NULL;
    base = base ? base + 1 : (argv && argv[0] ? argv[0] : "");
    extern void KGVirtualSessionTLSSetCleanup(void (*)(void *), void *);
    KGAptRunLock();
    KGStdioRedirectBegin();
    // apt calls exit() on fatal errors; the session turns that into a longjmp,
    // so release the lock/redirect through the runtime's cleanup hook.
    KGVirtualSessionTLSSetCleanup(KGAptSessionCleanup, NULL);
    int status = 100;
    if (!strcmp(base, "apt-get")) status = KGAptGetEntry(argc, argv, envp);
    else if (!strcmp(base, "apt")) status = KGAptEntry(argc, argv, envp);
    else if (!strcmp(base, "apt-config")) status = KGAptConfigEntry(argc, argv, envp);
    KGVirtualSessionTLSSetCleanup(NULL, NULL);
    KGStdioRedirectEnd();
    KGAptRunUnlock();
    return status;
}

// Exposed to the session resolver in the exec bridge.
void *KGAPTPayloadSessionEntry(void) { return (void *)KGAptSessionEntry; }

// Sileo's APT wrapper asks apt-config for the effective configuration before anything else.
static int KGAptConfigEntry(int argc, char **argv, char **envp) {
    if (!g_aptConfigMain)
        g_aptConfigMain = (int (*)(int, char **, char **))KGAptLoadMain("apt-config");
    if (!g_aptConfigMain) return 100;
    if (g_aptConfiguration && *g_aptConfiguration && g_aptClearConfiguration)
        g_aptClearConfiguration(*g_aptConfiguration);
    return g_aptConfigMain(argc, argv, envp);
}

// gpgv keeps process-global initialization state and aborts when its main is
// entered twice. Rotate unique dylib images (gpgv1..gpgv6, built by package-apt.sh)
// and serialize verification so each run starts with fresh globals.
static int KGGpgvEntry(int argc, char **argv, char **envp) {
    g_gpgvSlot = (g_gpgvSlot % 16) + 1;
    NSString *path = [KGAptStageDir() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"gpgv%d", g_gpgvSlot]];
    void *handle = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    int status = 111;
    if (KGRGetenv("KAGURA_GPGV_DEBUG")) KGAPTPLog("[apt] gpgv slot=%d handle=%p path=%s\n", g_gpgvSlot, handle, path.UTF8String);
    if (handle) {
        void *entry = dlsym(handle, "main");
        if (entry) {
            KGAptRebindImages();
            status = ((int (*)(int, char **, char **))entry)(argc, argv, envp);
        } else {
            KGAPTPLog("[apt] gpgv symbol missing in slot %d\n", g_gpgvSlot);
        }
        dlclose(handle);
    } else {
        KGAPTPLog("[apt] gpgv slot %d dlopen failed: %s\n", g_gpgvSlot, dlerror());
    }
    if (KGRGetenv("KAGURA_GPGV_DEBUG")) KGAPTPLog("[apt] gpgv slot=%d status=%d\n", g_gpgvSlot, status);
    return status;
}

// apt reads the dpkg CPU/tuple tables through std::ifstream, and libc++'s open() lives in the
// dyld shared cache, so path mapping never sees them. Point apt at the real bindfs location
// through an explicit config file instead of relying on GOT rebinding.
static NSString *KGAptPhysicalRoot(void) {
    NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome]
                                      : NSHomeDirectory();
    extern const char *KGBindfsMapPath(const char *, char *, size_t, int);
    char mappedRoot[2048];
    const char *mapped = KGBindfsMapPath("/var/jb", mappedRoot, sizeof(mappedRoot), 0);
    if (mapped && strcmp(mapped, "/var/jb") != 0) return [NSString stringWithUTF8String:mapped];
    return [[home stringByAppendingPathComponent:@"Documents"]
            stringByAppendingPathComponent:@"bindfs/var/jb"];
}

static BOOL KGAptWriteDpkgTablesConf(void) {
    NSString *root = KGAptPhysicalRoot();
    NSString *dir = [root stringByAppendingPathComponent:@"etc/apt/apt.conf.d"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *setupError = nil;
    if (![fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:&setupError]) {
        KGAPTPLog("[apt] cannot prepare apt.conf.d: %s\n", setupError.localizedDescription.UTF8String);
        return NO;
    }
    // apt expects the archive and list scratch directories to exist (dpkg normally maintains
    // them) and asks statvfs() about the archives directory before any download.
    for (NSString *sub in @[@"var/cache/apt/archives/partial", @"var/lib/apt/lists/partial"]) {
        NSString *d = [root stringByAppendingPathComponent:sub];
        if (![fm createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:&setupError]) {
            KGAPTPLog("[apt] cannot prepare working directory: %s\n", setupError.localizedDescription.UTF8String);
            return NO;
        }
    }

    NSString *body = [NSString stringWithFormat:
        @"// Generated by KAGURA on launch: apt streams the dpkg tables with libc++ ifstream,\n"
        @"// whose open() bypasses the /var/jb path mapping.\n"
        @"Dir::dpkg::cputable \"%@/usr/share/dpkg/cputable\";\n"
        @"Dir::dpkg::tupletable \"%@/usr/share/dpkg/tupletable\";\n"
        @"Dir::dpkg::triplettable \"%@/usr/share/dpkg/triplettable\";\n"
        @"// Declared here so apt does not have to ask dpkg for the architecture tuple, which\n"
        @"// costs a fork+exec round trip before any network work starts.\n"
        @"APT::Architecture \"iphoneos-arm64\";\n"
        @"APT::Architectures { \"iphoneos-arm64\"; };\n"
        @"// Decompressing an index runs the store method, which shells out to xz/gzip -- not\n"
        @"// possible in-process yet, so ask for the plain index (dists list it unconditionally).\n"
        @"Acquire::IndexTargets::deb::Packages::CompressionTypes \"uncompressed\";\n"
        @"Acquire::IndexTargets::deb::Sources::CompressionTypes \"uncompressed\";\n"
        @"// Translations are separate index targets that need the same decompressor.\n"
        @"Acquire::Languages \"none\";\n",
        root, root, root];
    NSString *path = [dir stringByAppendingPathComponent:@"00-sbhost.conf"];
    if ([body writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&setupError]) {
        KGAPTPLog("[apt] wrote %s\n", path.UTF8String);
        return YES;
    }
    KGAPTPLog("[apt] failed to write %s: %s\n", path.UTF8String, setupError.localizedDescription.UTF8String);
    return NO;
}

// apt's libc++ file calls bypass the bindfs GOT rebinds on iOS 27. Give apt a complete
// physical-root configuration instead: every Dir entry points into the host bindfs tree,
// which the extension can read through the host Documents bookmark. APT_CONFIG is set
// before any in-process apt run; buildGuestEnv also forwards it to apt's children.
static NSString *KGAptWriteAptConfig(void) {
    NSString *root = KGAptPhysicalRoot();
    NSString *path = [KGAptStageDir() stringByAppendingPathComponent:@"apt.conf"];
    NSString *r = [root stringByAppendingString:@"/"];
    NSString *body = [NSString stringWithFormat:
        @"// Generated by KAGURA: physical bindfs root for in-process apt.\n"
        @"Dir \"%@\";\n"
        @"Dir::Etc::sourcelist \"%@etc/apt/sources.list\";\n"
        @"Dir::Etc::sourceparts \"%@etc/apt/sources.list.d\";\n"
        @"Dir::Etc::main \"%@etc/apt/apt.conf\";\n"
        @"Dir::Etc::parts \"%@etc/apt/apt.conf.d\";\n"
        @"Dir::Etc::trusted \"%@etc/apt/trusted.gpg\";\n"
        @"Dir::Etc::trustedparts \"%@etc/apt/trusted.gpg.d\";\n"
        @"Dir::State::status \"%@var/lib/dpkg/status\";\n"
        @"Dir::State::lists \"%@var/lib/apt/lists\";\n"
        @"Dir::State::extended_states \"%@var/lib/apt/extended_states\";\n"
        @"Dir::Cache \"%@var/cache/apt\";\n"
        @"Dir::Cache::archives \"%@var/cache/apt/archives\";\n"
        @"Dir::Cache::pkgcache \"\";\n"
        @"Dir::Cache::srcpkgcache \"\";\n"
        @"Dir::Log \"%@var/log/apt\";\n"
        @"Dir::Bin::dpkg \"/var/jb/usr/bin/dpkg\";\n"
        @"Dir::Bin::dpkg-deb \"/var/jb/usr/bin/dpkg-deb\";\n"
        @"Dir::Bin::methods \"%@/usr/libexec/apt/methods\";\n"
        @"Dir::dpkg::cputable \"%@/usr/share/dpkg/cputable\";\n"
        @"Dir::dpkg::tupletable \"%@/usr/share/dpkg/tupletable\";\n"
        @"Dir::dpkg::triplettable \"%@/usr/share/dpkg/triplettable\";\n"
        @"APT::Architecture \"iphoneos-arm64\";\n"
        @"APT::Architectures { \"iphoneos-arm64\"; };\n"
        @"Acquire::IndexTargets::deb::Packages::CompressionTypes \"uncompressed\";\n"
        @"Acquire::IndexTargets::deb::Sources::CompressionTypes \"uncompressed\";\n"
        @"Acquire::Languages \"none\";\n",
        r, r, r, r, r, r, r, r, r, r, r, r, r, root, root, root, root];
    NSError *error = nil;
    if (![body writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error]) {
        KGAPTPLog("[apt] failed to write %s: %s\n", path.UTF8String, error.localizedDescription.UTF8String);
        return nil;
    }
    setenv("APT_CONFIG", path.fileSystemRepresentation, 1);
    KGAPTPLog("[apt] APT_CONFIG=%s\n", path.UTF8String);
    return path;
}

// apt asks ischroot(1) whether it is running inside a chroot; there is no such binary here and
// the sandbox cannot spawn one, so answer in-process. Exit 1 = "not a chroot".
static int KGAptIsChrootMain(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    KGAPTPLog("[apt] ischroot -> 1 (not a chroot)\n");
    return 1;
}

// Minimal dpkg update-alternatives used by maintainer scripts (gawk's postinst).
// It creates/updates the requested alternative symlink; registration metadata is
// not needed for the in-process environment.
static int KGAptUpdateAlternativesMain(int argc, char **argv, char **envp) {
    (void)envp;
    extern const char *KGBindfsMapPath(const char *, char *, size_t, int);
    if (argc >= 6 && !strcmp(argv[1], "--install")) {
        const char *link = argv[2], *path = argv[4];
        char linkMap[2048], pathMap[2048];
        const char *l = KGBindfsMapPath(link, linkMap, sizeof(linkMap), 1);
        const char *p = KGBindfsMapPath(path, pathMap, sizeof(pathMap), 0);
        unlink(l);
        NSString *linkDir = [@(l) stringByDeletingLastPathComponent];
        [NSFileManager.defaultManager createDirectoryAtPath:linkDir withIntermediateDirectories:YES attributes:nil error:nil];
        const char *base = strrchr(p, '/');
        int rc = symlink(base ? base + 1 : p, l);
        KGAPTPLog("[apt] update-alternatives install %s -> %s rc=%d\n", l, p, rc);
        return rc == 0 ? 0 : 1;
    }
    KGAPTPLog("[apt] update-alternatives passthrough argc=%d\n", argc);
    return 0;
}

// dpkg-deb invokes `xz -dc` for data.tar.xz members. The appex has no executable
// process table, so run the same filter in-process through the liblzma already
// shipped beside apt. The stream struct is the public ABI of liblzma 5.
typedef struct {
    const uint8_t *next_in;
    size_t avail_in;
    uint64_t total_in;
    uint8_t *next_out;
    size_t avail_out;
    uint64_t total_out;
    const void *allocator;
    void *internal;
    void *reserved_ptr1;
    void *reserved_ptr2;
    void *reserved_ptr3;
    void *reserved_ptr4;
    uint64_t seek_pos;
    uint64_t reserved_int2;
    size_t reserved_int3;
    size_t reserved_int4;
    int reserved_enum1;
    int reserved_enum2;
} KGXZStream;

typedef int (*KGXZInit)(KGXZStream *, uint64_t, uint32_t);
typedef int (*KGXZCode)(KGXZStream *, int);
typedef void (*KGXZEnd)(KGXZStream *);

// The extension bundles and signs these libraries with its own identity.
// Loading from that immutable bundle avoids iOS rejecting executable code in
// the writable staging directory. Keep the staged path for imported payloads.
static void *KGAptOpenCompressionLibrary(NSString *name) {
    NSString *bundled = [[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"APTPayload"]
                         stringByAppendingPathComponent:name];
    void *handle = dlopen(bundled.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (handle) return handle;
    NSString *staged = [KGAptStageDir() stringByAppendingPathComponent:name];
    return dlopen(staged.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
}

static int KGAptXzMain(int argc, char **argv, char **envp) {
    (void)envp;
    const char *inputPath = NULL;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--version") || !strcmp(a, "-V")) {
            dprintf(1, "xz 5.4.6 (KAGURA in-process)\n");
            return 0;
        }
        if (!strcmp(a, "-d") || !strcmp(a, "--decompress") ||
            !strcmp(a, "-c") || !strcmp(a, "--stdout") ||
            !strcmp(a, "-q") || !strcmp(a, "--quiet") ||
            !strcmp(a, "-f") || !strcmp(a, "--force") ||
            !strncmp(a, "--threads", 9) || !strncmp(a, "-T", 2))
            continue;
        if (a[0] != '-') inputPath = a;
    }
    void *handle = KGAptOpenCompressionLibrary(@"lzmasbh.5.dylib");
    if (!handle) {
        dprintf(2, "xz: cannot load liblzma: %s\n", dlerror());
        return 1;
    }
    KGXZInit init = (KGXZInit)dlsym(handle, "lzma_auto_decoder");
    KGXZCode code = (KGXZCode)dlsym(handle, "lzma_code");
    KGXZEnd end = (KGXZEnd)dlsym(handle, "lzma_end");
    if (!init || !code || !end) {
        dprintf(2, "xz: liblzma symbols missing\n");
        dlclose(handle);
        return 1;
    }
    int inFd = 0;
    if (inputPath && strcmp(inputPath, "-") != 0) {
        char mapped[2048];
        extern const char *KGBindfsMapPath(const char *, char *, size_t, int);
        inFd = open(KGBindfsMapPath(inputPath, mapped, sizeof(mapped), 0), O_RDONLY);
        if (inFd < 0) {
            dprintf(2, "xz: cannot open %s\n", inputPath);
            dlclose(handle);
            return 1;
        }
    }
    KGXZStream stream;
    memset(&stream, 0, sizeof(stream));
    int rc = init(&stream, UINT64_MAX, 0);
    if (rc != 0) {
        dprintf(2, "xz: decoder initialization failed (%d)\n", rc);
        if (inFd > 0) close(inFd);
        dlclose(handle);
        return 1;
    }
    uint8_t inbuf[65536], outbuf[65536];
    int eof = 0, finished = 0, result = 0;
    while (!finished) {
        if (stream.avail_in == 0 && !eof) {
            ssize_t n = read(inFd, inbuf, sizeof(inbuf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) eof = 1;
            else { stream.next_in = inbuf; stream.avail_in = (size_t)n; }
        }
        stream.next_out = outbuf;
        stream.avail_out = sizeof(outbuf);
        int r = code(&stream, eof ? 3 /* LZMA_FINISH */ : 0 /* LZMA_RUN */);
        size_t produced = sizeof(outbuf) - stream.avail_out;
        size_t off = 0;
        while (off < produced) {
            ssize_t w = write(1, outbuf + off, produced - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { result = 1; finished = 1; break; }
            off += (size_t)w;
        }
        if (r == 1 /* LZMA_STREAM_END */) finished = 1;
        else if (r != 0 && r != 2 && r != 3 && r != 4) {
            dprintf(2, "xz: decompression failed (%d)\n", r);
            result = 1;
            finished = 1;
        } else if (eof && stream.avail_in == 0 && produced == 0 && r == 0) {
            // Prevent a malformed/truncated stream from spinning forever.
            dprintf(2, "xz: truncated stream\n");
            result = 1;
            finished = 1;
        }
        if (finished) break;
    }
    end(&stream);
    if (inFd > 0) close(inFd);
    dlclose(handle);
    return result;
}

// dpkg-deb shells out to `zstd -d` for zstd-compressed .deb members. There is no
// zstd executable in the sandbox, so provide the same stdin/stdout contract from
// the real libzstd already shipped in the apt payload.
typedef struct { const void *src; size_t size; size_t pos; } KGZIn;
typedef struct { void *dst; size_t size; size_t pos; } KGZOut;
static int KGAptZstdMain(int argc, char **argv, char **envp) {
    (void)envp;
    int decompress = 1, toStdout = 0;
    const char *inputPath = NULL;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-d") || !strcmp(a, "--decompress")) decompress = 1;
        else if (!strcmp(a, "-z") || !strcmp(a, "--compress")) decompress = 0;
        else if (!strcmp(a, "-c") || !strcmp(a, "--stdout")) toStdout = 1;
        else if (!strcmp(a, "-q") || !strcmp(a, "--quiet") || !strcmp(a, "-f") || !strcmp(a, "--force")) continue;
        else if (!strcmp(a, "--version") || !strcmp(a, "-V")) { dprintf(1, "zstd 1.5.5 (KAGURA in-process)\n"); return 0; }
        else if (a[0] != '-') inputPath = a;
    }
    if (!decompress) { dprintf(2, "zstd: only decompression is supported\n"); return 1; }
    void *handle = KGAptOpenCompressionLibrary(@"zstdsbh.1.dylib");
    if (!handle) { dprintf(2, "zstd: cannot load libzstd: %s\n", dlerror()); return 1; }
    typedef void *(*Create)(void);
    typedef size_t (*Free)(void *);
    typedef size_t (*Init)(void *);
    typedef size_t (*Decompress)(void *, KGZOut *, KGZIn *);
    typedef unsigned (*IsError)(size_t);
    typedef const char *(*ErrorName)(size_t);
    Create create = (Create)dlsym(handle, "ZSTD_createDStream");
    Free freeD = (Free)dlsym(handle, "ZSTD_freeDStream");
    Init init = (Init)dlsym(handle, "ZSTD_initDStream");
    Decompress decompressStream = (Decompress)dlsym(handle, "ZSTD_decompressStream");
    IsError isError = (IsError)dlsym(handle, "ZSTD_isError");
    ErrorName errorName = (ErrorName)dlsym(handle, "ZSTD_getErrorName");
    if (!create || !freeD || !init || !decompressStream || !isError || !errorName) {
        dlclose(handle); dprintf(2, "zstd: libzstd symbols missing\n"); return 1;
    }
    int inFd = 0, outFd = 1;
    if (inputPath && strcmp(inputPath, "-") != 0) {
        char mapped[2048];
        extern const char *KGBindfsMapPath(const char *, char *, size_t, int);
        inFd = open(KGBindfsMapPath(inputPath, mapped, sizeof(mapped), 0), O_RDONLY);
        if (inFd < 0) { dprintf(2, "zstd: cannot open %s\n", inputPath); dlclose(handle); return 1; }
    }
    (void)toStdout;
    void *stream = create();
    if (!stream || isError(init(stream))) { if (stream) freeD(stream); if (inFd > 0) close(inFd); dlclose(handle); return 1; }
    unsigned char inBuf[65536], outBuf[65536];
    int result = 0;
    for (;;) {
        ssize_t n = read(inFd, inBuf, sizeof(inBuf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        KGZIn in = { inBuf, (size_t)n, 0 };
        while (in.pos < in.size) {
            KGZOut out = { outBuf, sizeof(outBuf), 0 };
            size_t remaining = decompressStream(stream, &out, &in);
            if (isError(remaining)) { dprintf(2, "zstd: %s\n", errorName(remaining)); result = 1; goto done; }
            size_t offset = 0;
            while (offset < out.pos) {
                ssize_t w = write(outFd, outBuf + offset, out.pos - offset);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { result = 1; goto done; }
                offset += (size_t)w;
            }
        }
    }
done:
    freeD(stream);
    if (inFd > 0) close(inFd);
    dlclose(handle);
    return result;
}

void KGAPTPayloadInstall(void) {
    static int installed = 0;
    if (installed) return;
    // Registration is a no-op before the bridge initializes; the diagnostic
    // probe path called this before the early bridge start and then could not
    // find apt-get in the registry.
    KGExecBridgeStart();
    if (!KGAptStage()) return;
    if (!KGAptWriteDpkgTablesConf()) return;
    if (!KGAptWriteAptConfig()) return;
    installed = 1;
    KGAPTMethodsInstall();

    static const char *aptGetPaths[] = {
        "/var/jb/usr/bin/apt-get", "/usr/bin/apt-get", "/bin/apt-get",
    };
    static const char *aptPaths[] = {
        "/var/jb/usr/bin/apt", "/usr/bin/apt", "/bin/apt",
    };
    for (size_t i = 0; i < sizeof(aptGetPaths) / sizeof(aptGetPaths[0]); i++)
        KGExecBridgeRegister(aptGetPaths[i], (void *)KGAptGetEntry);
    for (size_t i = 0; i < sizeof(aptPaths) / sizeof(aptPaths[0]); i++)
        KGExecBridgeRegister(aptPaths[i], (void *)KGAptEntry);

    static const char *aptConfigPaths[] = {
        "/var/jb/usr/bin/apt-config", "/usr/bin/apt-config", "/bin/apt-config",
    };
    for (size_t i = 0; i < sizeof(aptConfigPaths) / sizeof(aptConfigPaths[0]); i++)
        KGExecBridgeRegister(aptConfigPaths[i], (void *)KGAptConfigEntry);
    static const char *ischrootPaths[] = {
        "/usr/bin/ischroot", "/usr/sbin/ischroot",
        "/var/jb/usr/bin/ischroot", "/var/jb/usr/sbin/ischroot",
    };
    for (size_t i = 0; i < sizeof(ischrootPaths) / sizeof(ischrootPaths[0]); i++)
        KGExecBridgeRegister(ischrootPaths[i], (void *)KGAptIsChrootMain);
    static const char *zstdPaths[] = {
        "/var/jb/usr/bin/zstd", "/var/jb/bin/zstd", "/usr/bin/zstd", "/bin/zstd",
    };
    for (size_t i = 0; i < sizeof(zstdPaths) / sizeof(zstdPaths[0]); i++)
        KGExecBridgeRegister(zstdPaths[i], (void *)KGAptZstdMain);
    static const char *xzPaths[] = {
        "/var/jb/usr/bin/xz", "/var/jb/bin/xz", "/usr/bin/xz", "/bin/xz",
    };
    for (size_t i = 0; i < sizeof(xzPaths) / sizeof(xzPaths[0]); i++)
        KGExecBridgeRegister(xzPaths[i], (void *)KGAptXzMain);
    static const char *altPaths[] = {
        "/var/jb/usr/bin/update-alternatives", "/var/jb/usr/sbin/update-alternatives",
        "/usr/bin/update-alternatives", "/usr/sbin/update-alternatives",
    };
    for (size_t i = 0; i < sizeof(altPaths) / sizeof(altPaths[0]); i++)
        KGExecBridgeRegister(altPaths[i], (void *)KGAptUpdateAlternativesMain);
    static const char *gpgvPaths[] = {
        "/var/jb/usr/bin/gpgv", "/usr/bin/gpgv", "/bin/gpgv",
    };
    for (size_t i = 0; i < sizeof(gpgvPaths) / sizeof(gpgvPaths[0]); i++)
        KGExecBridgeRegister(gpgvPaths[i], (void *)KGGpgvEntry);
    static const char *verifyPaths[] = {
        "/var/jb/usr/bin/kagura-gpgv-verify", "/usr/bin/kagura-gpgv-verify",
    };
    for (size_t i = 0; i < sizeof(verifyPaths) / sizeof(verifyPaths[0]); i++)
        KGExecBridgeRegister(verifyPaths[i], (void *)KGGpgvVerifyMain);
    KGAPTPLog("[apt] registered in-process apt-get/apt/ischroot/gpgv\n");
    if (KGRGetenv("KAGURA_GPGV_PROBE")) KGGpgvProbe();
}


// ---------------------------------------------------------------------------------------------
// Hang diagnostics: if a command is still running after a while, dump every thread's PC chain.
// Sandboxed iOS gives us no sample(1), and a hung watchdog kill leaves no usable log behind.
// ---------------------------------------------------------------------------------------------
static void KGAptWatchdogLog(const char *fmt, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    char p[600];
    snprintf(p, sizeof(p), "%s/watchdog.log", NSTemporaryDirectory().fileSystemRepresentation ?: "/tmp");
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) { write(fd, line, (size_t)n); close(fd); }
}

static void KGAptExitCanary(void) {
    KGAptWatchdogLog("[apt] atexit: process is exiting\n");
}

static void *KGAptWatchdog(void *arg) {
    int seconds = (int)(intptr_t)arg;
    KGAptWatchdogLog("[apt] watchdog thread alive, sleeping %ds\n", seconds);
    sleep((unsigned)seconds);
    KGAptWatchdogLog("[apt] watchdog: still running after %ds, dumping threads\n", seconds);
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return NULL;
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        arm_thread_state64_t st;
        mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], ARM_THREAD_STATE64, (thread_state_t)&st, &sc) != KERN_SUCCESS)
            continue;
        uint64_t pc = arm_thread_state64_get_pc(st);
        uint64_t fp = arm_thread_state64_get_fp(st);
        Dl_info di = {0};
        dladdr((void *)pc, &di);
        const char *bn = di.dli_fname ? strrchr(di.dli_fname, '/') : NULL;
        KGAptWatchdogLog("[apt]   thread %u pc=%p %s+%ld\n", i, (void *)pc, bn ? bn + 1 : "?",
                   di.dli_fbase ? (long)(pc - (uint64_t)di.dli_fbase) : -1L);
        for (int d = 0; d < 10 && fp > 0x1000; d++) {
            uint64_t *frame = (uint64_t *)fp;
            uint64_t ret = frame[1];
            uint64_t next = frame[0];
            Dl_info r = {0};
            dladdr((void *)ret, &r);
            const char *rb = r.dli_fname ? strrchr(r.dli_fname, '/') : NULL;
            KGAptWatchdogLog("[apt]     #%d %p %s+%ld\n", d, (void *)ret, rb ? rb + 1 : "?",
                       r.dli_fbase ? (long)(ret - (uint64_t)r.dli_fbase) : -1L);
            if (next <= fp) break;
            fp = next;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, sizeof(thread_t) * count);
    return NULL;
}

static void KGAptStartWatchdog(int seconds) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &attr, KGAptWatchdog, (void *)(intptr_t)seconds);
    pthread_attr_destroy(&attr);
}

// Diagnostic: what do libapt-pkg's call sites actually point at? A hook that is installed but
// bypassed looks very different from a slot that was rewritten to garbage.
static void KGAptDumpForkSlot(const char *tag) {
    void *forkHook = KGExecBridgeDebugHook("fork");
    void *ieHook = KGExecBridgeDebugHook("ie_execv");
    KGAPTPLog("[apt] %s hooks: h_fork=%p h_ie_execv=%p ie_execv=%p fork=%p\n", tag, forkHook, ieHook,
               dlsym(RTLD_DEFAULT, "ie_execv"), dlsym(RTLD_DEFAULT, "fork"));
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "libapt-pkg.6.0")) continue;
        uintptr_t base = (uintptr_t)_dyld_get_image_header(i);
        void *forkSlot = *(void **)(base + 0x1a46e0);
        void *ieSlot = *(void **)(base + 0x1a4858);
        KGAPTPLog("[apt] %s slot: base=%p fork=%p ie_execv=%p\n", tag, (void *)base, forkSlot, ieSlot);
    }
}

void KGAPTPayloadProbe(void) {
    // Capture into a file, not a pipe: apt's run emits far more than a pipe buffer worth of
    // tracing, and a full pipe would block whichever thread writes next (guest or host).
    char outPath[700];
    snprintf(outPath, sizeof(outPath), "%s/Documents/apt-probe.out",
             g_sbhHostHome[0] ? g_sbhHostHome : "/tmp");
    int saved1 = dup(1), saved2 = dup(2);
    int ofd = open(outPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ofd < 0) {
        close(saved1); close(saved2);
        return;
    }
    dup2(ofd, 1);
    dup2(ofd, 2);
    close(ofd);
    // apt's std::clog diagnostics go through stdio; unbuffered stderr keeps the capture file
    // truthful even when apt is wedged (buffered lines never reached disk and hid the hang).
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    const char *cmd = KGRGetenv("KAGURA_APT_PROBE");
    char argbuf[1024];
    snprintf(argbuf, sizeof(argbuf), "%s", (cmd && strcmp(cmd, "1") != 0) ? cmd : "--version");
    char parsebuf[1024];
    snprintf(parsebuf, sizeof(parsebuf), "%s", argbuf);
    char *argv[64] = { (char *)"apt-get" };
    int argc = 1;
    // Accept either spaces or '|' so a command with spaces can be passed through
    // environments (devicectl env values are easier to quote this way).
    for (char *tok = strtok(parsebuf, " \t|"); tok && argc < 63; tok = strtok(NULL, " \t|"))
        argv[argc++] = tok;
    argv[argc] = NULL;

    extern char **environ;
    // Diagnostic: run the acquire method as a standalone guest (no apt, no fork). It reads
    // stdin, which is /dev/null here, so it exits after printing its capabilities banner.
    if (strncmp(argbuf, "methodtest", 10) == 0) {
        char *ma[] = { (char *)"/var/jb/usr/libexec/apt/methods/https", NULL };
        int ms = KGExecBridgeRunSync("/var/jb/usr/libexec/apt/methods/https", ma, environ);
        KGAPTPLog("[apt] methodtest status=%d\n", ms);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        struct stat mb;
        long long mbytes = (stat(outPath, &mb) == 0) ? (long long)mb.st_size : -1;
        KGAPTPLog("[apt] methodtest bytes=%lld\n", mbytes);
        return;
    }
    if (strncmp(argbuf, "dpkg|", 5) == 0) {
        char *dargv[64] = { (char *)"dpkg" };
        int dargc = 1;
        char *rest = argbuf + 5;
        for (char *tok = strtok(rest, "|"); tok && dargc < 63; tok = strtok(NULL, "|"))
            dargv[dargc++] = tok;
        dargv[dargc] = NULL;
        int dst = KGExecBridgeRunSync("/var/jb/usr/bin/dpkg", dargv, environ);
        KGAPTPLog("[apt] dpkg probe status=%d", dst);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        return;
    }
    if (strncmp(argbuf, "bash|", 5) == 0) {
        char *bargv[] = { (char *)"bash", (char *)"-c", argbuf + 5, NULL };
        char *benv[] = {
            (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/local/bin:/var/jb/bin:/var/jb/usr/sbin",
            (char *)"HOME=/var/mobile",
            (char *)"TERM=xterm-256color",
            (char *)"BASH_ENV=",
            (char *)"ENV=",
            NULL
        };
        char opath[700], epath[700];
        snprintf(opath, sizeof(opath), "%s/Documents/bash-probe.out",
                 g_sbhHostHome[0] ? g_sbhHostHome : "/tmp");
        snprintf(epath, sizeof(epath), "%s/Documents/bash-probe.err",
                 g_sbhHostHome[0] ? g_sbhHostHome : "/tmp");
        int ofd = open(opath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int efd = open(epath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int bst = KGExecBridgeRunCaptured("/var/jb/bin/bash", bargv, benv, ofd, efd);
        if (ofd >= 0) close(ofd);
        if (efd >= 0) close(efd);
        KGAPTPLog("[apt] bash probe status=%d", bst);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        return;
    }
    if (strncmp(argbuf, "rm|", 3) == 0) {
        extern const char *KGBindfsMapPath(const char *, char *, size_t, int);
        char mapped[2048];
        const char *path = KGBindfsMapPath(argbuf + 3, mapped, sizeof(mapped), 0);
        int removed = unlink(path);
        KGAPTPLog("[apt] probe rm %s -> %d errno=%d", argbuf + 3, removed, errno);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        return;
    }
    // Sileo's performOperations shape: apt-get with APT::Status-Fd=5 and
    // APT::Keep-Fds::=6, spawned through the bridge's file-action path and with pipes
    // on stdout/stderr/5/6 exactly as Sileo does. This tests the status-fd plumbing
    // without needing a guest image.
    if (strncmp(argbuf, "queue|", 6) == 0) {
        char *qargv[64] = { (char *)"apt-get" };
        int qargc = 1;
        for (char *tok = strtok(argbuf + 6, "|"); tok && qargc < 63; tok = strtok(NULL, "|"))
            qargv[qargc++] = tok;
        qargv[qargc] = NULL;
        int p[4][2]; BOOL pipeOK = YES;
        for (int i = 0; i < 4; i++) if (pipe(p[i]) != 0) pipeOK = NO;
        if (!pipeOK) { KGAPTPLog("[apt] queue pipe failed errno=%d", errno); return; }
        int savedOut = dup(1), savedErr = dup(2);
        posix_spawn_file_actions_t fa;
        KGExecBridgeFaInit(&fa);
        KGExecBridgeFaAddDup2(&fa, p[0][1], 1);
        KGExecBridgeFaAddDup2(&fa, p[1][1], 2);
        KGExecBridgeFaAddDup2(&fa, p[2][1], 5);
        KGExecBridgeFaAddDup2(&fa, p[3][1], 6);
        for (int i = 0; i < 4; i++) {
            KGExecBridgeFaAddClose(&fa, p[i][0]);
            KGExecBridgeFaAddClose(&fa, p[i][1]);
        }
        pid_t qpid = 0;
        int rc = KGExecBridgePosixSpawn(&qpid, "/var/jb/usr/bin/apt-get", &fa, NULL, qargv, environ);
        KGExecBridgeFaDestroy(&fa);
        for (int i = 0; i < 4; i++) close(p[i][1]);
        const char *names[] = { "stdout", "stderr", "status", "keep" };
        dispatch_group_t readers = dispatch_group_create();
        for (int i = 0; i < 4; i++) {
            int fd = p[i][0];
            char path[700];
            snprintf(path, sizeof(path), "%s/Documents/apt-queue-%s.out",
                     g_sbhHostHome[0] ? g_sbhHostHome : "/tmp", names[i]);
            char *pathCopy = strdup(path);
            dispatch_group_enter(readers);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                int out = open(pathCopy, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                char buf[4096];
                while (1) {
                    ssize_t n = read(fd, buf, sizeof(buf));
                    if (n <= 0) break;
                    if (out >= 0) write(out, buf, (size_t)n);
                }
                if (out >= 0) close(out);
                close(fd);
                free(pathCopy);
                dispatch_group_leave(readers);
            });
        }
        int qstatus = 0;
        if (rc == 0) KGExecBridgeWaitPid(qpid, &qstatus, 0);
        dispatch_group_wait(readers, DISPATCH_TIME_FOREVER);
        if (savedOut >= 0) { dup2(savedOut, 1); close(savedOut); }
        if (savedErr >= 0) { dup2(savedErr, 2); close(savedErr); }
        fflush(stdout); fflush(stderr);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        char statusPath[700];
        snprintf(statusPath, sizeof(statusPath), "%s/Documents/apt-queue-status.out",
                 g_sbhHostHome[0] ? g_sbhHostHome : "/tmp");
        struct stat ss;
        long long sbytes = (stat(statusPath, &ss) == 0) ? (long long)ss.st_size : -1;
        KGAPTPLog("[apt] queue rc=%d status=%d statusfd=%lld", rc, qstatus, sbytes);
        return;
    }
    KGAptLoadMain("apt-get");   // make sure the payload images exist before probing their slots
    KGAptDumpForkSlot("before");
    atexit(KGAptExitCanary);
    KGAptStartWatchdog(15);
    int st = KGExecBridgeRunSync("/var/jb/usr/bin/apt-get", argv, environ);
    fflush(stdout);
    fflush(stderr);
    KGAptDumpForkSlot("after");

    dup2(saved1, 1);
    dup2(saved2, 2);
    close(saved1);
    close(saved2);

    struct stat sb;
    long long bytes = (stat(outPath, &sb) == 0) ? (long long)sb.st_size : -1;
    KGAPTPLog("[apt] argv=[%s] status=%d bytes=%lld -> %s\n", argbuf, st, bytes, outPath);
}
