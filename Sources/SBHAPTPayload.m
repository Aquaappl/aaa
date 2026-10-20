//
//  SBHAPTPayload.m
//  SBHost
//
//  apt-get/apt as in-process programs.
//
//  iOS denies fork/posix_spawn, so the bootstrap's apt binaries cannot be launched as processes.
//  They are shipped as MH_DYLIB images instead (Tools/apt/package-apt.sh: filetype 2 -> 6,
//  LC_LOAD_DYLINKER -> LC_ID_DYLIB, "@loader_path" rpath, every @rpath dependency copied next to
//  them, re-signed with the host identity) and dlopen()ed here. The exec bridge then routes any
//  spawn of /var/jb/usr/bin/apt-get or apt to their `main`, exactly like dpkg.
//

#import "SBHAPTPayload.h"
#import "KGRuntime.h"
#import "SBHAPTMethods.h"
#import "SBHExecBridge.h"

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

static void SBHAPTPLog(const char *fmt, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
    write(2, line, (size_t)n);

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

static NSString *SBHAptStageDir(void) {
    NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome]
                                      : NSHomeDirectory();
    return [[home stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:@"aptpayload"];
}

// Copy the bundled payload into the container once per payload version. The stamp is the payload
// binary's size plus modification time, because a rebuilt payload can keep the same byte count.
static BOOL SBHAptStage(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *hostBundle = SBHHostBundlePath();
    NSString *src = [(hostBundle ?: NSBundle.mainBundle.bundlePath)
                     stringByAppendingPathComponent:@"APTPayload"];
    NSString *srcBin = [src stringByAppendingPathComponent:@"apt-get"];
    NSDictionary *attrs = [fm attributesOfItemAtPath:srcBin error:nil];
    if (!attrs) {
        SBHAPTPLog("[apt] payload missing at %s\n", src.UTF8String);
        return NO;
    }

    NSString *dst = SBHAptStageDir();
    NSString *dstBin = [dst stringByAppendingPathComponent:@"apt-get"];
    NSString *stampPath = [[dst stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@".aptpayload.stamp"];
    NSString *want = [NSString stringWithFormat:@"%llu-%.0f",
                      [attrs[NSFileSize] unsignedLongLongValue],
                      [attrs[NSFileModificationDate] timeIntervalSince1970]];
    NSString *have = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    if (want && [want isEqualToString:have] && [fm fileExistsAtPath:dstBin]) return YES;

    [fm removeItemAtPath:dst error:nil];
    NSError *e = nil;
    if (![fm copyItemAtPath:src toPath:dst error:&e]) {
        SBHAPTPLog("[apt] staging failed: %s\n", (e.localizedDescription.UTF8String ?: "?"));
        return NO;
    }
    [want writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    SBHAPTPLog("[apt] staged payload -> %s\n", dst.UTF8String);
    return YES;
}

static void SBHAptRebindImages(void) {
    const char *stage = SBHAptStageDir().fileSystemRepresentation;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, stage)) continue;
        SBHExecBridgeRebindGuestImage((void *)_dyld_get_image_header(i));
        SBHAPTPLog("[apt] rebound spawn hooks in %s\n", name);
    }
}

static void *SBHAptLoadMain(const char *name) {
    NSString *path = [SBHAptStageDir() stringByAppendingPathComponent:
                      [NSString stringWithUTF8String:name]];
    void *h = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        SBHAPTPLog("[apt] dlopen %s failed: %s\n", path.UTF8String, dlerror());
        return NULL;
    }
    void *m = dlsym(h, "main");
    SBHAPTPLog("[apt] loaded %s handle=%p main=%p\n", name, h, m);
    SBHAptRebindImages();
    return m;
}

static int (*g_aptGetMain)(int, char **, char **);
static int (*g_aptMain)(int, char **, char **);
static int (*g_aptConfigMain)(int, char **, char **);

static int SBHAptGetEntry(int argc, char **argv, char **envp) {
    if (!g_aptGetMain) g_aptGetMain = (int (*)(int, char **, char **))SBHAptLoadMain("apt-get");
    if (!g_aptGetMain) return 100;
    return g_aptGetMain(argc, argv, envp);
}

static int SBHAptEntry(int argc, char **argv, char **envp) {
    if (!g_aptMain) g_aptMain = (int (*)(int, char **, char **))SBHAptLoadMain("apt");
    if (!g_aptMain) return 100;
    return g_aptMain(argc, argv, envp);
}

// Sileo's APT wrapper asks apt-config for the effective configuration before anything else.
static int SBHAptConfigEntry(int argc, char **argv, char **envp) {
    if (!g_aptConfigMain)
        g_aptConfigMain = (int (*)(int, char **, char **))SBHAptLoadMain("apt-config");
    if (!g_aptConfigMain) return 100;
    return g_aptConfigMain(argc, argv, envp);
}

// apt reads the dpkg CPU/tuple tables through std::ifstream, and libc++'s open() lives in the
// dyld shared cache, so path mapping never sees them. Point those three tables at the real
// bindfs location with a generated config file instead (apt.conf.d is read after APT_CONFIG).
static void SBHAptWriteDpkgTablesConf(void) {
    NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome]
                                      : NSHomeDirectory();
    NSString *root = [[home stringByAppendingPathComponent:@"Documents"]
                      stringByAppendingPathComponent:@"bindfs/var/jb"];
    NSString *dir = [root stringByAppendingPathComponent:@"etc/apt/apt.conf.d"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:dir]) {
        SBHAPTPLog("[apt] no apt.conf.d at %s\n", dir.UTF8String);
        return;
    }
    // apt expects the archive and list scratch directories to exist (dpkg normally maintains
    // them) and asks statvfs() about the archives directory before any download.
    for (NSString *sub in @[@"var/cache/apt/archives/partial", @"var/lib/apt/lists/partial"]) {
        NSString *d = [root stringByAppendingPathComponent:sub];
        if (![fm fileExistsAtPath:d])
            [fm createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
    }

    NSString *body = [NSString stringWithFormat:
        @"// Generated by SBHost on launch: apt streams the dpkg tables with libc++ ifstream,\n"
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
    if ([body writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil])
        SBHAPTPLog("[apt] wrote %s\n", path.UTF8String);
    else
        SBHAPTPLog("[apt] failed to write %s\n", path.UTF8String);
}

// apt asks ischroot(1) whether it is running inside a chroot; there is no such binary here and
// the sandbox cannot spawn one, so answer in-process. Exit 1 = "not a chroot".
static int SBHAptIsChrootMain(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    SBHAPTPLog("[apt] ischroot -> 1 (not a chroot)\n");
    return 1;
}

void SBHAPTPayloadInstall(void) {
    static int installed = 0;
    if (installed) return;
    if (!SBHAptStage()) return;
    installed = 1;
    SBHAptWriteDpkgTablesConf();
    SBHAPTMethodsInstall();

    static const char *aptGetPaths[] = {
        "/var/jb/usr/bin/apt-get", "/usr/bin/apt-get", "/bin/apt-get",
    };
    static const char *aptPaths[] = {
        "/var/jb/usr/bin/apt", "/usr/bin/apt", "/bin/apt",
    };
    for (size_t i = 0; i < sizeof(aptGetPaths) / sizeof(aptGetPaths[0]); i++)
        SBHExecBridgeRegister(aptGetPaths[i], (void *)SBHAptGetEntry);
    for (size_t i = 0; i < sizeof(aptPaths) / sizeof(aptPaths[0]); i++)
        SBHExecBridgeRegister(aptPaths[i], (void *)SBHAptEntry);

    static const char *aptConfigPaths[] = {
        "/var/jb/usr/bin/apt-config", "/usr/bin/apt-config", "/bin/apt-config",
    };
    for (size_t i = 0; i < sizeof(aptConfigPaths) / sizeof(aptConfigPaths[0]); i++)
        SBHExecBridgeRegister(aptConfigPaths[i], (void *)SBHAptConfigEntry);
    static const char *ischrootPaths[] = {
        "/usr/bin/ischroot", "/usr/sbin/ischroot",
        "/var/jb/usr/bin/ischroot", "/var/jb/usr/sbin/ischroot",
    };
    for (size_t i = 0; i < sizeof(ischrootPaths) / sizeof(ischrootPaths[0]); i++)
        SBHExecBridgeRegister(ischrootPaths[i], (void *)SBHAptIsChrootMain);
    SBHAPTPLog("[apt] registered in-process apt-get/apt/ischroot\n");
}


// ---------------------------------------------------------------------------------------------
// Hang diagnostics: if a command is still running after a while, dump every thread's PC chain.
// Sandboxed iOS gives us no sample(1), and a hung watchdog kill leaves no usable log behind.
// ---------------------------------------------------------------------------------------------
static void SBHAptWatchdogLog(const char *fmt, ...) {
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

static void SBHAptExitCanary(void) {
    SBHAptWatchdogLog("[apt] atexit: process is exiting\n");
}

static void *SBHAptWatchdog(void *arg) {
    int seconds = (int)(intptr_t)arg;
    SBHAptWatchdogLog("[apt] watchdog thread alive, sleeping %ds\n", seconds);
    sleep((unsigned)seconds);
    SBHAptWatchdogLog("[apt] watchdog: still running after %ds, dumping threads\n", seconds);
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
        SBHAptWatchdogLog("[apt]   thread %u pc=%p %s+%ld\n", i, (void *)pc, bn ? bn + 1 : "?",
                   di.dli_fbase ? (long)(pc - (uint64_t)di.dli_fbase) : -1L);
        for (int d = 0; d < 10 && fp > 0x1000; d++) {
            uint64_t *frame = (uint64_t *)fp;
            uint64_t ret = frame[1];
            uint64_t next = frame[0];
            Dl_info r = {0};
            dladdr((void *)ret, &r);
            const char *rb = r.dli_fname ? strrchr(r.dli_fname, '/') : NULL;
            SBHAptWatchdogLog("[apt]     #%d %p %s+%ld\n", d, (void *)ret, rb ? rb + 1 : "?",
                       r.dli_fbase ? (long)(ret - (uint64_t)r.dli_fbase) : -1L);
            if (next <= fp) break;
            fp = next;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, sizeof(thread_t) * count);
    return NULL;
}

static void SBHAptStartWatchdog(int seconds) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &attr, SBHAptWatchdog, (void *)(intptr_t)seconds);
    pthread_attr_destroy(&attr);
}

// Diagnostic: what do libapt-pkg's call sites actually point at? A hook that is installed but
// bypassed looks very different from a slot that was rewritten to garbage.
static void SBHAptDumpForkSlot(const char *tag) {
    void *forkHook = SBHExecBridgeDebugHook("fork");
    void *ieHook = SBHExecBridgeDebugHook("ie_execv");
    SBHAPTPLog("[apt] %s hooks: h_fork=%p h_ie_execv=%p ie_execv=%p fork=%p\n", tag, forkHook, ieHook,
               dlsym(RTLD_DEFAULT, "ie_execv"), dlsym(RTLD_DEFAULT, "fork"));
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "libapt-pkg.6.0")) continue;
        uintptr_t base = (uintptr_t)_dyld_get_image_header(i);
        void *forkSlot = *(void **)(base + 0x1a46e0);
        void *ieSlot = *(void **)(base + 0x1a4858);
        SBHAPTPLog("[apt] %s slot: base=%p fork=%p ie_execv=%p\n", tag, (void *)base, forkSlot, ieSlot);
    }
}

void SBHAPTPayloadProbe(void) {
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
    char *argv[64] = { (char *)"apt-get" };
    int argc = 1;
    for (char *tok = strtok(argbuf, " \t"); tok && argc < 63; tok = strtok(NULL, " \t"))
        argv[argc++] = tok;
    argv[argc] = NULL;

    extern char **environ;
    // Diagnostic: run the acquire method as a standalone guest (no apt, no fork). It reads
    // stdin, which is /dev/null here, so it exits after printing its capabilities banner.
    if (strncmp(argbuf, "methodtest", 10) == 0) {
        char *ma[] = { (char *)"/var/jb/usr/libexec/apt/methods/https", NULL };
        int ms = SBHExecBridgeRunSync("/var/jb/usr/libexec/apt/methods/https", ma, environ);
        SBHAPTPLog("[apt] methodtest status=%d\n", ms);
        dup2(saved1, 1); dup2(saved2, 2); close(saved1); close(saved2);
        struct stat mb;
        long long mbytes = (stat(outPath, &mb) == 0) ? (long long)mb.st_size : -1;
        SBHAPTPLog("[apt] methodtest bytes=%lld\n", mbytes);
        return;
    }
    SBHAptLoadMain("apt-get");   // make sure the payload images exist before probing their slots
    SBHAptDumpForkSlot("before");
    atexit(SBHAptExitCanary);
    SBHAptStartWatchdog(15);
    int st = SBHExecBridgeRunSync("/var/jb/usr/bin/apt-get", argv, environ);
    fflush(stdout);
    fflush(stderr);
    SBHAptDumpForkSlot("after");

    dup2(saved1, 1);
    dup2(saved2, 2);
    close(saved1);
    close(saved2);

    struct stat sb;
    long long bytes = (stat(outPath, &sb) == 0) ? (long long)sb.st_size : -1;
    SBHAPTPLog("[apt] argv=[%s] status=%d bytes=%lld -> %s\n", argbuf, st, bytes, outPath);
}

