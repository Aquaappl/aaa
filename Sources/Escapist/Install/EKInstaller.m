// Escapist — installing the jailbreak userland, as a jailbreak app does on a device, but into
// Escapist's own container:
//
//   1. download OwnGoal Stripe's roothide bootstrap and unpack it into a new .jbroot-<RAND>
//   2. put Escapist's roothideinit.dylib in place of the bootstrap's (it names this jbroot)
//   3. sign every program and library with the user's certificate
//   4. run the bootstrap's first-run script (users, shells, postinsts)
//   5. add the package sources, apt-get update
//   6. install the package managers (Zebra, Sileo) and the tweak loader (ellekit, PreferenceLoader)
//
// Nothing of the bootstrap or the packages is part of Escapist: everything is downloaded from
// its publishers at install time.
#import "EKInstaller.h"
#import "EKTar.h"
#import "../Kernel/EKKernel.h"
#import "../Kernel/EKPaths.h"
#import "../Kernel/EKSigner.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKApps.h"
#include "../../Shared/EKProtocol.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static NSString *const kBootstrapURL = @"https://stripe.owngoal.dev/bootstraps/1900/bootstrap-iphoneos-arm64e.tar.zst";
// Zebra, Sileo and libkrw0-dummy for roothide are files in the roothide Bootstrap app's repository
// (MIT), not in any apt repository; taken at a fixed commit.
static NSString *const kRoothideFiles = @"https://raw.githubusercontent.com/roothide/Bootstrap/053072440b88c9533c43df8cdcceb693d7a78ba4/";
static NSString *const kOwnGoalRepo = @"https://apt.owngoal.dev/";

static NSString *const kSources =
    @"Types: deb\nURIs: https://apt.owngoal.dev/\nSuites: ./\nComponents:\nTrusted: yes\n\n"
     "Types: deb\nURIs: https://roothide.github.io/\nSuites: ./\nComponents:\nTrusted: yes\n";
static NSString *const kZebraSources =
    @"deb https://getzbra.com/repo/ ./\n"
     "deb https://stripe.owngoal.dev/ 1900 main\n"
     "deb https://apt.owngoal.dev/ ./\n"
     "deb https://roothide.github.io/ ./\n";

@implementation EKInstaller

+ (NSString *)markerPath { return [EKPaths.state stringByAppendingPathComponent:@"install.plist"]; }
+ (NSString *)installLogPath { return [EKPaths.logs stringByAppendingPathComponent:@"install.log"]; }
+ (NSString *)downloads
{
    NSString *d = [EKPaths.base stringByAppendingPathComponent:@"Downloads"];
    [NSFileManager.defaultManager createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
    return d;
}

+ (BOOL)isInstalled
{
    return EKPaths.jbroot != nil && [NSFileManager.defaultManager fileExistsAtPath:self.markerPath];
}

+ (NSDictionary *)installInfo
{
    return [NSDictionary dictionaryWithContentsOfFile:self.markerPath];
}

#pragma mark Helpers

static NSString *EKDownload(NSString *url, NSString *dest, void (^say)(NSString *))
{
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSString *err = nil;
    NSURLSessionConfiguration *cfg = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    cfg.timeoutIntervalForRequest = 60;
    cfg.timeoutIntervalForResource = 1800;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];
    NSURLSessionDownloadTask *task = [session downloadTaskWithURL:[NSURL URLWithString:url] completionHandler:^(NSURL *loc, NSURLResponse *resp, NSError *error) {
        NSInteger code = [resp isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        if (error) err = error.localizedDescription;
        else if (code != 200) err = [NSString stringWithFormat:@"HTTP %ld", (long)code];
        else {
            [NSFileManager.defaultManager removeItemAtPath:dest error:nil];
            NSError *e = nil;
            if (![NSFileManager.defaultManager moveItemAtURL:loc toURL:[NSURL fileURLWithPath:dest] error:&e]) err = e.localizedDescription;
        }
        dispatch_semaphore_signal(sem);
    }];
    [task resume];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    [session finishTasksAndInvalidate];
    if (err && say) say([NSString stringWithFormat:@"download %@: %@", url.lastPathComponent, err]);
    return err;
}

// The .deb URL of `pkg` in a flat repository's package list (apt.owngoal.dev gives some packages
// an absolute Filename, which apt cannot fetch, so the host downloads those itself).
static NSString *EKDebURL(NSString *list, NSString *base, NSString *pkg)
{
    for (NSString *stanza in [list componentsSeparatedByString:@"\n\n"]) {
        NSString *name = nil, *file = nil, *arch = nil;
        for (NSString *line in [stanza componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Package: "]) name = [line substringFromIndex:9];
            else if ([line hasPrefix:@"Filename: "]) file = [line substringFromIndex:10];
            else if ([line hasPrefix:@"Architecture: "]) arch = [line substringFromIndex:14];
        }
        if (![name isEqualToString:pkg] || file.length == 0) continue;
        if (![arch isEqualToString:@"iphoneos-arm64e"] && ![arch isEqualToString:@"all"]) continue;
        if ([file hasPrefix:@"https://"] || [file hasPrefix:@"http://"]) return file;
        while ([file hasPrefix:@"./"]) file = [file substringFromIndex:2];
        return [base stringByAppendingString:file];
    }
    return nil;
}

static void EKMkdir(NSString *path, mode_t mode)
{
    [NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    chmod(path.fileSystemRepresentation, mode);
}

static NSString *EKRun(NSArray *argv, NSTimeInterval timeout)
{
    return [EKKernel.shared runCommand:argv timeout:timeout];
}

// exit 126/127 from the runtime itself: the program could not be loaded at all
static BOOL EKCouldNotRun(NSString *output)
{
    return [output containsString:@"[exit 126]"] || [output containsString:@"[exit 127]"];
}

#pragma mark Install

+ (void)installWithProgress:(void (^)(NSString *))progress completion:(void (^)(BOOL, NSString *))completion
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableString *log = [NSMutableString string];
        NSString *logPath = self.installLogPath;
        void (^say)(NSString *) = ^(NSString *line) {
            [log appendFormat:@"%@\n", line];
            [log writeToFile:logPath atomically:NO encoding:NSUTF8StringEncoding error:nil];
            EKLog(@"install: %@", [line componentsSeparatedByString:@"\n"].firstObject);
            if (progress) dispatch_async(dispatch_get_main_queue(), ^{ progress(line); });
        };
        BOOL ok = [self runInstall:say];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(ok, ok ? @"Installed" : @"Install failed (see the log)"); });
    });
}

+ (BOOL)runInstall:(void (^)(NSString *))say
{
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDate *t0 = NSDate.date;
    NSMutableArray<NSString *> *problems = [NSMutableArray array];
    if (!EKSigner.shared.hasCertificate) { say(@"No certificate: import one first."); return NO; }
    if (EKPaths.jbroot) { say(@"A bootstrap is already installed. Uninstall first to install again."); return NO; }
    say([NSString stringWithFormat:@"Escapist %@ — installing OwnGoal Stripe", [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev"]);

    // 1. bootstrap
    NSString *zst = [self.downloads stringByAppendingPathComponent:@"bootstrap-iphoneos-arm64e.tar.zst"];
    struct stat st;
    if (stat(zst.fileSystemRepresentation, &st) != 0 || st.st_size < 1024 * 1024) {
        say(@"Downloading the bootstrap…");
        if (EKDownload(kBootstrapURL, zst, say)) return NO;
    } else {
        say(@"Using the bootstrap downloaded before.");
    }
    NSString *jb = [EKPaths makeNewJBRoot];
    EKMkdir(jb, 0755);
    say([NSString stringWithFormat:@"Unpacking into %@…", jb.lastPathComponent]);
    NSUInteger entries = 0;
    NSString *err = EKExtractTarFile(zst, jb, YES, jb, &entries, ^(NSUInteger n) {
        if (n % 5000 == 0) say([NSString stringWithFormat:@"  %lu entries", (unsigned long)n]);
    });
    if (err) {
        say([NSString stringWithFormat:@"Unpacking failed: %@", err]);
        [fm removeItemAtPath:jb error:nil];
        [fm removeItemAtPath:zst error:nil];
        return NO;
    }
    say([NSString stringWithFormat:@"Unpacked %lu entries.", (unsigned long)entries]);
    NSUInteger links = [EKPaths repairAbsoluteLinks];
    if (links) say([NSString stringWithFormat:@"Made %lu absolute links relative.", (unsigned long)links]);

    // 2. roothideinit
    NSString *ours = [NSBundle.mainBundle pathForResource:@"roothideinit" ofType:@"dylib"];
    NSString *theirs = [jb stringByAppendingPathComponent:@"usr/lib/roothideinit.dylib"];
    if (ours == nil) { say(@"roothideinit.dylib is missing from the app"); return NO; }
    [fm removeItemAtPath:theirs error:nil];
    [fm createDirectoryAtPath:theirs.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    if (![fm copyItemAtPath:ours toPath:theirs error:nil]) { say(@"cannot place roothideinit.dylib"); return NO; }

    // folders the bootstrap expects and the sandbox lacks
    for (NSString *d in @[ @"var/root", @"var/mobile", @"var/mobile/Library/Preferences", @"var/tmp", @"tmp", @"var/run", @"var/log", @"var/cache/escapist" ]) {
        EKMkdir([jb stringByAppendingPathComponent:d], [d hasSuffix:@"tmp"] ? 01777 : 0755);
    }
    for (NSString *d in @[ @"var/mobile", @"var/root", @"var/tmp", @"var/run", @"var/log" ]) {
        EKMkdir([EKPaths.rootfs stringByAppendingPathComponent:d], [d hasSuffix:@"tmp"] ? 01777 : 0755);
    }

    // 3. signing
    say(@"Signing programs and libraries (the first time takes a few minutes)…");
    NSMutableArray *errors = [NSMutableArray array];
    __block NSUInteger lastPct = 0;
    NSUInteger signedCount = [EKSigner.shared prepareTree:jb errors:errors progress:^(NSUInteger done, NSUInteger total) {
        NSUInteger pct = total ? done * 100 / total : 100;
        if (pct >= lastPct + 10) { lastPct = pct; say([NSString stringWithFormat:@"  %lu%% (%lu/%lu)", (unsigned long)pct, (unsigned long)done, (unsigned long)total]); }
    }];
    [EKSigner.shared flush];
    say([NSString stringWithFormat:@"Signed %lu files%@.", (unsigned long)signedCount,
         errors.count ? [NSString stringWithFormat:@", %lu failed (first: %@)", (unsigned long)errors.count, errors.firstObject] : @""]);

    // 4. first-run script
    say(@"Running the bootstrap's setup…");
    NSString *(^runSetup)(NSArray *, NSTimeInterval) = ^NSString *(NSArray *args, NSTimeInterval timeout) {
        NSString *result = EKRun(args, timeout);
        if ([result containsString:@"[shell failure:"] && ![problems containsObject:@"a setup shell died by signal"])
            [problems addObject:@"a setup shell died by signal"];
        return result;
    };
    NSString *prep = runSetup(@[ @"/bin/sh", @"-c", @"export NO_PASSWORD_PROMPT=1 RELAXIN_DEFAULT_PASSWORD=alpine; [ -f /prep_bootstrap.sh ] && /bin/sh /prep_bootstrap.sh 2>&1; printf '\\nprep:%s\\n' $?" ], 600);
    say(prep);
    if (EKCouldNotRun(prep) && ![prep containsString:@"prep:"]) {
        say(@"Stopped: the bootstrap's shell could not be started, so nothing else would work (guest.log in Logs says why). The unpacked bootstrap was removed; the download is kept for the next try.");
        [fm removeItemAtPath:jb error:nil];
        return NO;
    }
    [@"" writeToFile:[jb stringByAppendingPathComponent:@".procursus_strapped"] atomically:YES encoding:NSUTF8StringEncoding error:nil];

    // 5. sources
    say(@"Adding package sources…");
    [fm createDirectoryAtPath:[jb stringByAppendingPathComponent:@"etc/apt/sources.list.d"] withIntermediateDirectories:YES attributes:nil error:nil];
    [kSources writeToFile:[jb stringByAppendingPathComponent:@"etc/apt/sources.list.d/escapist.sources"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    // Zebra keeps its own list. Where depends on how it resolves its folder (jbroot, /var/mobile, or
    // its container), and with none there it writes its built-in defaults (roothide's procursus 5000,
    // which 404s, build 66985f23a146): put ours in all three, replacing any defaults left from before.
    NSString *zebraSub = @"Library/Application Support/xyz.willy.Zebra";
    for (NSString *home in @[ [jb stringByAppendingPathComponent:@"var/mobile"],
                              [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile"],
                              [EKPaths dataContainerForBundleID:@"xyz.willy.Zebra"] ]) {
        NSString *zebraDir = [home stringByAppendingPathComponent:zebraSub];
        [fm createDirectoryAtPath:zebraDir withIntermediateDirectories:YES attributes:nil error:nil];
        [kZebraSources writeToFile:[zebraDir stringByAppendingPathComponent:@"sources.list"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    say(@"apt-get update…");
    say(runSetup(@[ @"/bin/sh", @"-c", @"apt-get update 2>&1; echo update:$?" ], 900));

    // 6. packages
    NSMutableArray<NSArray<NSString *> *> *wanted = [NSMutableArray array];
    for (NSString *n in @[ @"libkrw0-dummy.deb", @"zebra.deb", @"sileo.deb" ]) [wanted addObject:@[ n, [kRoothideFiles stringByAppendingString:n] ]];
    NSString *listPath = [jb stringByAppendingPathComponent:@"var/lib/apt/lists/apt.owngoal.dev_._Packages"];
    NSString *list = [NSString stringWithContentsOfFile:listPath encoding:NSUTF8StringEncoding error:nil];
    if (list == nil) {
        NSString *pk = [self.downloads stringByAppendingPathComponent:@"owngoal-Packages"];
        if (!EKDownload([kOwnGoalRepo stringByAppendingString:@"Packages"], pk, say)) list = [NSString stringWithContentsOfFile:pk encoding:NSUTF8StringEncoding error:nil];
    }
    for (NSString *pkg in @[ @"ellekit", @"preferenceloader" ]) {
        NSString *url = list ? EKDebURL(list, kOwnGoalRepo, pkg) : nil;
        if (url) [wanted addObject:@[ [pkg stringByAppendingString:@".deb"], url ]];
        else say([NSString stringWithFormat:@"%@ is not in apt.owngoal.dev's list", pkg]);
    }
    NSString *cache = [jb stringByAppendingPathComponent:@"var/cache/escapist"];
    NSMutableArray<NSString *> *debs = [NSMutableArray array];
    for (NSArray<NSString *> *w in wanted) {
        say([NSString stringWithFormat:@"Downloading %@…", w[0]]);
        NSString *dest = [cache stringByAppendingPathComponent:w[0]];
        if (EKDownload(w[1], dest, say) == nil) [debs addObject:[@"/var/cache/escapist" stringByAppendingPathComponent:w[0]]];
    }
    if (debs.count) {
        say([NSString stringWithFormat:@"dpkg -i %@", [debs componentsJoinedByString:@" "]]);
        NSMutableArray *argv = [@[ @"/usr/bin/dpkg", @"-i" ] mutableCopy];
        [argv addObjectsFromArray:debs];
        NSString *dpkg = runSetup(argv, 900);
        say(dpkg);
        if (![dpkg containsString:@"[exit 0]"]) [problems addObject:@"dpkg -i did not finish"];
        NSString *fix = runSetup(@[ @"/bin/sh", @"-c", @"apt-get install -f -y 2>&1 | tail -20; echo fix:$?" ], 900);
        say(fix);
        if ([fix containsString:@"\nE: "]) [problems addObject:@"apt-get install -f reported errors"];
    }
    say(@"Signing what was installed…");
    NSUInteger more = [EKSigner.shared prepareTree:jb errors:nil progress:nil];
    [EKSigner.shared flush];
    say([NSString stringWithFormat:@"Signed %lu more files.", (unsigned long)more]);
    [EKApps.shared rescan];

    [@{ @"bootstrap": @"OwnGoal Stripe 1900", @"jbroot": jb.lastPathComponent, @"date": NSDate.date,
        @"build": [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev" } writeToFile:self.markerPath atomically:YES];
    if (![prep containsString:@"\nprep:0\n"] && ![prep containsString:@"\nprep:0\r\n"])
        [problems addObject:@"bootstrap setup did not report success"];

    if (problems.count)
        say([NSString stringWithFormat:@"Installed with problems (%@) — check the Logs before using it.", [problems componentsJoinedByString:@"; "]]);
    say([NSString stringWithFormat:@"Done in %.0f s. Terminal password for mobile: alpine (change it with passwd).", -t0.timeIntervalSinceNow]);
    return YES;
}

#pragma mark Uninstall

+ (void)uninstallWithCompletion:(void (^)(void))completion
{
    for (EKProcess *p in EKKernel.shared.allProcesses) if (p.pid > 1) [EKKernel.shared kill:p.pid signal:SIGKILL];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = NSFileManager.defaultManager;
        [EKPaths forgetJBRoot];
        for (NSString *d in @[ @"var/root", @"var/tmp", @"var/run", @"var/log", @"var/mobile/Containers" ]) {
            [fm removeItemAtPath:[EKPaths.rootfs stringByAppendingPathComponent:d] error:nil];
        }
        [fm removeItemAtPath:self.markerPath error:nil];
        [fm removeItemAtPath:[EKPaths.state stringByAppendingPathComponent:@"sigdb.plist"] error:nil];
        EKLog(@"install: uninstalled");
        [EKApps.shared rescan];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(); });
    });
}

#pragma mark SpringBoard

static BOOL EKValidSpringBoard(NSString *path)
{
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
    return [info[@"CFBundleIdentifier"] isEqual:@EK_SPRINGBOARD_ID] &&
           [info[@"CFBundleExecutable"] isEqual:@"SpringBoard"] &&
           [EKSigner isMachO:[path stringByAppendingPathComponent:@"SpringBoard"]];
}

+ (BOOL)ensureSpringBoard
{
    NSString *dest = EKPaths.springBoardBundle;
    NSString *tar = [NSBundle.mainBundle pathForResource:@"SpringBoard" ofType:@"tar"];
    if (!tar) { EKLog(@"springboard: not bundled"); return EKValidSpringBoard(dest); }
    NSString *build = [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev";
    NSString *stamp = [EKPaths.state stringByAppendingPathComponent:@"springboard.build"];
    NSString *have = [NSString stringWithContentsOfFile:stamp encoding:NSUTF8StringEncoding error:nil];
    if ([have isEqualToString:build] && EKValidSpringBoard(dest)) return YES;

    // Keep the installed home intact until the entire new archive has been checked.
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *tmp = [dest.stringByDeletingLastPathComponent stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *incoming = [tmp stringByAppendingPathComponent:dest.lastPathComponent];
    NSError *error = nil;
    if (![fm createDirectoryAtPath:tmp withIntermediateDirectories:YES attributes:nil error:&error]) {
        EKLog(@"springboard: %@", error);
        return NO;
    }
    NSString *err = EKExtractTarFile(tar, tmp, NO, nil, NULL, nil);
    if (!err && !EKValidSpringBoard(incoming)) err = @"invalid SpringBoard bundle";
    if (!err) {
        int moved = renamex_np(incoming.fileSystemRepresentation, dest.fileSystemRepresentation, RENAME_EXCL);
        if (moved < 0 && errno == EEXIST) moved = renamex_np(incoming.fileSystemRepresentation, dest.fileSystemRepresentation, RENAME_SWAP);
        if (moved < 0) err = [NSString stringWithFormat:@"cannot install SpringBoard: %s", strerror(errno)];
    }
    [fm removeItemAtPath:tmp error:nil];
    if (err) { EKLog(@"springboard: %@", err); return NO; }
    if (![build writeToFile:stamp atomically:YES encoding:NSUTF8StringEncoding error:&error]) EKLog(@"springboard: %@", error);
    EKLog(@"springboard: installed (%@)", build);
    return YES;
}

#pragma mark Packages and apps from Files

typedef struct archive archive_t;
typedef struct archive_entry archive_entry_t;

#define EK_ARCHIVE_OK    0
#define EK_ARCHIVE_EOF   1
#define EK_ARCHIVE_WARN  (-20)

/// Whether a link at `relDir` (inside the archive) pointing to `target` stays inside the archive.
/// Worked out on the names alone: comparing real paths fails when one side exists and the other does
/// not yet (only an existing path loses its /private), which turned links like Versions/Current away.
static BOOL EKLinkStaysInside(NSString *relDir, NSString *target)
{
    if (target.length == 0 || target.isAbsolutePath) return NO;
    NSInteger depth = 0;
    NSMutableArray *parts = [relDir.pathComponents mutableCopy];
    [parts addObjectsFromArray:target.pathComponents];
    for (NSString *c in parts) {
        if (c.length == 0 || [c isEqualToString:@"."] || [c isEqualToString:@"/"]) continue;
        if ([c isEqualToString:@".."]) { if (--depth < 0) return NO; }
        else depth++;
    }
    return YES;
}

static NSString *EKUnzip(NSString *zip, NSString *dest)
{
    static void *h;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ h = dlopen("/usr/lib/libarchive.2.dylib", RTLD_NOW); });
    if (h == NULL) return @"libarchive is not available";
    archive_t *(*read_new)(void) = dlsym(h, "archive_read_new");
    int (*support_zip)(archive_t *) = dlsym(h, "archive_read_support_format_zip");
    int (*open_file)(archive_t *, const char *, size_t) = dlsym(h, "archive_read_open_filename");
    int (*next)(archive_t *, archive_entry_t **) = dlsym(h, "archive_read_next_header");
    int (*data_block)(archive_t *, const void **, size_t *, int64_t *) = dlsym(h, "archive_read_data_block");
    int (*rfree)(archive_t *) = dlsym(h, "archive_read_free");
    // the UTF-8 names: the plain ones are converted to the locale (C here) and come with
    // ARCHIVE_WARN, or not at all, for names that are not ASCII
    const char *(*pathname)(archive_entry_t *) = dlsym(h, "archive_entry_pathname_utf8") ?: dlsym(h, "archive_entry_pathname");
    unsigned (*filetype)(archive_entry_t *) = dlsym(h, "archive_entry_filetype");
    unsigned (*perm)(archive_entry_t *) = dlsym(h, "archive_entry_perm");
    const char *(*symlinkTarget)(archive_entry_t *) = dlsym(h, "archive_entry_symlink_utf8") ?: dlsym(h, "archive_entry_symlink");
    const char *(*errstr)(archive_t *) = dlsym(h, "archive_error_string");
    if (!read_new || !support_zip || !open_file || !next || !data_block || !rfree || !pathname || !filetype) return @"libarchive lacks what is needed";
    archive_t *a = read_new();
    if (!a) return @"cannot allocate archive reader";
    support_zip(a);
    if (open_file(a, zip.fileSystemRepresentation, 1 << 16) != 0) { NSString *e = @(errstr ? errstr(a) ?: "open failed" : "open failed"); rfree(a); return e; }
    NSFileManager *fm = NSFileManager.defaultManager;
    archive_entry_t *e = NULL;
    NSString *err = nil;
    int status;
    BOOL warned = NO;
    // ARCHIVE_WARN is not the end: the entry is there (libarchive warns about names it could not
    // convert, for one). Stopping at it used to leave the app half extracted.
    while ((status = next(a, &e)) == EK_ARCHIVE_OK || status == EK_ARCHIVE_WARN) {
        if (status == EK_ARCHIVE_WARN && !warned) {
            warned = YES;
            EKLog(@"import: libarchive warned (%s); going on", errstr ? errstr(a) ?: "?" : "?");
        }
        NSString *rel = @(pathname(e) ?: "");
        if (rel.length == 0 || [rel.pathComponents containsObject:@".."] || rel.isAbsolutePath) continue;
        NSString *path = [dest stringByAppendingPathComponent:rel];
        unsigned type = filetype(e);
        NSString *parent = path.stringByDeletingLastPathComponent;
        // Each import owns its empty staging directory. Never use an archived link as
        // a parent when materializing a later entry.
        NSString *ancestor = parent;
        struct stat st;
        while (ancestor.length > dest.length) {
            if (lstat(ancestor.fileSystemRepresentation, &st) == 0 && !S_ISDIR(st.st_mode)) {
                err = [NSString stringWithFormat:@"invalid parent directory for %@", rel];
                break;
            }
            ancestor = ancestor.stringByDeletingLastPathComponent;
        }
        if (err) break;
        NSError *failure = nil;
        if (![fm createDirectoryAtPath:parent withIntermediateDirectories:YES attributes:nil error:&failure]) {
            err = failure.localizedDescription;
            break;
        }
        if (type == 0040000) {
            if (![fm createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:&failure]) { err = failure.localizedDescription; break; }
            continue;
        }
        if (type == 0120000) {
            const char *target = symlinkTarget ? symlinkTarget(e) : NULL;
            NSString *link = target ? [NSString stringWithUTF8String:target] : nil;
            if (!EKLinkStaysInside(rel.stringByDeletingLastPathComponent, link) ||
                symlink(target, path.fileSystemRepresentation) != 0) { err = [NSString stringWithFormat:@"cannot create link %@ -> %@", rel, link ?: @"?"]; break; }
            continue;
        }
        int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd < 0) { err = [NSString stringWithFormat:@"cannot write %@: %s", rel, strerror(errno)]; break; }
        const void *buf;
        size_t size;
        int64_t off;
        while ((status = data_block(a, &buf, &size, &off)) == EK_ARCHIVE_OK || status == EK_ARCHIVE_WARN) {
            const uint8_t *cursor = buf;
            while (size) {
                ssize_t written = pwrite(fd, cursor, size, off);
                if (written < 0 && errno == EINTR) continue;
                if (written <= 0) { err = [NSString stringWithFormat:@"write %@: %s", rel, written ? strerror(errno) : "no progress"]; break; }
                cursor += written;
                off += written;
                size -= (size_t)written;
            }
            if (err) break;
        }
        if (!err && status != EK_ARCHIVE_EOF) err = @(errstr ? errstr(a) ?: "archive data error" : "archive data error");
        if (!err && perm && fchmod(fd, (perm(e) & 0777) | 0600) != 0) err = [NSString stringWithFormat:@"chmod %@: %s", rel, strerror(errno)];
        if (close(fd) != 0 && !err) err = [NSString stringWithFormat:@"close %@: %s", rel, strerror(errno)];
        if (err) break;
    }
    if (!err && status != EK_ARCHIVE_EOF) err = @(errstr ? errstr(a) ?: "archive header error" : "archive header error");
    rfree(a);
    return err;
}

static BOOL gImportNeedsRespring;

/// A command's output into kernel.log, a line at a time (the last 40), for the Logs.
static void EKLogOutput(NSString *what, NSString *out)
{
    NSArray *lines = [out componentsSeparatedByString:@"\n"];
    if (lines.count > 40) lines = [lines subarrayWithRange:NSMakeRange(lines.count - 40, 40)];
    for (NSString *l in lines) if (l.length) EKLog(@"import: %@ | %@", what, l);
}

/// The packages apt says it cannot get ("Depends: X but it is not installable").
static NSArray<NSString *> *EKMissingDependencies(NSString *out)
{
    NSMutableOrderedSet *names = [NSMutableOrderedSet orderedSet];
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"(?:Pre-)?Depends: ([^ ]+)(?: \\([^)]*\\))? but it is not (?:installable|available|going to be installed)"
                                                                        options:0 error:nil];
    for (NSTextCheckingResult *m in [re matchesInString:out options:0 range:NSMakeRange(0, out.length)]) {
        [names addObject:[out substringWithRange:[m rangeAtIndex:1]]];
    }
    NSRegularExpression *re2 = [NSRegularExpression regularExpressionWithPattern:@"Package '?([^ ']+)'? has no installation candidate" options:0 error:nil];
    for (NSTextCheckingResult *m in [re2 matchesInString:out options:0 range:NSMakeRange(0, out.length)]) {
        [names addObject:[out substringWithRange:[m rangeAtIndex:1]]];
    }
    return names.array;
}

+ (BOOL)takeImportNeedsRespring
{
    BOOL r = gImportNeedsRespring;
    gImportNeedsRespring = NO;
    return r;
}

// Names, sizes and dates of a folder's files: whether anything in it changed.
static NSString *EKTreeStamp(NSString *dir)
{
    NSMutableString *stamp = [NSMutableString string];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *n in [[fm contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
        NSDictionary *a = [fm attributesOfItemAtPath:[dir stringByAppendingPathComponent:n] error:nil];
        [stamp appendFormat:@"%@ %llu %f\n", n, a.fileSize, a.fileModificationDate.timeIntervalSince1970];
    }
    return stamp;
}

+ (void)importFile:(NSURL *)url progress:(void (^)(NSString *))progress completion:(void (^)(BOOL, NSString *))completion
{
    // one at a time: imports share the jbroot, dpkg's lock and the signer
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("org.aquaappl.escapist.import", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0)); });
    dispatch_async(queue, ^{
        __block NSString *lastMessage = nil;
        void (^say)(NSString *) = ^(NSString *l) {
            if (![l hasPrefix:@"$ "]) lastMessage = l;
            EKLog(@"import: %@", [l componentsSeparatedByString:@"\n"].firstObject);
            if (progress) dispatch_async(dispatch_get_main_queue(), ^{ progress(l); });
        };
        BOOL access = [url startAccessingSecurityScopedResource];
        BOOL ok = [self importPath:url.path say:say];
        if (access) [url stopAccessingSecurityScopedResource];
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(ok, ok ? @"Done" : (lastMessage ?: @"Failed (see the log)")); });
    });
}

+ (BOOL)importPath:(NSString *)src say:(void (^)(NSString *))say
{
    NSString *jb = EKPaths.jbroot;
    if (jb == nil) { say(@"Install the bootstrap first."); return NO; }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *ext = src.pathExtension.lowercaseString;
    if ([ext isEqualToString:@"deb"]) {
        NSString *dest = [jb stringByAppendingPathComponent:[@"var/cache/escapist" stringByAppendingPathComponent:src.lastPathComponent]];
        [fm createDirectoryAtPath:dest.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
        [fm removeItemAtPath:dest error:nil];
        if (![fm copyItemAtPath:src toPath:dest error:nil]) { say(@"cannot copy the package"); return NO; }
        NSString *virtualPath = [@"/var/cache/escapist" stringByAppendingPathComponent:src.lastPathComponent];
        NSString *tweaks = [jb stringByAppendingPathComponent:@"usr/lib/TweakInject"];
        NSString *tweaksBefore = EKTreeStamp(tweaks);
        // apt, as Sileo and Zebra do: the dependencies are resolved before anything is unpacked
        // (dpkg -i followed by apt-get -f could take the package out again when a dependency
        // cannot be had). dpkg -i stays as the way when apt refuses the file itself.
        // an earlier install that was cut off (Escapist closed, a hang) leaves dpkg "interrupted",
        // and apt refuses everything until it is finished
        EKRun(@[ @"/usr/bin/dpkg", @"--configure", @"-a" ], 300);
        NSString *out = EKRun(@[ @"/usr/bin/apt-get", @"install", @"-y", @"--allow-downgrades", @"--reinstall", virtualPath ], 600);
        say(out);
        BOOL ok = [out hasSuffix:@"[exit 0]\n"];
        // apt's own words go to the log too (only the command line did, and the reason was lost:
        // BoldersReborn, build a7029b94e8c1)
        if (!ok) EKLogOutput(@"apt-get", out);
        NSArray<NSString *> *missing = ok ? @[] : EKMissingDependencies(out);
        if (missing.count) {
            // dpkg -i would unpack it and apt-get -f would take it out again for the same reason
            say([NSString stringWithFormat:@"%@ needs %@, which apt cannot install from the package sources (no source has it, or it needs something no source has). Add a source that has %@ in Sileo or Zebra, then import it again.",
                 src.lastPathComponent, [missing componentsJoinedByString:@", "], missing.count == 1 ? @"it" : @"them"]);
            [fm removeItemAtPath:dest error:nil];
            return NO;
        }
        if (!ok) {
            say(@"apt-get could not install it; dpkg -i instead");
            NSString *dpkgOut = EKRun(@[ @"/usr/bin/dpkg", @"-i", virtualPath ], 600);
            say(dpkgOut);
            ok = [dpkgOut hasSuffix:@"[exit 0]\n"];
            if (!ok) EKLogOutput(@"dpkg -i", dpkgOut);
            NSString *fixOut = EKRun(@[ @"/usr/bin/apt-get", @"install", @"-f", @"-y" ], 600);
            ok = ok && [fixOut hasSuffix:@"[exit 0]\n"];
            say(fixOut);
            EKLogOutput(@"apt-get -f", fixOut);
        }
        [EKSigner.shared prepareTree:jb errors:nil progress:nil];
        [EKSigner.shared flush];
        [EKApps.shared rescan];
        // a tweak came, went or changed: the processes it is for need to start again (Sileo
        // offers a respring for the same reason)
        if (![EKTreeStamp(tweaks) isEqualToString:tweaksBefore]) { say(@"tweaks changed: respring"); gImportNeedsRespring = YES; }
        if (!ok) say(@"Package installation could not be confirmed. Check Logs for dpkg and apt errors.");
        return ok;
    }
    if ([ext isEqualToString:@"ipa"] || [ext isEqualToString:@"tipa"]) {
        // each import unpacks in a folder of its own (several picked at once ran together and
        // emptied each other's folder: YouTube's widget extension came out cut short, build 7a2ff058b10f)
        NSString *tmp = [EKPaths.base stringByAppendingPathComponent:[@"Downloads/ipa-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        [fm removeItemAtPath:tmp error:nil];
        [fm createDirectoryAtPath:tmp withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *err = EKUnzip(src, tmp);
        if (err) { [fm removeItemAtPath:tmp error:nil]; say(err); return NO; }
        NSString *payload = [tmp stringByAppendingPathComponent:@"Payload"];
        NSString *app = nil;
        for (NSString *n in [fm contentsOfDirectoryAtPath:payload error:nil]) {
            if (![n.pathExtension isEqualToString:@"app"]) continue;
            if (app) { [fm removeItemAtPath:tmp error:nil]; say(@"Multiple apps in Payload."); return NO; }
            app = n;
        }
        if (app == nil) { [fm removeItemAtPath:tmp error:nil]; say(@"No app in Payload."); return NO; }
        NSString *dest = [jb stringByAppendingPathComponent:[@"Applications" stringByAppendingPathComponent:app]];
        NSString *incoming = [payload stringByAppendingPathComponent:app];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[incoming stringByAppendingPathComponent:@"Info.plist"]];
        NSString *exe = info[@"CFBundleExecutable"];
        if (![info[@"CFBundleIdentifier"] isKindOfClass:NSString.class] || ![info[@"CFBundleIdentifier"] length] ||
            ![exe isKindOfClass:NSString.class] || !exe.length || ![exe isEqual:exe.lastPathComponent] ||
            ![EKSigner isMachO:[incoming stringByAppendingPathComponent:exe]]) {
            [fm removeItemAtPath:tmp error:nil];
            say(@"The IPA is missing a valid app identifier or executable.");
            return NO;
        }
        NSString *bid = info[@"CFBundleIdentifier"];
        if ([bid isEqual:@EK_SPRINGBOARD_ID] || [bid isEqual:@EK_LOADER_BUNDLE_ID]) {
            [fm removeItemAtPath:tmp error:nil];
            say(@"This identifier belongs to the home screen or loader.");
            return NO;
        }
        EKApp *installed = [EKApps.shared appWithID:bid];
        if (installed.path.length && ![installed.path isEqual:dest] && [fm fileExistsAtPath:installed.path]) {
            [fm removeItemAtPath:tmp error:nil];
            say([NSString stringWithFormat:@"This identifier is already installed as %@.", installed.path.lastPathComponent]);
            return NO;
        }
        int moved = renamex_np(incoming.fileSystemRepresentation, dest.fileSystemRepresentation, RENAME_EXCL);
        if (moved < 0 && errno == EEXIST) {
            NSDictionary *old = [NSDictionary dictionaryWithContentsOfFile:[dest stringByAppendingPathComponent:@"Info.plist"]];
            if (![old[@"CFBundleIdentifier"] isEqual:info[@"CFBundleIdentifier"]]) {
                [fm removeItemAtPath:tmp error:nil];
                say([NSString stringWithFormat:@"Cannot replace %@. Its app identifier does not match.", app]);
                return NO;
            }
            moved = renamex_np(incoming.fileSystemRepresentation, dest.fileSystemRepresentation, RENAME_SWAP);
        }
        if (moved < 0) {
            say([NSString stringWithFormat:@"cannot install %@: %s", app, strerror(errno)]);
            [fm removeItemAtPath:tmp error:nil];
            return NO;
        }
        [fm removeItemAtPath:tmp error:nil];
        NSMutableArray *errors = [NSMutableArray array];
        NSUInteger n = [EKSigner.shared prepareTree:dest errors:errors progress:nil];
        [EKSigner.shared flush];
        say([NSString stringWithFormat:@"%@: signed %lu files%@", app, (unsigned long)n, errors.count ? [NSString stringWithFormat:@" (%@)", errors.firstObject] : @""]);
        [EKApps.shared rescan];
        return errors.count == 0 || n > 0;
    }
    say(@"Choose a .deb, .ipa or .tipa file.");
    return NO;
}

@end
