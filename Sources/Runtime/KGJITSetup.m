#import "KGJITSetup.h"
#import "KGDarwinJIT.h"
#import "../Package/KGPackageGroup.h"
#import <objc/message.h>
#import <sys/syscall.h>
#import <unistd.h>

extern void CLOG(const char *format, ...);
extern void kg_brk_detach(void);

@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
@end

static NSExtension *gJITExtension;
static NSUUID *gJITRequest;
static NSUUID *gRuntimeRequest;
static int gLastHelperPID;
static NSUUID *gEnableRequest;
static NSString *gPairingPath;
static NSString *gScriptBase64;

@implementation KGJITSetup

+ (void)enableTargetPID:(int)pid {
    if (pid <= 0) return;
    NSString *home = NSHomeDirectory();
    gPairingPath = [home stringByAppendingPathComponent:@"Documents/StikJIT/pairingFile.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:gPairingPath])
        gPairingPath = [home stringByAppendingPathComponent:@"Documents/pairingFile.plist"];
    NSString *scriptPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:
        @"Frameworks/StikJIT.framework/universal.js"];
    NSData *script = [NSData dataWithContentsOfFile:scriptPath];
    gScriptBase64 = script.length ? [script base64EncodedStringWithOptions:0] : nil;
    [self startHelper:@"enable" targetPID:pid completion:nil];
}

+ (void)report:(NSString *)format, ... {
    va_list ap;
    va_start(ap, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:ap];
    va_end(ap);
    CLOG("[jit-setup] %s", message.UTF8String ?: "");
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-jit-setup.txt"];
    FILE *file = fopen(path.fileSystemRepresentation, "a");
    if (!file) return;
    fprintf(file, "%s\n", message.UTF8String ?: "");
    fclose(file);
}

+ (NSString *)statusPath {
    NSURL *group = KGPackageGroupURL();
    if (!group) return nil;
    NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
    [NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:YES attributes:nil error:nil];
    return [directory stringByAppendingPathComponent:@"status.txt"];
}

+ (uint32_t)csStatus {
    uint32_t status = 0;
    syscall(169 /* csops */, getpid(), 0 /* CS_OPS_STATUS */, &status, sizeof(status));
    return status;
}

+ (BOOL)startHelper:(NSString *)operation completion:(void (^)(BOOL))completion {
    return [self startHelper:operation targetPID:getpid() completion:completion];
}

+ (BOOL)startHelper:(NSString *)operation targetPID:(int)targetPID
         completion:(void (^)(BOOL))completion {
    NSError *error = nil;
    NSString *identifier = [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".LiveProcess"];
    NSExtension *extension = [NSExtension extensionWithIdentifier:identifier error:&error];
    if (!extension) {
        [self report:@"helper unavailable: %@", error.localizedDescription ?: @"-"];
        if (completion) completion(NO);
        return NO;
    }
    NSData *pairing = [NSData dataWithContentsOfFile:gPairingPath];
    if (!pairing.length) {
        [self report:@"pairing file missing at %@", gPairingPath];
        if (completion) completion(NO);
        return NO;
    }
    NSMutableDictionary *info = [@{
        @"jitHelper": @YES,
        @"jitOperation": operation,
        @"pairingData": pairing,
        @"jitTargetPID": @(targetPID),
        @"rsdPort": @0,
    } mutableCopy];
    if (gScriptBase64.length) info[@"jitScript"] = gScriptBase64;
    const char *traceProgram = getenv("KAGURA_JIT_TRACE_PROG");
    if (traceProgram && traceProgram[0])
        info[@"jitTraceProgram"] = @(traceProgram);
    NSExtensionItem *item = [NSExtensionItem new];
    item.userInfo = info;
    // Remove stale status before every operation.
    NSString *statusPath = [self statusPath];
    [NSFileManager.defaultManager removeItemAtPath:statusPath error:nil];
    [self report:@"launching helper %@ pairing=%lu script=%lu", operation,
        (unsigned long)pairing.length, (unsigned long)gScriptBase64.length];
    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *request) {
        if (!request) {
            [self report:@"helper %@ rejected", operation];
            if (completion) completion(NO);
            return;
        }
        gJITExtension = extension;
        gLastHelperPID = [extension pidForRequestIdentifier:request];
        if ([operation isEqualToString:@"runtime"]) gRuntimeRequest = request;
        else if ([operation isEqualToString:@"enable"]) gEnableRequest = request;
        else gJITRequest = request;
        [self report:@"helper %@ started pid=%d", operation,
            [extension pidForRequestIdentifier:request]];
        if (completion) completion(YES);
    }];
    return YES;
}

+ (void)waitForPrepare:(NSInteger)attempts completion:(void (^)(BOOL))completion {
    if (attempts <= 0) {
        [self report:@"prepare timed out"];
        if (completion) completion(NO);
        return;
    }
    NSString *status = [NSString stringWithContentsOfFile:[self statusPath]
        encoding:NSUTF8StringEncoding error:nil];
    status = [status stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([status hasPrefix:@"ready"]) {
        [self report:@"prepare ready"];
        if (completion) completion(YES);
        return;
    }
    if ([status hasPrefix:@"failed"] || [status hasPrefix:@"unreachable"]) {
        [self report:@"prepare error: %@", status];
        if (completion) completion(NO);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self waitForPrepare:attempts - 1 completion:completion];
    });
}

+ (void)waitForDebugger:(NSInteger)attempts completion:(void (^)(BOOL))completion {
    uint32_t status = [self csStatus];
    if ((status >> 28) & 1) {
        [self report:@"CS_DEBUGGED after %ld polls cs=%08x", (long)attempts, status];
        if (completion) completion(YES);
        return;
    }
    if (attempts <= 0) {
        NSString *helperStatus = [NSString stringWithContentsOfFile:[self statusPath]
            encoding:NSUTF8StringEncoding error:nil];
        [self report:@"debugger did not attach cs=%08x helper=%@", status, helperStatus ?: @"-"];
        if (completion) completion(NO);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self waitForDebugger:attempts - 1 completion:completion];
    });
}

+ (NSString *)runtimeRoot:(NSURL *)group {
    return [[group.path stringByAppendingPathComponent:@"var/jb"] copy];
}

+ (BOOL)prepareRuntimeRoot:(NSString *)root {
    NSFileManager *manager = NSFileManager.defaultManager;
    NSString *source = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    if (![manager fileExistsAtPath:source]) {
        [self report:@"prep: source missing %@", source];
        return NO;
    }
    NSArray<NSString *> *bins = @[@"dpkg", @"dpkg-deb", @"dpkg-query", @"dpkg-split",
                                  @"dpkg-divert", @"tar", @"bash", @"dash", @"rm", @"diff",
                                  @"apt-get", @"apt", @"apt-config", @"apt-cache",
                                  @"gpgv", @"gpg"];
    // Copy every library from the source tree: bash (maintainer scripts) needs
    // readline/history/ncursesw on top of dpkg's own dependencies.
    NSMutableArray<NSString *> *libs = [NSMutableArray array];
    NSString *sourceLib = [source stringByAppendingPathComponent:@"usr/lib"];
    for (NSString *name in [manager contentsOfDirectoryAtPath:sourceLib error:nil])
        if ([name hasSuffix:@".dylib"]) [libs addObject:name];
    for (NSString *directory in @[@"usr/bin", @"usr/lib", @"usr/libexec", @"usr/share",
                                  @"bin", @"tmp", @"var/lib", @"var/tmp/kgtest-root",
                                  @"etc", @"var/log"]) {
        [manager createDirectoryAtPath:[root stringByAppendingPathComponent:directory]
            withIntermediateDirectories:YES attributes:nil error:nil];
    }
    for (NSString *name in bins) {
        NSString *from = [source stringByAppendingPathComponent:[@"usr/bin" stringByAppendingPathComponent:name]];
        NSString *to = [root stringByAppendingPathComponent:[@"usr/bin" stringByAppendingPathComponent:name]];
        if (![manager fileExistsAtPath:from]) continue;
        [manager removeItemAtPath:to error:nil];
        if (![manager copyItemAtPath:from toPath:to error:nil]) {
            [self report:@"prep: bin %@ failed", name];
            return NO;
        }
    }
    for (NSString *name in libs) {
        NSString *from = [source stringByAppendingPathComponent:[@"usr/lib" stringByAppendingPathComponent:name]];
        NSString *to = [root stringByAppendingPathComponent:[@"usr/lib" stringByAppendingPathComponent:name]];
        if (![manager fileExistsAtPath:from]) continue;
        [manager removeItemAtPath:to error:nil];
        if (![manager copyItemAtPath:from toPath:to error:nil]) {
            [self report:@"prep: lib %@ failed", name];
            return NO;
        }
    }
    // apt needs its methods, the dpkg tables and its configuration (including
    // the Procursus keyring) inside the runtime root. etc/ssl carries the CA
    // bundle gnutls reads for the https method.
    for (NSString *relative in @[@"usr/libexec/apt", @"usr/share/dpkg", @"etc/apt",
                                 @"etc/ssl"]) {
        NSString *from = [source stringByAppendingPathComponent:relative];
        NSString *to = [root stringByAppendingPathComponent:relative];
        if (![manager fileExistsAtPath:from]) continue;
        [manager removeItemAtPath:to error:nil];
        NSError *copyError = nil;
        if (![manager copyItemAtPath:from toPath:to error:&copyError]) {
            [self report:@"prep: %@ failed: %@", relative, copyError.localizedDescription];
            return NO;
        }
    }
    for (NSString *relative in @[@"var/lib/apt/lists/partial",
                                  @"var/cache/apt/archives/partial",
                                  @"var/log/apt"]) {
        [manager createDirectoryAtPath:[root stringByAppendingPathComponent:relative]
            withIntermediateDirectories:YES attributes:nil error:nil];
    }
    // Keep lock files: locks belong to processes, not files, and unlinking an
    // active lock allows another helper to lock a different inode concurrently.
    for (NSString *relative in @[@"var/lib/apt/lists/partial",
                                  @"var/cache/apt/archives/partial"]) {
        [manager removeItemAtPath:[root stringByAppendingPathComponent:relative] error:nil];
    }
    for (NSString *relative in @[@"var/lib/apt/lists/partial",
                                  @"var/cache/apt/archives/partial"]) {
        [manager createDirectoryAtPath:[root stringByAppendingPathComponent:relative]
            withIntermediateDirectories:YES attributes:nil error:nil];
    }
    // The device tree's 00-sbhost.conf names absolute container paths from the
    // app's Documents tree; inside the runtime root use the virtual /var/jb
    // paths so the libc++ streams go through this tree.
    NSString *runtimeConf = [root stringByAppendingPathComponent:@"etc/apt/apt.conf.d/zz-runtime.conf"];
    [manager createDirectoryAtPath:[runtimeConf stringByDeletingLastPathComponent]
        withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *conf = [NSString stringWithFormat:
        @"// Generated by KAGURA for the JIT runtime root.\n"
         "Dir::State::status \"/var/jb/var/lib/dpkg/status\";\n"
         "Dir::State::extended_states \"/var/jb/var/lib/dpkg/extended_states\";\n"
         "Dir::dpkg::cputable \"/var/jb/usr/share/dpkg/cputable\";\n"
         "Dir::dpkg::tupletable \"/var/jb/usr/share/dpkg/tupletable\";\n"
         "Dir::dpkg::triplettable \"/var/jb/usr/share/dpkg/triplettable\";\n"
         "APT::Sandbox::User \"root\";\n"
         "Apt::Key::gpgvcommand \"/var/jb/usr/bin/gpgv\";\n"];
    // Opt-in only: the runtime's gpgv path cannot verify signatures yet, so a
    // diagnostic run may accept the repositories without authentication.
    if (getenv("KAGURA_APT_INSECURE"))
        conf = [conf stringByAppendingString:
            @"Acquire::AllowInsecureRepositories \"true\";\n"
             "APT::Get::AllowUnauthenticated \"true\";\n"];
    [conf writeToFile:runtimeConf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    // apt's gpgv method runs `apt-key --quiet --readonly verify --status-fd FD
    // sig data`. The real apt-key is a shell script that needs grep/awk/sed/gpg
    // and `apt-config shell`, none of which this runtime provides; these shims
    // translate that single invocation into gpgv over every shipped keyring.
    NSString *aptKeyPath = [root stringByAppendingPathComponent:@"usr/bin/apt-key"];
    NSString *verifyPath = [root stringByAppendingPathComponent:@"usr/bin/kagura-gpgv-verify"];
    NSString *aptKeyScript =
        @"#!/bin/sh\n"
         "# KAGURA shim: apt's gpgv method calls this with --verify arguments.\n"
         "exec /var/jb/usr/bin/kagura-gpgv-verify \"$@\"\n";
    NSString *verifyScript =
        @"#!/bin/sh\n"
         "# KAGURA shim: turn apt-key's verify invocation into gpgv over every\n"
         "# keyring the runtime ships.\n"
         "fd=\n"
         "while [ $# -gt 0 ]; do\n"
         "    case $1 in\n"
         "        --status-fd) fd=$2; shift 2 ;;\n"
         "        --quiet|--readonly) shift ;;\n"
         "        verify) shift ;;\n"
         "        *) break ;;\n"
         "    esac\n"
         "done\n"
         "sig=$1\n"
         "data=$2\n"
         "shift 2\n"
         "set -- --status-fd \"$fd\"\n"
         "for key in /var/jb/etc/apt/trusted.gpg.d/*.gpg /var/jb/etc/apt/trusted.gpg; do\n"
         "    if [ -f \"$key\" ]; then set -- \"$@\" --keyring \"$key\"; fi\n"
         "done\n"
         "exec /var/jb/usr/bin/gpgv \"$@\" \"$sig\" \"$data\"\n";
    [aptKeyScript writeToFile:aptKeyPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [verifyScript writeToFile:verifyPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [manager setAttributes:@{NSFilePosixPermissions: @0755}
               ofItemAtPath:aptKeyPath error:nil];
    [manager setAttributes:@{NSFilePosixPermissions: @0755}
               ofItemAtPath:verifyPath error:nil];
    // dash is the POSIX shell the Procursus scripts expect and needs only
    // libedit, while bash drags in readline/history/ncurses.
    NSString *shell = [root stringByAppendingPathComponent:@"bin/sh"];
    [manager removeItemAtPath:shell error:nil];
    NSString *dash = [root stringByAppendingPathComponent:@"usr/bin/dash"];
    [manager createSymbolicLinkAtPath:shell
                  withDestinationPath:[manager fileExistsAtPath:dash]
                                      ? @"../usr/bin/dash" : @"../usr/bin/bash"
                                 error:nil];
    NSString *bashLink = [root stringByAppendingPathComponent:@"bin/bash"];
    NSString *bash = [root stringByAppendingPathComponent:@"usr/bin/bash"];
    if (![manager attributesOfItemAtPath:bashLink error:nil] &&
        [manager fileExistsAtPath:bash] &&
        ![manager createSymbolicLinkAtPath:bashLink
                      withDestinationPath:@"../usr/bin/bash" error:nil]) {
        [self report:@"prep: cannot link /bin/bash"];
        return NO;
    }
    // dpkg unpacks into the instdir; it must exist before the run.
    NSString *instdir = [root stringByAppendingPathComponent:@"var/tmp/kgtest-root"];
    [manager removeItemAtPath:instdir error:nil];
    [manager createDirectoryAtPath:instdir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *adminSource = [source stringByAppendingPathComponent:@"var/lib/dpkg"];
    NSString *admin = [root stringByAppendingPathComponent:@"var/lib/dpkg"];
    if (![manager fileExistsAtPath:admin] && [manager fileExistsAtPath:adminSource]) {
        if (![manager copyItemAtPath:adminSource toPath:admin error:nil]) {
            [self report:@"prep: dpkg admin failed"];
            return NO;
        }
    }
    if (![manager createDirectoryAtPath:admin withIntermediateDirectories:YES
                              attributes:nil error:nil]) return NO;
    NSString *statusPath = [admin stringByAppendingPathComponent:@"status"];
    if (![manager fileExistsAtPath:statusPath] &&
        ![@"\n" writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:nil])
        return NO;
    // Procursus dpkg hard-codes Library/dpkg. Never replace an existing tree:
    // it may contain another database or a pending recovery journal.
    NSString *library = [root stringByAppendingPathComponent:@"Library"];
    NSString *legacy = [library stringByAppendingPathComponent:@"dpkg"];
    if (![manager createDirectoryAtPath:library withIntermediateDirectories:YES
                              attributes:nil error:nil]) return NO;
    NSDictionary *attributes = [manager attributesOfItemAtPath:legacy error:nil];
    if (attributes) {
        NSString *target = [manager destinationOfSymbolicLinkAtPath:legacy error:nil];
        if (![target isEqualToString:@"../var/lib/dpkg"]) {
            [self report:@"prep: conflicting dpkg database at %@; refusing to replace it", legacy];
            return NO;
        }
    } else if (![manager createSymbolicLinkAtPath:legacy
                            withDestinationPath:@"../var/lib/dpkg" error:nil]) {
        [self report:@"prep: cannot link dpkg admin directory"];
        return NO;
    }
    return YES;
}

+ (void)runRuntimeProbe {
    NSURL *group = KGPackageGroupURL();
    if (!group) {
        [self report:@"runtime: no app group"];
        return;
    }
    NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
    [NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *root = [self runtimeRoot:group];
    if (![self prepareRuntimeRoot:root]) {
        [self report:@"runtime: cannot prepare %@", root];
        return;
    }
    NSString *aptMarker = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/StikJIT/kg-apt"];
    BOOL apt = [NSFileManager.defaultManager fileExistsAtPath:aptMarker];
    NSString *aptArguments = @"update";
    if (apt) {
        NSString *contents = [NSString stringWithContentsOfFile:aptMarker
            encoding:NSUTF8StringEncoding error:nil];
        contents = [contents stringByTrimmingCharactersInSet:
            NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (contents.length) aptArguments = [contents componentsSeparatedByCharactersInSet:
            NSCharacterSet.newlineCharacterSet].firstObject;
    }
    NSString *deb = [group.path stringByAppendingPathComponent:@"test.deb"];
    NSString *installDeb = [group.path stringByAppendingPathComponent:@"install-test.deb"];
    NSString *installSource = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/StikJIT/kg-install-test.deb"];
    BOOL install = [NSFileManager.defaultManager fileExistsAtPath:installSource];
    if (install) {
        [NSFileManager.defaultManager removeItemAtPath:installDeb error:nil];
        install = [NSFileManager.defaultManager copyItemAtPath:installSource toPath:installDeb error:nil];
    }
    if (!install) {
        NSArray<NSString *> *candidates = @[
            [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/StikJIT/kg-test.deb"],
            [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/StikJIT/test.deb"]];
        for (NSString *candidate in candidates) {
            if ([NSFileManager.defaultManager fileExistsAtPath:candidate]) {
                [NSFileManager.defaultManager removeItemAtPath:deb error:nil];
                [NSFileManager.defaultManager copyItemAtPath:candidate toPath:deb error:nil];
                break;
            }
        }
    }
    BOOL unpack = !apt && !install && [NSFileManager.defaultManager fileExistsAtPath:deb];
    // dpkg's maintainer-script chroot needs root; the runtime already maps
    // /var/jb, so run the script chrootless with the guest root as instdir.
    NSString *arguments = apt
        ? aptArguments
        : install
        ? [NSString stringWithFormat:@"--admindir=%@/var/lib/dpkg --instdir=%@ --force-script-chrootless -i %@",
                                     root, root, installDeb]
        : unpack
        ? [NSString stringWithFormat:@"--admindir=%@/var/lib/dpkg --instdir=%@/var/tmp/kgtest-root --unpack %@",
                                     root, root, deb]
        : @"-l";
    [arguments writeToFile:[directory stringByAppendingPathComponent:@"runtime.args"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSString *program = apt ? [root stringByAppendingPathComponent:@"usr/bin/apt-get"]
                            : [root stringByAppendingPathComponent:@"usr/bin/dpkg"];
    [program writeToFile:[directory stringByAppendingPathComponent:@"runtime.macho"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    for (NSString *name in @[@"runtime.go", @"runtime.pid", @"runtime.status",
                             @"kagura-darwin-jit.txt"]) {
        [NSFileManager.defaultManager removeItemAtPath:
            [directory stringByAppendingPathComponent:name] error:nil];
    }
    [self report:@"runtime: root=%@ apt=%d install=%d unpack=%d", root, apt, install, unpack];
    [self startHelper:@"runtime" targetPID:0 completion:^(BOOL started) {
        if (!started) return;
        int helperPID = gLastHelperPID;
        [self report:@"runtime: helper pid=%d", helperPID];
        if (helperPID <= 0) return;
        [self startHelper:@"enable" targetPID:helperPID completion:^(BOOL enabling) {
            if (!enabling) return;
            [[NSString stringWithFormat:@"go"] writeToFile:
                [directory stringByAppendingPathComponent:@"runtime.go"]
                atomically:YES encoding:NSUTF8StringEncoding error:nil];
            [self waitForRuntimeStatus:1800 completion:^(BOOL finished) {
                (void)finished;
            }];
        }];
    }];
}

+ (void)waitForRuntimeStatus:(NSInteger)attempts completion:(void (^)(BOOL))completion {
    NSURL *group = KGPackageGroupURL();
    NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
    NSString *status = [NSString stringWithContentsOfFile:
        [directory stringByAppendingPathComponent:@"runtime.status"]
        encoding:NSUTF8StringEncoding error:nil];
    status = [status stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (status.length) {
        [self report:@"runtime: %@", status];
        if (getenv("KAGURA_JIT_SUMMARY")) {
            NSString *root = [self runtimeRoot:group];
            NSString *database = [root stringByAppendingPathComponent:@"var/lib/dpkg/status"];
            NSString *text = [NSString stringWithContentsOfFile:database
                encoding:NSUTF8StringEncoding error:nil];
            NSMutableString *summary = [NSMutableString stringWithFormat:
                @"root=%@\nresult=%@\ndatabase=%@\nreadable=%d\n", root, status, database, text != nil];
            for (NSString *stanza in [text componentsSeparatedByString:@"\n\n"]) {
                if ([stanza hasPrefix:@"Package: hello\n"] ||
                    [stanza hasPrefix:@"Package: libiosexec1\n"]) {
                    [summary appendFormat:@"\n%@\n", stanza];
                }
            }
            NSString *legacy = [root stringByAppendingPathComponent:@"Library/dpkg"];
            NSString *link = [NSFileManager.defaultManager destinationOfSymbolicLinkAtPath:legacy error:nil];
            [summary appendFormat:@"\nadmindir-link=%@\n", link ?: @"(not a symlink)"];
            [summary writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-jit-summary.txt"]
                atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        NSString *report = [NSString stringWithContentsOfFile:
            [directory stringByAppendingPathComponent:@"kagura-darwin-jit.txt"]
            encoding:NSUTF8StringEncoding error:nil];
        if (report.length) [self report:@"runtime report:\n%@", report];
        if (completion) completion(YES);
        return;
    }
    if (attempts <= 0) {
        NSArray<NSString *> *files = [NSFileManager.defaultManager
            contentsOfDirectoryAtPath:directory error:nil];
        [self report:@"runtime: timed out files=%@", files ?: @[]];
        NSString *helperStatus = [NSString stringWithContentsOfFile:
            [directory stringByAppendingPathComponent:@"status.txt"]
            encoding:NSUTF8StringEncoding error:nil];
        if (helperStatus.length) [self report:@"runtime: enable helper=%@", helperStatus];
        if (completion) completion(NO);
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self waitForRuntimeStatus:attempts - 1 completion:completion];
    });
}

+ (void)enable {
    [self report:@"start pid=%d cs=%08x", getpid(), [self csStatus]];
    NSString *home = NSHomeDirectory();
    gPairingPath = [home stringByAppendingPathComponent:@"Documents/StikJIT/pairingFile.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:gPairingPath])
        gPairingPath = [home stringByAppendingPathComponent:@"Documents/pairingFile.plist"];
    if (![NSFileManager.defaultManager fileExistsAtPath:gPairingPath]) {
        [self report:@"no pairing file (put one at Documents/StikJIT/pairingFile.plist)"];
        return;
    }
    NSString *scriptPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:
        @"Frameworks/StikJIT.framework/universal.js"];
    NSData *script = [NSData dataWithContentsOfFile:scriptPath];
    if (script.length) gScriptBase64 = [script base64EncodedStringWithOptions:0];
    else [self report:@"script missing at %@", scriptPath];

    if (getenv("KAGURA_JIT_HELPER")) {
        [self report:@"helper runtime requested"];
        [self runRuntimeProbe];
        return;
    }
    [self startHelper:@"prepare" completion:^(BOOL started) {
        if (!started) return;
        [self waitForPrepare:600 completion:^(BOOL ready) {
            if (!ready) return;
            [self startHelper:@"enable" completion:^(BOOL enabling) {
                if (!enabling) return;
                [self waitForDebugger:480 completion:^(BOOL debugged) {
                    if (!debugged) return;
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        int result = KGDarwinJITProbeRun();
                        [self report:@"probe result=%d", result];
                        kg_brk_detach();   // end the helper's script
                    });
                }];
            }];
        }];
    }];
}

@end
