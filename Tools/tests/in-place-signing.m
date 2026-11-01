#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <unistd.h>
#import <sys/wait.h>
#import "KGInstalledTweaks.h"

// Contract tests for the in-place package signing pass: completed-package
// selection, candidate-only writes, publication checks, a resumable manifest,
// identity-change re-signing, dpkg-busy deferral and per-file failure isolation.
// The prepare callback is a stand-in that mutates the candidate the way a real
// signing pass would.

static int gFailures = 0;
static void Check(BOOL condition, const char *name) {
    printf("%s %s\n", condition ? "PASS:" : "FAIL:", name);
    if (!condition) gFailures++;
}

static BOOL WriteFile(NSString *path, NSString *content) {
    [NSFileManager.defaultManager createDirectoryAtPath:path.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:nil];
    return [content writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static NSString *FixtureDylib(NSString *source, NSString *destination) {
    NSString *compiled = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"kagura-inplace-fixture-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSString *task = [NSString stringWithFormat:
        @"/usr/bin/xcrun clang -arch arm64 -dynamiclib -o '%@' '%@'", compiled, source];
    FILE *pipe = popen(task.fileSystemRepresentation, "r");
    if (!pipe) return nil;
    pclose(pipe);
    if (![NSFileManager.defaultManager fileExistsAtPath:compiled]) return nil;
    [NSFileManager.defaultManager createDirectoryAtPath:destination.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:nil];
    [NSFileManager.defaultManager removeItemAtPath:destination error:nil];
    BOOL copied = [NSFileManager.defaultManager copyItemAtPath:compiled toPath:destination error:nil];
    [NSFileManager.defaultManager removeItemAtPath:compiled error:nil];
    return copied ? destination : nil;
}

static NSString *gWork, *gDpkg, *gJb, *gManifest, *gArea;
static int gPrepared;
static BOOL (^gAppend)(NSString *, NSError **);

static NSInteger RunPass(NSString *context, BOOL (^prepare)(NSString *, NSError **)) {
    gPrepared = 0;
    NSError *error = nil;
    NSInteger count = KGInPlaceSignInstalledPackages(gDpkg, gJb, @[@"usr/lib"], gArea, gManifest, context,
        prepare ?: gAppend, nil, nil, &error);
    if (count < 0 && error) printf("      pass error: %s\n", error.localizedDescription.UTF8String);
    return count;
}

static NSString *Lib(NSString *name) { return [gJb stringByAppendingPathComponent:[@"usr/lib" stringByAppendingPathComponent:name]]; }

static pid_t HoldDpkgLock(void) {
    NSString *lockPath = [gDpkg stringByAppendingPathComponent:@"lock"];
    fflush(NULL);
    pid_t holder = fork();
    if (holder == 0) {
        int fd = open(lockPath.fileSystemRepresentation, O_RDWR | O_CREAT, 0644);
        struct flock lock;
        memset(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        if (fd >= 0) fcntl(fd, F_SETLK, &lock);
        sleep(2);
        _exit(0);
    }
    sleep(1);
    return holder;
}

int main(void) {
    @autoreleasepool {
        gWork = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"kagura-in-place-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        gDpkg = [gWork stringByAppendingPathComponent:@"var/lib/dpkg"];
        gJb = [gWork stringByAppendingPathComponent:@"jb"];
        gManifest = [gWork stringByAppendingPathComponent:@"state/manifest-v2.json"];
        gArea = [gWork stringByAppendingPathComponent:@"state/work"];
        NSString *info = [gDpkg stringByAppendingPathComponent:@"info"];
        NSString *source = [gWork stringByAppendingPathComponent:@"fixture.m"];
        WriteFile(source, @"#import <Foundation/Foundation.h>\nint kaguraFixtureSymbol = 7;\n");
        gAppend = ^BOOL(NSString *binary, NSError **error) {
            (void)error;
            gPrepared++;
            NSMutableData *data = [[NSMutableData alloc] initWithContentsOfFile:binary options:0 error:nil];
            [data appendBytes:"s" length:1];
            return [data writeToFile:binary atomically:YES];
        };

        Check(FixtureDylib(source, Lib(@"Fixture.dylib")) != nil, "fixture dylib builds");
        NSString *pristine = FixtureDylib(source, [gWork stringByAppendingPathComponent:@"pristine.dylib"]);
        Check(pristine != nil, "pristine fixture kept");
        if (!pristine) return 1;
        for (NSString *name in @[@"Other.dylib", @"Half.dylib"])
            [NSFileManager.defaultManager copyItemAtPath:pristine toPath:Lib(name) error:nil];
        // A library outside the signing roots must be left alone.
        NSString *outside = [gJb stringByAppendingPathComponent:@"opt/Outside.dylib"];
        [NSFileManager.defaultManager createDirectoryAtPath:outside.stringByDeletingLastPathComponent
            withIntermediateDirectories:YES attributes:nil error:nil];
        [NSFileManager.defaultManager copyItemAtPath:pristine toPath:outside error:nil];
        WriteFile([gDpkg stringByAppendingPathComponent:@"status"],
            @"Package: fixture\nStatus: install ok installed\n\n"
             "Package: other\nStatus: install ok installed\n\n"
             "Package: half\nStatus: install reinstreq half-installed\n");
        WriteFile([info stringByAppendingPathComponent:@"fixture.list"],
            @"./usr/lib/Fixture.dylib\n/usr/lib/Fixture.dylib\nusr/lib/Missing.dylib\nopt/Outside.dylib\n");
        WriteFile([info stringByAppendingPathComponent:@"other:iphoneos-arm64.list"],
            @"var/jb/usr/lib/Other.dylib\nusr/lib/Linked.dylib\n");
        WriteFile([info stringByAppendingPathComponent:@"half.list"], @"usr/lib/Half.dylib\n");
        [NSFileManager.defaultManager createSymbolicLinkAtPath:Lib(@"Linked.dylib")
            withDestinationPath:Lib(@"Fixture.dylib") error:nil];
        NSData *halfBefore = [NSData dataWithContentsOfFile:Lib(@"Half.dylib")];
        NSData *outsideBefore = [NSData dataWithContentsOfFile:outside];

        Check(KGInstalledPackagesBusy(gDpkg) == NO, "unlocked dpkg reports not busy");

        NSInteger first = RunPass(@"imported:1", nil);
        Check(first == 2 && gPrepared == 2, "first pass signs the two completely installed libraries");
        Check([[NSData dataWithContentsOfFile:Lib(@"Half.dylib")] isEqualToData:halfBefore],
              "half-installed package is not touched");
        Check([[NSData dataWithContentsOfFile:outside] isEqualToData:outsideBefore],
              "library outside the roots is not touched");
        Check([NSFileManager.defaultManager fileExistsAtPath:gManifest], "manifest written");
        Check(![NSFileManager.defaultManager fileExistsAtPath:gArea], "work area is cleaned up");

        Check(RunPass(@"imported:1", nil) == 0 && gPrepared == 0, "second pass resumes and skips current files");

        // An upgrade ships new content; only that file is signed again.
        [NSFileManager.defaultManager removeItemAtPath:Lib(@"Other.dylib") error:nil];
        [NSFileManager.defaultManager copyItemAtPath:pristine toPath:Lib(@"Other.dylib") error:nil];
        Check(RunPass(@"imported:1", nil) == 1 && gPrepared == 1, "changed file re-signs alone");

        Check(RunPass(@"imported:2", nil) == 2 && gPrepared == 2, "new identity re-signs everything");

        // A refused file keeps its bytes even when the candidate was already modified.
        NSData *before = [NSData dataWithContentsOfFile:Lib(@"Fixture.dylib")];
        NSInteger isolated = RunPass(@"imported:3", ^BOOL(NSString *binary, NSError **error) {
            (void)error;
            if (![binary.lastPathComponent isEqualToString:@"Fixture.dylib"]) return gAppend(binary, nil);
            WriteFile(binary, @"corrupt");
            return NO;
        });
        Check(isolated == 1, "failed file does not abort the pass");
        Check([[NSData dataWithContentsOfFile:Lib(@"Fixture.dylib")] isEqualToData:before],
              "refused file stays byte-identical");
        Check(RunPass(@"imported:3", nil) == 0 && gPrepared == 0, "a recorded failure is not retried for the same input");
        Check(RunPass(@"imported:4", nil) == 2 && gPrepared == 2, "a new context retries the failure");

        // The original changing while its candidate is being signed must not be overwritten.
        NSString *racing = Lib(@"Other.dylib");
        [NSFileManager.defaultManager removeItemAtPath:racing error:nil];
        [NSFileManager.defaultManager copyItemAtPath:pristine toPath:racing error:nil];
        NSInteger raced = RunPass(@"imported:4", ^BOOL(NSString *binary, NSError **error) {
            (void)error;
            if ([binary.lastPathComponent isEqualToString:@"Other.dylib"]) {
                NSMutableData *data = [[NSMutableData alloc] initWithContentsOfFile:racing options:0 error:nil];
                [data appendBytes:"upgrade" length:7];
                [data writeToFile:racing atomically:YES];
            }
            return gAppend(binary, nil);
        });
        Check(raced == 0, "a file that changed during signing is not published");
        NSData *racedData = [NSData dataWithContentsOfFile:racing];
        Check(racedData.length > 0 && [[NSString alloc] initWithData:[racedData subdataWithRange:
              NSMakeRange(racedData.length - 7, 7)] encoding:NSUTF8StringEncoding] != nil &&
              memcmp((const char *)racedData.bytes + racedData.length - 7, "upgrade", 7) == 0,
              "the newer original survives");
        Check(RunPass(@"imported:4", nil) == 1, "the changed file is signed on the next pass");

        // dpkg busy: another process holds the database lock.
        pid_t holder = HoldDpkgLock();
        Check(holder > 0 && KGInstalledPackagesBusy(gDpkg) == YES, "locked dpkg reports busy");
        Check(RunPass(@"imported:5", nil) == -1 && gPrepared == 0, "pass defers while dpkg is busy");
        int status = 0;
        waitpid(holder, &status, 0);
        Check(KGInstalledPackagesBusy(gDpkg) == NO, "busy clears when the lock is released");

        // An interrupted transaction leaves entries in updates/.
        WriteFile([gDpkg stringByAppendingPathComponent:@"updates/0000"], @"x");
        Check(KGInstalledPackagesBusy(gDpkg) == YES, "pending updates report busy");
        [NSFileManager.defaultManager removeItemAtPath:[gDpkg stringByAppendingPathComponent:@"updates"] error:nil];

        // Removed package files lose their manifest entry.
        [NSFileManager.defaultManager removeItemAtPath:Lib(@"Other.dylib") error:nil];
        RunPass(@"imported:4", nil);
        NSData *manifestData = [NSData dataWithContentsOfFile:gManifest];
        NSDictionary *manifest = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:nil] : nil;
        NSDictionary *files = [manifest isKindOfClass:NSDictionary.class] ? manifest[@"files"] : nil;
        Check([manifest[@"version"] integerValue] == 2, "manifest is version 2");
        Check(files[@"usr/lib/Other.dylib"] == nil, "manifest prunes removed files");
        Check([files[@"usr/lib/Fixture.dylib"][@"state"] isEqual:@"signed"], "manifest keeps surviving files");

        [[NSFileManager defaultManager] removeItemAtPath:gWork error:nil];
        printf("%s\n", gFailures ? "FAIL: in-place signing" : "PASS: in-place signing");
        return gFailures ? 1 : 0;
    }
}
