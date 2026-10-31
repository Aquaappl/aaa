#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <unistd.h>
#import "KGInstalledTweaks.h"

// Contract tests for the in-place package signing pass: dpkg list enumeration,
// resumable manifest, identity-change re-signing, dpkg-busy deferral and
// per-file failure isolation. The prepare callback is a stand-in that mutates
// the file the way a real signing pass would.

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
    [NSFileManager.defaultManager removeItemAtPath:destination error:nil];
    if (![NSFileManager.defaultManager copyItemAtPath:compiled toPath:destination error:nil]) return nil;
    [NSFileManager.defaultManager removeItemAtPath:compiled error:nil];
    return destination;
}

static NSString *gWork, *gDpkg, *gJb, *gManifest;
static int gPrepared;
static NSInteger RunPass(NSString *context, BOOL (^prepare)(NSString *binary, NSError **error)) {
    gPrepared = 0;
    NSError *error = nil;
    NSInteger count = KGInPlaceSignInstalledPackages(gDpkg, gJb, gManifest, context,
        prepare ?: ^BOOL(NSString *binary, NSError **prepareError) {
            (void)prepareError;
            gPrepared++;
            NSMutableData *data = [[NSMutableData alloc] initWithContentsOfFile:binary options:0 error:nil];
            [data appendBytes:"s" length:1];
            return [data writeToFile:binary atomically:YES];
        },
        nil, &error);
    if (count < 0 && error) printf("      pass error: %s\n", error.localizedDescription.UTF8String);
    return count;
}

int main(void) {
    @autoreleasepool {
        gWork = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"kagura-in-place-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        gDpkg = [gWork stringByAppendingPathComponent:@"var/lib/dpkg"];
        gJb = [gWork stringByAppendingPathComponent:@"jb"];
        gManifest = [gWork stringByAppendingPathComponent:@"manifest-v1.json"];
        NSString *info = [gDpkg stringByAppendingPathComponent:@"info"];
        [NSFileManager.defaultManager createDirectoryAtPath:
            [gJb stringByAppendingPathComponent:@"usr/lib"]
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *source = [gWork stringByAppendingPathComponent:@"fixture.m"];
        WriteFile(source, @"#import <Foundation/Foundation.h>\n"
            "int kaguraFixtureSymbol = 7;\n");

        NSString *dylib = FixtureDylib(source, [gJb stringByAppendingPathComponent:@"usr/lib/Fixture.dylib"]);
        Check(dylib != nil, "fixture dylib builds");
        if (!dylib) return 1;
        FixtureDylib(source, [gJb stringByAppendingPathComponent:@"usr/lib/Other.dylib"]);
        NSString *pristine = FixtureDylib(source, [gWork stringByAppendingPathComponent:@"pristine.dylib"]);
        Check(pristine != nil, "pristine fixture kept");
        WriteFile([info stringByAppendingPathComponent:@"fixture.list"],
            @"./usr/lib/Fixture.dylib\n/usr/lib/Fixture.dylib\nusr/lib/Missing.dylib\n");
        WriteFile([info stringByAppendingPathComponent:@"other.list"],
            @"var/jb/usr/lib/Other.dylib\nusr/lib/Linked.dylib\n");
        // Linked.dylib is a symlink; the pass must skip it without crashing.
        NSString *real = [gJb stringByAppendingPathComponent:@"usr/lib/Real.dylib"];
        [NSFileManager.defaultManager copyItemAtPath:dylib toPath:real error:nil];
        [NSFileManager.defaultManager createSymbolicLinkAtPath:
            [gJb stringByAppendingPathComponent:@"usr/lib/Linked.dylib"]
            withDestinationPath:real error:nil];

        Check(KGInstalledPackagesBusy(gDpkg) == NO, "unlocked dpkg reports not busy");

        NSInteger first = RunPass(@"imported:1", nil);
        Check(first == 2, "first pass signs both listed dylibs");
        Check(gPrepared == 2, "prepare invoked once per dylib");
        Check([NSFileManager.defaultManager fileExistsAtPath:gManifest], "manifest written");

        NSInteger second = RunPass(@"imported:1", nil);
        Check(second == 0 && gPrepared == 0, "second pass resumes and skips current files");

        // A changed file re-signs, and only that file. Replace the content with
        // another Mach-O (an upgrade ships new binary content, not text).
        [NSFileManager.defaultManager removeItemAtPath:
            [gJb stringByAppendingPathComponent:@"usr/lib/Other.dylib"] error:nil];
        [NSFileManager.defaultManager copyItemAtPath:pristine toPath:
            [gJb stringByAppendingPathComponent:@"usr/lib/Other.dylib"] error:nil];
        NSInteger changed = RunPass(@"imported:1", nil);
        Check(changed == 1 && gPrepared == 1, "changed file re-signs alone");

        // A changed signing context re-signs everything.
        NSInteger recontext = RunPass(@"imported:2", nil);
        Check(recontext == 2 && gPrepared == 2, "new identity re-signs the tree");

        // Per-file failure isolation: refuse one file, the other still signs.
        NSString *keep = [gJb stringByAppendingPathComponent:@"usr/lib/Fixture.dylib"];
        NSData *before = [NSData dataWithContentsOfFile:keep];
        NSInteger isolated = RunPass(@"imported:3", ^BOOL(NSString *binary, NSError **error) {
            (void)error;
            if ([binary hasSuffix:@"Fixture.dylib"]) return NO;
            NSMutableData *data = [[NSMutableData alloc] initWithContentsOfFile:binary options:0 error:nil];
            [data appendBytes:"s" length:1];
            return [data writeToFile:binary atomically:YES];
        });
        Check(isolated == 1, "failed file does not abort the pass");
        Check([[NSData dataWithContentsOfFile:keep] isEqualToData:before], "refused file stays untouched");

        // dpkg busy: a child process holds the database lock the way a real
        // transaction does (fcntl locks only conflict across processes).
        NSString *lockPath = [gDpkg stringByAppendingPathComponent:@"lock"];
        fflush(NULL);
        pid_t holder = fork();
        if (holder == 0) {
            int childFd = open(lockPath.fileSystemRepresentation, O_RDWR | O_CREAT, 0644);
            struct flock childLock;
            memset(&childLock, 0, sizeof(childLock));
            childLock.l_type = F_WRLCK;
            childLock.l_whence = SEEK_SET;
            if (childFd >= 0) fcntl(childFd, F_SETLK, &childLock);
            sleep(2);
            _exit(0);
        }
        sleep(1);
        Check(holder > 0 && KGInstalledPackagesBusy(gDpkg) == YES, "locked dpkg reports busy");
        NSInteger deferred = RunPass(@"imported:4", nil);
        Check(deferred == -1, "pass defers while dpkg is busy");
        int status = 0;
        waitpid(holder, &status, 0);
        Check(KGInstalledPackagesBusy(gDpkg) == NO, "busy clears when the lock is released");

        // Pruning: a removed package file loses its manifest entry.
        [NSFileManager.defaultManager removeItemAtPath:
            [gJb stringByAppendingPathComponent:@"usr/lib/Other.dylib"] error:nil];
        RunPass(@"imported:4", nil);
        NSData *manifestData = [NSData dataWithContentsOfFile:gManifest];
        NSDictionary *manifestData2 = manifestData
            ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:nil] : nil;
        Check([manifestData2 isKindOfClass:NSDictionary.class] &&
              manifestData2[@"usr/lib/Other.dylib"] == nil, "manifest prunes removed files");
        Check([manifestData2 isKindOfClass:NSDictionary.class] &&
              manifestData2[@"usr/lib/Fixture.dylib"] != nil, "manifest keeps surviving files");

        [[NSFileManager defaultManager] removeItemAtPath:gWork error:nil];
        printf("%s\n", gFailures ? "FAIL: in-place signing" : "PASS: in-place signing");
        return gFailures ? 1 : 0;
    }
}
