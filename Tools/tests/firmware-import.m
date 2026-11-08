#import <Foundation/Foundation.h>

// The host defines CLOG and KGLocalized; the test binary provides stubs.
void CLOG(const char *format, ...) { (void)format; }
NSString *KGLocalized(NSString *english, NSString *japanese) { (void)japanese; return english; }

#import "../../Sources/Environment/KGFirmwareArchive.h"
#import "../../Sources/Environment/KGEnvironmentStore.h"
#import "../../Sources/Environment/KGDpkgDatabase.h"

// Run only against caller-provided disposable paths; never touch the active environment.
@interface KGEnvironmentStore (Testing)
+ (BOOL)validateFirmware:(NSURL *)directory error:(NSError **)error;
+ (BOOL)reconcileRuntimeCapabilitiesAtPrefix:(NSString *)prefix cpuIsArm64e:(BOOL)cpuIsArm64e error:(NSError **)error;
+ (BOOL)uninstallFirmwareAtRoot:(NSString *)root home:(NSString *)home error:(NSError **)error;
+ (BOOL)seedDefaultRepositoriesAtRoot:(NSString *)root home:(NSString *)home error:(NSError **)error;
+ (BOOL)installRuntimeForRelease:(NSString *)release root:(NSString *)root home:(NSString *)home script:(NSString *)script error:(NSError **)error;
@end
int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 3 && !strcmp(argv[1], "--unify-dpkg")) {
            NSError *error = nil;
            BOOL ok = [KGDpkgDatabase unifyAtPrefix:@(argv[2]) error:&error];
            if (!ok) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Failed");
            return ok ? 0 : 1;
        }
        if (argc == 4 && !strcmp(argv[1], "--capabilities")) {
            NSError *error = nil;
            BOOL ok = [KGEnvironmentStore reconcileRuntimeCapabilitiesAtPrefix:@(argv[2]) cpuIsArm64e:!strcmp(argv[3], "arm64e") error:&error];
            if (!ok) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Failed");
            return ok ? 0 : 1;
        }
        if (argc == 6 && !strcmp(argv[1], "--setup")) {
            NSError *error = nil;
            BOOL ok = [KGEnvironmentStore installRuntimeForRelease:@(argv[2]) root:@(argv[3]) home:@(argv[4]) script:@(argv[5]) error:&error];
            if (!ok) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Failed");
            return ok ? 0 : 1;
        }
        if (argc == 4 && !strcmp(argv[1], "--seed-repositories")) {
            NSError *error = nil;
            BOOL ok = [KGEnvironmentStore seedDefaultRepositoriesAtRoot:@(argv[2]) home:@(argv[3]) error:&error];
            if (!ok) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Failed");
            return ok ? 0 : 1;
        }
        if (argc == 4 && !strcmp(argv[1], "--uninstall")) {
            NSError *error = nil;
            BOOL ok = [KGEnvironmentStore uninstallFirmwareAtRoot:@(argv[2]) home:@(argv[3]) error:&error];
            if (!ok) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Failed");
            return ok ? 0 : 1;
        }
        if (argc != 3) return 2;
        NSError *error = nil;
        NSURL *destination = [NSURL fileURLWithPath:@(argv[2])];
        BOOL result = [KGFirmwareArchive extractZIP:[NSURL fileURLWithPath:@(argv[1])] toDirectory:destination error:&error];
        if (result) result = [KGEnvironmentStore validateFirmware:destination error:&error];
        if (!result) fprintf(stderr, "%s\n", error.localizedDescription.UTF8String ?: "Rejected");
        return result ? 0 : 1;
    }
}
