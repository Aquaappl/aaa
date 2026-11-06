#import <Foundation/Foundation.h>
#import "KGTweakSettings.h"

// KGTweakSettings logs through the host's CLOG. The test links the file without
// the host binary, so provide the sink here.
void CLOG(const char *format, ...) { (void)format; }

// Host-side contract tests for the dpkg metadata helpers that drive the
// settings-guest staging. KGIPAInstaller is stubbed: the helpers under test do
// not sign anything.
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

// Minimal stand-ins for the signing plumbing the sync code links against.
// Mach-O helpers are stubbed too: staging only copies files in this test.
#import "../../Sources/LC/LCMachOUtils.h"
NSString *LCParseMachO(const char *path, bool readOnly, NS_NOESCAPE LCParseMachOCallback callback) {
    (void)path; (void)readOnly; (void)callback; return nil;
}
int LCPatchExecSlice(const char *path, struct mach_header_64 *header, bool doInject) {
    (void)path; (void)header; (void)doInject; return 0;
}

@interface KGIPAInstaller : NSObject
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error;
+ (BOOL)rewriteTweakDependenciesAtPath:(NSString *)path
                          replacements:(NSDictionary<NSString *, NSString *> *)replacements
                                 error:(NSError **)error;
@end
@implementation KGIPAInstaller
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error {
    (void)path; (void)error; return YES;
}
+ (BOOL)rewriteTweakDependenciesAtPath:(NSString *)path
                          replacements:(NSDictionary<NSString *, NSString *> *)replacements
                                 error:(NSError **)error {
    (void)path; (void)replacements; (void)error; return YES;
}
@end

int main(void) {
    @autoreleasepool {
        NSString *work = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"kagura-tweak-settings-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        NSString *dpkg = [work stringByAppendingPathComponent:@"var/jb/var/lib/dpkg"];
        NSString *info = [dpkg stringByAppendingPathComponent:@"info"];

        NSString *status = @"Package: snowboard\n"
            "Version: 1.6.4\n"
            "Depends: mobilesubstrate, firmware (>= 13), ellekit | libkrw, com.spark.libsomething\n"
            "Status: install ok installed\n"
            "\n"
            "Package: com.spark.snowboardprefs\n"
            "Depends: snowboard,\n"
            " libprefs (>= 1.2),\n"
            " manager | themeloader\n"
            "Status: install ok installed\n"
            "\n"
            "Package: mobilesubstrate\n"
            "Status: install ok installed\n";
        WriteFile([dpkg stringByAppendingPathComponent:@"status"], status);
        WriteFile([info stringByAppendingPathComponent:@"com.spark.snowboardprefs.list"],
            @"./var/jb/Library/PreferenceBundles/SnowboardPrefs.bundle\n"
            @"/var/jb/Library/PreferenceLoader/Preferences/snowboardprefs.plist\n");
        WriteFile([info stringByAppendingPathComponent:@"snowboard.list"],
            @"/usr/lib/SnowBoardBase.dylib\n"
            @"./Library/PreferenceBundles/NotABundle.bundle/Foo\n");
        WriteFile([info stringByAppendingPathComponent:@"libprefs.list"],
            @"./usr/lib/libprefs.dylib\nusr/share/doc/libprefs/README\n");
        WriteFile([info stringByAppendingPathComponent:@"ellekit.list"],
            @"/usr/lib/libellekit.dylib\n");
        WriteFile([info stringByAppendingPathComponent:@"firmware.list"],
            @"/usr/lib/not-a-tweak.dylib\n");

        NSDictionary *parsed = KGTweakSettingsParseStatus(
            [dpkg stringByAppendingPathComponent:@"status"]);
        Check(parsed.count == 3, "status parses every stanza");
        NSArray *prefsDepends = parsed[@"com.spark.snowboardprefs"];
        Check([prefsDepends containsObject:@"snowboard"], "wrapped Depends continuation joined");
        Check([prefsDepends containsObject:@"libprefs"], "version constraints stripped");
        Check([prefsDepends containsObject:@"manager"] && [prefsDepends containsObject:@"themeloader"],
            "alternatives kept as separate names");
        Check(![prefsDepends containsObject:@"snowboard,"], "separators do not leak into names");
        Check([parsed[@"snowboard"] containsObject:@"mobilesubstrate"], "single-line Depends parsed");
        Check(parsed[@"mobilesubstrate"] != nil &&
              [(NSArray *)parsed[@"mobilesubstrate"] count] == 0,
            "package without Depends yields an empty list");

        NSArray *owners = KGTweakSettingsBundleOwnerPackages(info, @"SnowboardPrefs");
        Check(owners.count == 1 && [owners.firstObject isEqualToString:@"com.spark.snowboardprefs"],
            "bundle owner found through dpkg file list");

        NSArray *closure = KGTweakSettingsPackageClosure(parsed, @"com.spark.snowboardprefs");
        Check([closure containsObject:@"snowboard"], "closure follows Depends");
        Check([closure containsObject:@"mobilesubstrate"], "closure is transitive");
        Check([closure containsObject:@"ellekit"] && [closure containsObject:@"libkrw"],
            "alternatives enter the closure");
        Check([closure containsObject:@"com.spark.snowboardprefs"], "owner kept in closure");
        Check(KGTweakSettingsPackageClosure(parsed, @"").count == 0, "empty owner yields empty closure");
        Check(KGTweakSettingsPackageClosure(parsed, @"not-installed").count == 1,
            "unknown owner still appears once");
        // Cycle safety: a Depends loop must terminate.
        NSMutableDictionary *cyclic = [parsed mutableCopy];
        cyclic[@"snowboard"] = @[@"com.spark.snowboardprefs"];
        NSArray *cyclicClosure = KGTweakSettingsPackageClosure(cyclic, @"snowboard");
        Check([cyclicClosure containsObject:@"libprefs"] && [cyclicClosure.firstObject isEqual:@"snowboard"],
            "cycle terminates with the owner first");

        NSArray *dylibs = KGTweakSettingsPackageBootstrapDylibs(info, @"snowboard");
        Check(dylibs.count == 1 && [dylibs.firstObject isEqualToString:@"usr/lib/SnowBoardBase.dylib"],
            "package dylibs reduced to bootstrap-relative usr/lib paths");

        NSArray *support = KGTweakSettingsSupportLibraries(dpkg, @[@"SnowboardPrefs"]);
        Check([support containsObject:@"usr/lib/SnowBoardBase.dylib"], "support closure finds owner's dylibs");
        Check([support containsObject:@"usr/lib/libprefs.dylib"], "support closure finds dependency dylibs");
        Check([support containsObject:@"usr/lib/libellekit.dylib"], "support closure walks alternatives");
        Check(![support containsObject:@"usr/lib/NotABundle.bundle/Foo"],
            "non-dylib package files are excluded");

        // Sync smoke test: with a dpkg database whose dylib files do not exist,
        // the sync must neither crash nor leave anything staged behind.
        NSString *appPath = [work stringByAppendingPathComponent:@"Guest.app"];
        KGTweakSettingsSyncGuestContent(appPath, work);
        Check([NSFileManager.defaultManager fileExistsAtPath:
            [appPath stringByAppendingPathComponent:@"PreferenceBundles"]], "sync creates PreferenceBundles");
        Check([NSFileManager.defaultManager fileExistsAtPath:
            [appPath stringByAppendingPathComponent:@"Support"]], "sync creates Support");
        NSArray *supportContents = [NSFileManager.defaultManager contentsOfDirectoryAtPath:
            [appPath stringByAppendingPathComponent:@"Support"] error:nil];
        Check(supportContents.count == 0, "missing package files stage nothing");

        KGTweakSettingsSyncGuestContent(@"", @"");
        Check(YES, "empty arguments are tolerated");

        [[NSFileManager defaultManager] removeItemAtPath:work error:nil];
        printf("%s\n", gFailures ? "FAIL: tweak-settings" : "PASS: tweak-settings");
        return gFailures ? 1 : 0;
    }
}
