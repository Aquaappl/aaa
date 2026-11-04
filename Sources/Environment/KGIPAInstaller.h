#import <Foundation/Foundation.h>

@interface KGIPAInstaller : NSObject
+ (BOOL)prepareInstalledAppAtPath:(NSString *)appPath error:(NSError **)error;
+ (BOOL)repairInstalledAppAtPath:(NSString *)appPath error:(NSError **)error;
+ (BOOL)installedAppIsPreparedAtPath:(NSString *)appPath;
+ (BOOL)isPreparingApps;
// Extracts Payload/*.app, re-signs it with the imported identity (or the Debug
// development identity), and stages it under Documents/Applications.
+ (BOOL)installIPAAtURL:(NSURL *)url error:(NSError **)error;
// Adds phase progress (0..1) and reports the installed bundle identifier. The
// block is invoked on the calling thread and may be nil.
+ (BOOL)installIPAAtURL:(NSURL *)url progress:(void (^)(double fraction))progress
    installedBundleIdentifier:(NSString **)bundleIdentifier error:(NSError **)error;
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error;
// Debug-only fallback for developer installs without an imported identity:
// the bundled P12/devidentity.p12 and its password. Public builds have no
// P12 directory, so this returns nil there and signing requires an import.
+ (nullable NSDictionary *)debugFallbackSigningCredentials;
// Context string for the in-place signing pass: which identity kind is active
// plus the signer generation, so a changed identity re-signs everything.
+ (NSString *)inPlaceSigningContext;
// On by default; KAGURA_INPLACE_OFF or Documents/Library/KAGURA/inplace-disabled turns them off.
+ (BOOL)inPlaceSigningEnabled;
+ (BOOL)inPlaceLoadingEnabled;
+ (NSString *)inPlaceManifestPath;
// Runs one in-place signing pass over the installed tweak libraries on a utility
// queue. Opt-in while the loader still uses the prepared copies:
// KAGURA_INPLACE_SIGN=1. Safe to call often; passes coalesce and defer while dpkg
// holds its database locks.
+ (void)requestInPlaceSigningWithLog:(void (^)(NSString *message))log;
// Replace load-command library names with the supplied mappings. Each key is
// matched as a substring of the current name (so "@rpath/CydiaSubstrate..." and
// "/usr/lib/libsubstrate.dylib" share one entry), and a mapping is applied only
// when the replacement fits the existing command size; thin 64-bit Mach-O only,
// other files pass unchanged.
+ (BOOL)rewriteTweakDependenciesAtPath:(NSString *)path
                          replacements:(NSDictionary<NSString *, NSString *> *)replacements
                                 error:(NSError **)error;
@end
