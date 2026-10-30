#import <Foundation/Foundation.h>

@interface KGIPAInstaller : NSObject
+ (BOOL)prepareInstalledAppAtPath:(NSString *)appPath error:(NSError **)error;
// Extracts Payload/*.app, re-signs it with the imported identity (or the Debug
// development identity), and stages it under Documents/Applications.
+ (BOOL)installIPAAtURL:(NSURL *)url error:(NSError **)error;
// Adds phase progress (0..1) and reports the installed bundle identifier. The
// block is invoked on the calling thread and may be nil.
+ (BOOL)installIPAAtURL:(NSURL *)url progress:(void (^)(double fraction))progress
    installedBundleIdentifier:(NSString **)bundleIdentifier error:(NSError **)error;
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error;
@end
