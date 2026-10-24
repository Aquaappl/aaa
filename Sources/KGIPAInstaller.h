#import <Foundation/Foundation.h>

@interface KGIPAInstaller : NSObject
// Extracts Payload/*.app, re-signs it with the imported identity (or the Debug
// development identity), and stages it under Documents/Applications.
+ (BOOL)installIPAAtURL:(NSURL *)url error:(NSError **)error;
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error;
@end
