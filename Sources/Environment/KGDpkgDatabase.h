#import <Foundation/Foundation.h>
@interface KGDpkgDatabase : NSObject
+ (BOOL)unifyAtPrefix:(NSString *)prefix error:(NSError **)error;
+ (BOOL)isUnifiedAtPrefix:(NSString *)prefix;
@end
