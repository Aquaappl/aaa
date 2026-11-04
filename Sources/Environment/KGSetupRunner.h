#import <Foundation/Foundation.h>
@interface KGSetupRunner : NSObject
+ (BOOL)runScript:(NSString *)script prefix:(NSString *)prefix log:(NSString *)log error:(NSError **)error;
@end
