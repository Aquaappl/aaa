#import <Foundation/Foundation.h>

@interface KGExampleSupportDependency : NSObject
+ (NSString *)value;
@end
@implementation KGExampleSupportDependency
+ (NSString *)value { return @"real dependency implementation"; }
@end
