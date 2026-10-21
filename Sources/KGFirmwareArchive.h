#import <Foundation/Foundation.h>

@interface KGFirmwareArchive : NSObject
+ (BOOL)extractZIP:(NSURL *)zip toDirectory:(NSURL *)directory error:(NSError **)error;
@end
