#import <Foundation/Foundation.h>

@interface KGFirmwareArchive : NSObject
+ (BOOL)extractZIP:(NSURL *)zip toDirectory:(NSURL *)directory error:(NSError **)error;
// IPA payloads legitimately contain relative symlinks (framework Versions/Current).
// Firmware archives do not; keep them disabled there.
+ (BOOL)extractZIP:(NSURL *)zip toDirectory:(NSURL *)directory allowSymlinks:(BOOL)allowSymlinks error:(NSError **)error;
@end
