// Escapist: stand-in for LiveContainer's LCSharedUtils.h. The vendored hooks import it; the
// guest runtime provides the class (EKLCGlue.m).
#pragma once
#import <Foundation/Foundation.h>
@interface LCSharedUtils : NSObject
+ (NSString *)appGroupID;
+ (NSString *)teamIdentifier;
+ (NSString *)certificatePassword;
@end
