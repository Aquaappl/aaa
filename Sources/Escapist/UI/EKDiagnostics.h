// Escapist — collecting the logs and state in one report (Logs/diagnostics.txt).
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKDiagnostics : NSObject
/// Collects everything (runs commands inside the jbroot: call off the main thread).
+ (NSString *)collect;
@end

NS_ASSUME_NONNULL_END
