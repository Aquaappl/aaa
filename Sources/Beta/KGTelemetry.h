#import <Foundation/Foundation.h>

@interface KGTelemetry : NSObject
+ (void)configure;
+ (BOOL)consent;
+ (void)setConsent:(BOOL)consent;
+ (void)logEvent:(NSString *)name;
+ (void)logEvent:(NSString *)name props:(NSDictionary *)props;
+ (void)flush;
+ (void)deleteLocalQueue;
+ (void)resetInstallID;
+ (NSUInteger)queueCount;
@end

// Async-signal-safe crash breadcrumb. KGBetaPrepareCrashPath() must run at
// launch; KGBetaRecordCrash() only uses open/write/close.
void KGBetaPrepareCrashPath(void);
void KGBetaRecordCrash(int sig, const char *detail);
