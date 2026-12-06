// Escapist — the kernel log (Library/Escapist/Logs/kernel.log), kept small and always readable.
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

void EKLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
void EKLogLine(NSString *line);
/// The last `maxBytes` of a text file, decoded leniently (UTF-8, else Latin-1); nil if missing/empty.
NSString *_Nullable EKTail(NSString *path, NSUInteger maxBytes);
/// Lines of a text file containing any of `needles` (all lines if needles is empty), last `maxLines`.
NSArray<NSString *> *EKGrep(NSString *path, NSArray<NSString *> *needles, NSUInteger maxLines);
/// Trims every log in the logs folder that grew past `limit` bytes to its last `keep` bytes.
void EKTrimLogs(unsigned long long limit, unsigned long long keep);

NS_ASSUME_NONNULL_END
