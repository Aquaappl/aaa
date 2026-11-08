#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Downloads a firmware ZIP from an http(s) URL into the temporary directory.
/// The completion runs on the session's delegate queue, not the main thread.
/// The caller owns the returned file and should delete it after importing.
@interface KGFirmwareDownload : NSObject

/// http/https only, with a host and without embedded credentials.
+ (BOOL)isSupportedURL:(NSURL *)url;

/// completion(nil, error) on invalid URL, transport failure, non-2xx status,
/// an oversized file or a denied redirect.
+ (void)downloadFromURL:(NSURL *)url completion:(void (^)(NSURL * _Nullable fileURL, NSError * _Nullable error))completion;

@end

NS_ASSUME_NONNULL_END
