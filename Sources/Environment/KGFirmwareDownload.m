#import "KGFirmwareDownload.h"

static NSString *const KGFirmwareDownloadErrorDomain = @"KAGURA.FirmwareDownload";
static const unsigned long long KGFirmwareDownloadLimit = 1024ULL * 1024 * 1024;

@interface KGFirmwareDownloadDelegate : NSObject <NSURLSessionTaskDelegate>
@end

@implementation KGFirmwareDownloadDelegate
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request
    completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    completionHandler([KGFirmwareDownload isSupportedURL:request.URL] ? request : nil);
}
@end

@implementation KGFirmwareDownload

+ (BOOL)isSupportedURL:(NSURL *)url {
    NSString *scheme = url.scheme.lowercaseString;
    return ([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) &&
        url.host.length > 0 && url.user.length == 0 && url.password.length == 0;
}

+ (NSError *)errorWithMessage:(NSString *)message {
    return [NSError errorWithDomain:KGFirmwareDownloadErrorDomain code:1
        userInfo:@{NSLocalizedDescriptionKey: message}];
}

+ (void)downloadFromURL:(NSURL *)url
             completion:(void (^)(NSURL *, NSError *))completion {
    if (!completion) return;
    if (![self isSupportedURL:url]) {
        completion(nil, [self errorWithMessage:@"Enter an http:// or https:// URL."]);
        return;
    }
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.defaultSessionConfiguration;
    configuration.timeoutIntervalForRequest = 30;
    configuration.timeoutIntervalForResource = 15 * 60;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration
        delegate:[KGFirmwareDownloadDelegate new] delegateQueue:nil];
    NSURLSessionDownloadTask *task = [session downloadTaskWithURL:url
        completionHandler:^(NSURL *location, NSURLResponse *response, NSError *downloadError) {
            [session finishTasksAndInvalidate];
            if (downloadError) {
                completion(nil, downloadError);
                return;
            }
            NSString *scheme = response.URL.scheme.lowercaseString;
            BOOL http = [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"];
            if (![response isKindOfClass:NSHTTPURLResponse.class] || !http) {
                completion(nil, [self errorWithMessage:@"The download did not return an HTTP response."]);
                return;
            }
            NSInteger status = ((NSHTTPURLResponse *)response).statusCode;
            if (status / 100 != 2) {
                completion(nil, [self errorWithMessage:
                    [NSString stringWithFormat:@"The server returned HTTP %ld.", (long)status]]);
                return;
            }
            NSNumber *size = nil;
            [location getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
            if (!size || size.unsignedLongLongValue == 0 ||
                size.unsignedLongLongValue > KGFirmwareDownloadLimit) {
                completion(nil, [self errorWithMessage:@"The firmware ZIP is empty or larger than 1 GB."]);
                return;
            }
            NSString *destination = [NSTemporaryDirectory() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"kagura-firmware-%@.zip", NSUUID.UUID.UUIDString]];
            NSURL *fileURL = [NSURL fileURLWithPath:destination];
            NSError *copyError = nil;
            if (![NSFileManager.defaultManager copyItemAtURL:location toURL:fileURL error:&copyError]) {
                completion(nil, copyError);
                return;
            }
            completion(fileURL, nil);
        }];
    [task resume];
}

@end
