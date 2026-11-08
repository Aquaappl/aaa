// URL policy for firmware downloads. No network is used.
#import <Foundation/Foundation.h>
#import "../../Sources/Environment/KGFirmwareDownload.h"

static int failures = 0;
#define CHECK(condition, message) do { if (!(condition)) { fprintf(stderr, "FAIL: %s\n", message); failures++; } } while (0)

int main(void) {
    @autoreleasepool {
        NSArray *allowed = @[
            @"https://example.com/KAGURA-firmware.zip",
            @"http://192.168.1.6/KAGURA-firmware.zip",
            @"HTTPS://EXAMPLE.COM/firmware.zip",
        ];
        for (NSString *text in allowed)
            CHECK([KGFirmwareDownload isSupportedURL:[NSURL URLWithString:text]], text.UTF8String);

        NSArray *rejected = @[
            @"ftp://example.com/firmware.zip",
            @"file:///tmp/firmware.zip",
            @"https://user:pass@example.com/firmware.zip",
            @"https:///firmware.zip",
            @"not a url",
        ];
        for (NSString *text in rejected)
            CHECK(![KGFirmwareDownload isSupportedURL:[NSURL URLWithString:text]], text.UTF8String);
        CHECK(![KGFirmwareDownload isSupportedURL:(NSURL *)nil], "nil URL");

        __block BOOL completed = NO;
        __block NSError *reported = nil;
        [KGFirmwareDownload downloadFromURL:[NSURL URLWithString:@"ftp://example.com/firmware.zip"]
            completion:^(NSURL *fileURL, NSError *error) {
                completed = YES;
                reported = error;
                CHECK(fileURL == nil, "invalid URL returns no file");
            }];
        CHECK(completed, "invalid URL completes immediately");
        CHECK(reported != nil, "invalid URL reports an error");

        if (failures) return 1;
        puts("PASS: firmware download URL policy");
    }
    return 0;
}
