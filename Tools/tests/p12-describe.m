// Prints the non-secret format description of a p12/PEM/DER fixture as JSON.
// argv: input file
#import <Foundation/Foundation.h>
#import "../../Sources/Signing/KGP12Legacy.h"

// The host defines CLOG; this binary only needs the parser, not its logging.
void CLOG(const char *format, ...) { (void)format; }

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 2) return 2;
        NSData *data = [NSData dataWithContentsOfFile:@(argv[1])];
        if (!data.length) return 2;
        NSData *json = [NSJSONSerialization dataWithJSONObject:KGP12Describe(data) options:0 error:nil];
        if (!json) return 2;
        fwrite(json.bytes, 1, json.length, stdout);
        fputc('\n', stdout);
    }
    return 0;
}
