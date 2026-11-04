#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "../../Sources/Signing/KGCSigner.h"

@interface KGCSigner (Testing)
+ (NSData *)requirementsForIdentifier:(NSString *)identifier certificate:(NSData *)certificate;
@end
int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 2) return 2;
        NSData *p12 = [NSData dataWithContentsOfFile:@(argv[1])];
        NSError *error = nil;
        if ([KGCSigner identityInfoForP12:p12 pass:@"incorrect" error:&error]) return 1;
        NSDictionary *identity = [KGCSigner identityInfoForP12:p12 pass:@"test-only" error:&error];
        if (!identity || ![identity[@"team"] isEqual:@"TESTTEAM01"]) return 1;
        NSData *set = [KGCSigner requirementsForIdentifier:@"jp.amania.kagura.test" certificate:identity[@"leafDER"]];
        NSData *expression = [set subdataWithRange:NSMakeRange(20, set.length - 20)];
        SecRequirementRef requirement = NULL;
        OSStatus status = SecRequirementCreateWithData((__bridge CFDataRef)expression, kSecCSDefaultFlags, &requirement);
        if (status != errSecSuccess) { fprintf(stderr, "Invalid requirement: %d\n", (int)status); return 1; }
        CFStringRef text = NULL;
        status = SecRequirementCopyString(requirement, kSecCSDefaultFlags, &text);
        NSString *decoded = CFBridgingRelease(text);
        CFRelease(requirement);
        if (status || ![decoded containsString:@"jp.amania.kagura.test"] || ![decoded containsString:@"certificate leaf"]) return 1;
        puts("PASS: p12 identity, incorrect password, certificate team, dynamic designated requirement");
    }
}
