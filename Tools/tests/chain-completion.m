// Chain completion for a P12 that lacks its issuer. Disposable fixtures only.
// argv: leaf.der ca.der other-ca.der selfsigned.der
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import "../../Sources/Signing/KGCSigner.h"

static int failures = 0;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); failures++; } } while (0)

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 5) return 2;
        NSData *leaf = [NSData dataWithContentsOfFile:@(argv[1])];
        NSData *ca = [NSData dataWithContentsOfFile:@(argv[2])];
        NSData *other = [NSData dataWithContentsOfFile:@(argv[3])];
        NSData *selfSigned = [NSData dataWithContentsOfFile:@(argv[4])];

        // bundled public Apple intermediates: parse, distinct, WWDR-named, not self-issued
        NSArray *bundled = [KGCSigner appleIntermediateCandidates];
        CHECK(bundled.count == 5, "five bundled WWDR intermediates (G3, G4, G5, G6, G7)");
        NSMutableSet *seen = [NSMutableSet set];
        for (NSData *der in bundled) {
            SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
            CHECK(c != NULL, "bundled certificate parses");
            if (!c) continue;
            NSString *name = CFBridgingRelease(SecCertificateCopySubjectSummary(c));
            CHECK([name containsString:@"Worldwide Developer Relations"], "bundled certificate is a WWDR CA");
            CHECK(![[(NSData *)CFBridgingRelease(SecCertificateCopyNormalizedSubjectSequence(c)) description] isEqual:
                    [(NSData *)CFBridgingRelease(SecCertificateCopyNormalizedIssuerSequence(c)) description]],
                  "WWDR intermediate is issued by Apple's root, not itself");
            [seen addObject:der];
            CFRelease(c);
        }
        CHECK(seen.count == bundled.count, "bundled certificates are distinct");

        // leaf-only chain gets exactly the issuer that signed it
        NSArray *done = [KGCSigner completeChain:@[leaf] leafDER:leaf candidates:@[other, ca]];
        CHECK(done.count == 2 && [done[0] isEqualToData:leaf] && [done[1] isEqualToData:ca], "leaf-only chain gains the verified issuer, skipping the unrelated CA");
        // chain that already has the issuer is untouched (no duplicate)
        done = [KGCSigner completeChain:@[leaf, ca] leafDER:leaf candidates:@[ca]];
        CHECK(done.count == 2, "existing issuer is not duplicated");
        // no candidate signed the leaf: unchanged, never guess
        done = [KGCSigner completeChain:@[leaf] leafDER:leaf candidates:@[other]];
        CHECK(done.count == 1, "unrelated candidates are never appended");
        // the real bundled Apple certs must not be attached to a non-Apple leaf
        done = [KGCSigner completeChain:@[leaf] leafDER:leaf candidates:bundled];
        CHECK(done.count == 1, "Apple intermediates are not attached to a foreign leaf");
        done = [KGCSigner completeChain:@[selfSigned] leafDER:selfSigned candidates:@[ca, other]];
        CHECK(done.count == 1, "self-signed leaf is not completed with a foreign CA");
        // a tampered leaf signature must not verify
        NSMutableData *bad = [leaf mutableCopy];
        ((uint8_t *)bad.mutableBytes)[bad.length - 1] ^= 0x01;
        done = [KGCSigner completeChain:@[bad] leafDER:bad candidates:@[ca]];
        CHECK(done.count == 1, "tampered leaf signature is not attributed to the CA");
        // garbage input does not crash
        done = [KGCSigner completeChain:@[] leafDER:[NSData dataWithBytes:"x" length:1] candidates:bundled];
        CHECK(done.count == 0, "malformed leaf is left alone");
    }
    if (failures) return 1;
    puts("PASS: chain completion (verified issuer only, no duplicates, no guessing)");
    return 0;
}
