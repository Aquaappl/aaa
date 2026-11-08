//
//  KGCSigner.m
//  KAGURA
//
//  In-app Mach-O team-signer. Replaces codesign(1)/zsign for file-backed loads:
//   * loads the supplied PKCS#12 via SecPKCS12Import
//   * builds CodeDirectory + Requirements + CMS (hand DER; RFC 5652 shape identical to
//     codesign/libsecurity_codesigning output). The CMS signer id and certificate list
//     come from the imported identity.
//   * writes the SuperBlob into an existing Mach-O whose LC_CODE_SIGNATURE reserves space.
//

#import "KGCSigner.h"
#import "KGAppleIntermediates.h"
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/loader.h>
#import <mach/machine.h>
#import <os/log.h>
#import <sys/stat.h>
#import <unistd.h>
#import <errno.h>
#include <TargetConditionals.h>

// ---------- blob constants (XNU cs_blobs.h) ----------
#define KG_MAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define KG_MAGIC_CODEDIRECTORY      0xfade0c02u
#define KG_MAGIC_REQUIREMENTS       0xfade0c01u
#define KG_SLOT_CODEDIRECTORY       0x0000u
#define KG_SLOT_REQUIREMENTS        0x0002u
#define KG_SLOT_CMS                 0x10000u
#define KG_MAGIC_CMS_SIGNATURE      0xfade0b01u

// os_log debug bridge (matches main.m's PLOG prefix so idevicesyslog greps uniformly)
static void KGCSignerLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1,2);
static void KGCSignerLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    os_log_t lg = os_log_create("jp.amania.kagura", "probe");
    os_log(lg, "[probe-log] sign: %{public}@", s);
}

static const uint32_t CD_HASHLEN = 32;      // sha256
static const uint32_t CD_HASHTYPE_SHA256 = 2;
static const uint32_t CD_VERSION = 0x00020400;

static inline uint32_t be32(uint32_t v) { return __builtin_bswap32(v); }
// Big-endian load that is safe for unaligned pointers.
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return __builtin_bswap32(v); }

// ---------- DER writer ----------
typedef NSMutableData DERBuf;
static void der_len(DERBuf *d, size_t len) {
    if (len < 0x80) { uint8_t b = (uint8_t)len; [d appendBytes:&b length:1]; }
    else if (len <= 0xFF) { uint8_t h[2] = {0x81, (uint8_t)len}; [d appendBytes:h length:2]; }
    else if (len <= 0xFFFF) { uint8_t h[3] = {0x82, (uint8_t)(len >> 8), (uint8_t)(len & 0xFF)}; [d appendBytes:h length:3]; }
    else if (len <= 0xFFFFFF) { uint8_t h[4] = {0x83, (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len}; [d appendBytes:h length:4]; }
    else { uint8_t h[5] = {0x84, (uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len}; [d appendBytes:h length:5]; }
}

// ---------- minimal bounded DER reader (definite lengths only) ----------
// Reads one TLV at `*pos`; on success returns the content range and advances `*pos`
// past the element. Never reads outside [0, n).
static BOOL der_read(const uint8_t *b, size_t n, size_t *pos, uint8_t *tag, size_t *contentOff, size_t *contentLen) {
    size_t p = *pos;
    if (p >= n || n - p < 2) return NO;
    uint8_t t = b[p++];
    if ((t & 0x1f) == 0x1f) return NO;                 // multi-byte tags unsupported
    uint8_t l0 = b[p++];
    size_t len;
    if (l0 < 0x80) len = l0;
    else {
        unsigned count = l0 & 0x7f;
        if (count == 0 || count > 4 || n - p < count) return NO;
        len = 0;
        for (unsigned i = 0; i < count; i++) len = (len << 8) | b[p++];
    }
    if (len > n - p) return NO;
    *tag = t; *contentOff = p; *contentLen = len; *pos = p + len;
    return YES;
}

// Extracts the issuer Name (complete SEQUENCE TLV) and the serialNumber (complete
// INTEGER TLV) exactly as encoded in the certificate. CMS SignerIdentifier must
// carry these original bytes, not a normalized re-encoding.
static BOOL kg_cert_issuer_serial(NSData *cert, NSData **issuer, NSData **serial) {
    const uint8_t *b = cert.bytes; size_t n = cert.length;
    size_t pos = 0, co, cl; uint8_t t;
    if (!der_read(b, n, &pos, &t, &co, &cl) || t != 0x30 || pos != n) return NO;     // Certificate
    size_t p = co, end = co + cl;
    size_t tbsStart = p;
    if (!der_read(b, end, &p, &t, &co, &cl) || t != 0x30) return NO;                 // tbsCertificate
    (void)tbsStart;
    size_t q = co, qend = co + cl;
    size_t e0 = q;
    if (!der_read(b, qend, &q, &t, &co, &cl)) return NO;
    if (t == 0xA0) { e0 = q; if (!der_read(b, qend, &q, &t, &co, &cl)) return NO; }  // [0] version
    if (t != 0x02) return NO;                                                         // serialNumber
    *serial = [NSData dataWithBytes:b + e0 length:q - e0];
    if (!der_read(b, qend, &q, &t, &co, &cl) || t != 0x30) return NO;                // signature alg
    size_t i0 = q;
    if (!der_read(b, qend, &q, &t, &co, &cl) || t != 0x30) return NO;                // issuer
    *issuer = [NSData dataWithBytes:b + i0 length:q - i0];
    return YES;
}

// YES when `d` is exactly one definite-length TLV with the given tag.
static BOOL kg_is_single_tlv(NSData *d, uint8_t wantTag) {
    size_t pos = 0, co, cl; uint8_t t;
    return d.length && der_read(d.bytes, d.length, &pos, &t, &co, &cl) && t == wantTag && pos == d.length;
}
// Verifies that `cert`'s signature was made by `issuer`'s key (RSA PKCS#1 v1.5, SHA-256 or
// SHA-384) and that `issuer` is the named issuer. Checks signature binding only; it is NOT
// a trust, validity-period or revocation decision.
static BOOL kg_cert_signed_by(NSData *cert, NSData *issuerCert) {
    const uint8_t *b = cert.bytes; size_t n = cert.length;
    size_t pos = 0, co, cl; uint8_t t;
    if (!der_read(b, n, &pos, &t, &co, &cl) || t != 0x30 || pos != n) return NO;
    size_t p = co, end = co + cl, tbs0 = p;
    if (!der_read(b, end, &p, &t, &co, &cl) || t != 0x30) return NO;             // tbsCertificate
    NSData *tbs = [NSData dataWithBytes:b + tbs0 length:p - tbs0];
    if (!der_read(b, end, &p, &t, &co, &cl) || t != 0x30) return NO;             // signatureAlgorithm
    size_t aq = co, aend = co + cl, ao, al;
    if (!der_read(b, aend, &aq, &t, &ao, &al) || t != 0x06) return NO;
    static const uint8_t sha256RSA[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B};
    static const uint8_t sha384RSA[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0C};
    SecKeyAlgorithm alg = NULL;
    if (al == sizeof(sha256RSA) && !memcmp(b + ao, sha256RSA, al)) alg = kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256;
    else if (al == sizeof(sha384RSA) && !memcmp(b + ao, sha384RSA, al)) alg = kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA384;
    else return NO;
    if (!der_read(b, end, &p, &t, &co, &cl) || t != 0x03 || cl < 2 || b[co] != 0x00 || p != end) return NO;
    NSData *sig = [NSData dataWithBytes:b + co + 1 length:cl - 1];
    SecCertificateRef ic = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)issuerCert);
    if (!ic) return NO;
    SecKeyRef key = SecCertificateCopyKey(ic);
    CFRelease(ic);
    if (!key) return NO;
    BOOL ok = SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeVerify, alg) &&
              SecKeyVerifySignature(key, alg, (__bridge CFDataRef)tbs, (__bridge CFDataRef)sig, NULL);
    CFRelease(key);
    return ok;
}

static void der_seq(DERBuf *d, NSData *p) { uint8_t t = 0x30; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_set(DERBuf *d, NSData *p) { uint8_t t = 0x31; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_ctx(DERBuf *d, uint8_t n, NSData *p) { uint8_t t = (uint8_t)(0xA0 | n); [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_oid(DERBuf *d, const uint8_t *o, size_t n) { uint8_t t = 0x06; [d appendBytes:&t length:1]; der_len(d, n); [d appendBytes:o length:n]; }
static void der_oct(DERBuf *d, NSData *p) { uint8_t t = 0x04; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }

static const uint8_t OID_id_signedData[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
static const uint8_t OID_id_data[]       = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
static const uint8_t OID_msgDigest[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
static const uint8_t OID_signingTime[]   = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05};
static const uint8_t OID_contentType[]   = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03};
static const uint8_t OID_appleV1[]       = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x09, 0x01};   // 1.2.840.113635.100.9.1 (cdhashes plist)
static const uint8_t OID_appleV2[]       = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x09, 0x02};   // 1.2.840.113635.100.9.2 (cdhash)
static const uint8_t OID_sha256Full[]    = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const uint8_t OID_sha256[]        = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const uint8_t OID_sha256RSA[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
static const uint8_t OID_ou[]            = {0x55, 0x04, 0x0B};   // 2.5.4.11 OU

@implementation KGCSigner

+ (NSArray<NSData *> *)appleIntermediateCandidates {
    return @[[NSData dataWithBytes:kKGAppleWWDRG3 length:sizeof(kKGAppleWWDRG3)],
             [NSData dataWithBytes:kKGAppleWWDRG6 length:sizeof(kKGAppleWWDRG6)],
             [NSData dataWithBytes:kKGAppleWWDRG5 length:sizeof(kKGAppleWWDRG5)],
             [NSData dataWithBytes:kKGAppleWWDRG4 length:sizeof(kKGAppleWWDRG4)],
             [NSData dataWithBytes:kKGAppleWWDRG7 length:sizeof(kKGAppleWWDRG7)]];
}

// Returns `chain` unchanged when it already holds the certificate that signed the leaf;
// otherwise appends the one candidate whose key verifies the leaf's signature. Nothing is
// appended when no candidate verifies (self-signed, non-RSA, or an unknown issuer).
+ (NSArray<NSData *> *)completeChain:(NSArray<NSData *> *)chain leafDER:(NSData *)leafDER candidates:(NSArray<NSData *> *)candidates {
    for (NSData *c in chain) {
        if (![c isEqualToData:leafDER] && kg_cert_signed_by(leafDER, c)) return chain;
    }
    for (NSData *cand in candidates) {
        if (kg_cert_signed_by(leafDER, cand)) return [chain arrayByAddingObject:cand];
    }
    return chain;
}

// Load P12 -> { identity, team, leafDER, chainDERs }
+ (NSDictionary *)identityInfoForP12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    NSMutableDictionary *opts = [@{(__bridge id)kSecImportExportPassphrase: pass} mutableCopy];
#if TARGET_OS_OSX
    if (@available(macOS 15.0, *)) opts[(__bridge id)kSecImportToMemoryOnly] = @YES;
#endif
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || items == NULL || CFArrayGetCount(items) == 0) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:1 userInfo:
                         @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"SecPKCS12Import %d", (int)st]}];
        if (items) CFRelease(items);
        return nil;
    }
    NSDictionary *item = (__bridge NSDictionary *)CFArrayGetValueAtIndex(items, 0);
    id identObj = item[(__bridge id)kSecImportItemIdentity];
    if (!identObj) { if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:2 userInfo:nil]; CFRelease(items); return nil; }
    SecIdentityRef ident = (__bridge SecIdentityRef)identObj;
    // The returned dictionary retains the identity; no extra unmanaged retain.

    SecCertificateRef cert = NULL;
    if (SecIdentityCopyCertificate(ident, &cert) != errSecSuccess || !cert) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:2 userInfo:@{NSLocalizedDescriptionKey:@"Missing signing certificate"}];
        CFRelease(items); return nil;
    }
    NSData *leafDER = CFBridgingRelease(SecCertificateCopyData(cert));
    CFRelease(cert);

    // chain: leaf + issuer intermediates + root
    NSMutableArray<NSData *> *chain = [NSMutableArray array];
    NSArray<id> *chainItems = item[(__bridge id)kSecImportItemCertChain];
    for (id c in chainItems) {
        SecCertificateRef cc = (__bridge SecCertificateRef)c;
        if (!cc) continue;
        NSData *der = CFBridgingRelease(SecCertificateCopyData(cc));
        [chain addObject:der];
    }
    // ensure the leaf is first
    for (NSUInteger i = 0; i < chain.count; i++) {
        if ([chain[i] isEqualToData:leafDER] && i != 0) {
            NSData *shot = chain[0];
            chain[0] = chain[i]; chain[i] = shot;
            break;
        }
    }

    // team OU scan in the leaf DER. The leaf contains the ISSUER's OU ("G3", Apple WWDR)
    // BEFORE the subject's OU (the actual team id). Take the last OU whose value is a
    // 10-char alphanumeric (Apple team ids are exactly that shape).
    NSString *team = nil;
    { const uint8_t *b = leafDER.bytes; size_t n = leafDER.length;
      for (size_t i = 0; i + 4 < n; i++) {
          if (b[i] == 0x06 && b[i+1] == 0x03 && memcmp(b+i+2, OID_ou, 3) == 0) {
              size_t j = i + 5;
              if (j < n && (b[j] == 0x0C || b[j] == 0x13)) {
                  size_t l = b[j+1];
                  if (j + 2 + l <= n && l == 10) {
                      const uint8_t *v = b + j + 2;
                      BOOL alnum = YES;
                      for (size_t k = 0; k < l; k++) {
                          uint8_t c = v[k];
                          if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) { alnum = NO; break; }
                      }
                      if (alnum) {
                          team = [[NSString alloc] initWithBytes:v length:l encoding:NSUTF8StringEncoding];
                      }
                  }
              }
          }
      } }

    // A P12 exported without its issuer (and an iOS keychain without WWDR in the
    // import path) yields a chain of only the leaf. codesign always embeds the issuer.
    NSUInteger chainBefore = chain.count;
    chain = [[self completeChain:chain leafDER:leafDER candidates:[self appleIntermediateCandidates]] mutableCopy];
    BOOL chainCompleted = chain.count > chainBefore;

    if (err) *err = nil;
    unsigned char leafSha[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(leafDER.bytes, (CC_LONG)leafDER.length, leafSha);
    NSMutableString *fingerprint = [NSMutableString string];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [fingerprint appendFormat:@"%02x", leafSha[i]];
    NSDictionary *result = @{ @"identity": (__bridge id)ident,
              @"fingerprint": fingerprint,
              @"leafDER": leafDER,
              @"chain": chain,
              @"chainCompleted": @(chainCompleted),
              @"team": team ?: @"" };
    CFRelease(items);
    return result;
}


+ (NSData *)buildCodeDirectoryFor:(NSData *)codeBytes
                       identifier:(NSString *)ident
                             team:(NSString *)team
              specialSlotM1Bytes:(NSData * _Nullable)specM1     // Info.plist hash (slot -1)
              specialSlotM2Bytes:(NSData *)reqHash              // requirements hash (slot -2)
              specialSlotM3Bytes:(NSData * _Nullable)specM3     // CodeResources hash (slot -3)
             specialSlotCount:(uint32_t)specialCount
{
    if (![team length]) { return nil; }
    long page = (long)sysconf(_SC_PAGESIZE);   // 16384 on modern iPhones
    uint32_t pageSizeLB = 0; uint32_t ps = (uint32_t)page;
    while (ps >>= 1) pageSizeLB++;
    if ((uint32_t)1 << pageSizeLB != (uint32_t)page) { NSLog(@"page size not power of 2: %ld", page); return nil; }
    if (CD_HASHLEN != 32) { return nil; }
    uint32_t PAGE = (uint32_t)page;

    size_t fileLen = codeBytes.length;
    size_t nPages = (fileLen + PAGE - 1) / PAGE;
    const char *identC = ident.UTF8String; size_t identLen = strlen(identC) + 1;
    const char *teamC  = team.UTF8String;  size_t teamLen  = strlen(teamC) + 1;
    size_t nSpecial = specialCount ?: 3;
    if (nSpecial > 8) return nil;

    // Apple's actual v0x20400 layout (verified against an on-device valid blob):
    //   [0x58..]    identifier\0
    //   [pad to 32]
    //   [specStart..specStart+32n)   nSpecial slots, in order -n .. -1; THE LAST
    //                                32 bytes END EXACTLY AT hashOffset. hashOffset
    //                                therefore points ONLY at the first PAGE hash.
    //   [hashOffset..]               nPages page hashes
    //   [teamOffset..]               team\0
    // Special slot contents that Apple codesign produced (verified by re-computation):
    //   -1 = sha256(Info.plist), -2 = sha256(Requirements blob), -3 = sha256(CodeResources)
    size_t headSize  = 0x58;
    // Apple layout: identifier\0 THEN teamID\0 back-to-back, specials+page hashes follow.
    size_t teamOff   = headSize + identLen;
    size_t hashStart = (teamOff + teamLen + 31) & ~(size_t)31;     // specials+pages aligned
    hashStart += nSpecial * CD_HASHLEN;                            // hashOffset = first PAGE hash
    size_t cdSize    = hashStart + nPages * CD_HASHLEN;

    NSMutableData *cd = [NSMutableData dataWithCapacity:cdSize + 64];
    [cd increaseLengthBy:cdSize];
    uint8_t *B = cd.mutableBytes;
    memset(B, 0, cdSize);

    *(uint32_t*)(B + 0x00) = __builtin_bswap32(KG_MAGIC_CODEDIRECTORY);
    *(uint32_t*)(B + 0x04) = __builtin_bswap32((uint32_t)cdSize);
    *(uint32_t*)(B + 0x08) = __builtin_bswap32(CD_VERSION);
    *(uint32_t*)(B + 0x0c) = 0;
    *(uint32_t*)(B + 0x10) = __builtin_bswap32((uint32_t)hashStart);
    *(uint32_t*)(B + 0x14) = __builtin_bswap32((uint32_t)headSize);
    *(uint32_t*)(B + 0x18) = __builtin_bswap32((uint32_t)nSpecial);
    *(uint32_t*)(B + 0x1c) = __builtin_bswap32((uint32_t)nPages);
    *(uint32_t*)(B + 0x20) = __builtin_bswap32((uint32_t)fileLen);
    B[0x24] = (uint8_t)32;                 // hashSize
    B[0x25] = (uint8_t)2;                  // hashType = CS_HASHTYPE_SHA256
    B[0x26] = 0;                           // platform = none
    B[0x27] = (uint8_t)pageSizeLB;         // pageSize log2
    *(uint32_t*)(B + 0x28) = 0;            // spare2
    *(uint32_t*)(B + 0x2c) = 0;            // scatterOffset
    *(uint32_t*)(B + 0x30) = __builtin_bswap32((uint32_t)teamOff);
    *(uint32_t*)(B + 0x34) = 0;            // spare3
    *(uint64_t*)(B + 0x38) = 0;                                     // codeLimit64 = 0 (Apple)
    *(uint64_t*)(B + 0x40) = 0;                                     // execSegBase
    *(uint64_t*)(B + 0x48) = __builtin_bswap64([self execSegLimitForMachO:codeBytes fallback:fileLen]);
    *(uint64_t*)(B + 0x50) = 0;                                     // execSegFlags

    memcpy(B + headSize, identC, identLen);

    // Special slot -k lives at hashOffset - k*hashSize (slot -1 is adjacent to the first
    // page hash). Slots beyond nSpecial are not representable and are ignored.
    //   -1 Info.plist, -2 Requirements blob, -3 CodeResources (unwritten slots stay zero)
    if (specM1 && specM1.length == CD_HASHLEN && nSpecial >= 1) memcpy(B + hashStart - 1 * CD_HASHLEN, specM1.bytes, CD_HASHLEN);
    if (reqHash && reqHash.length == CD_HASHLEN && nSpecial >= 2) memcpy(B + hashStart - 2 * CD_HASHLEN, reqHash.bytes, CD_HASHLEN);
    if (specM3 && specM3.length == CD_HASHLEN && nSpecial >= 3) memcpy(B + hashStart - 3 * CD_HASHLEN, specM3.bytes, CD_HASHLEN);

    for (size_t p = 0; p < nPages; p++) {
        size_t off = p * PAGE;
        size_t len = (p == nPages - 1) ? (fileLen - off) : PAGE;
        unsigned char sha[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256((const char*)codeBytes.bytes + off, (CC_LONG)len, sha);
        memcpy(B + hashStart + p * CD_HASHLEN, sha, CD_HASHLEN);
    }
    memcpy(B + teamOff, teamC, teamLen);
    return cd;
}

// execSegLimit should equal the __TEXT segment vm size (Apple reference blob does that),
// not the signed code extent. Falls back to fileLen when __TEXT can't be found.
+ (uint64_t)execSegLimitForMachO:(NSData *)codeBytes fallback:(size_t)fileLen {
    const uint8_t *p = codeBytes.bytes;
    if (codeBytes.length < sizeof(struct mach_header_64)) return fileLen;
    struct mach_header_64 mh; memcpy(&mh, p, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) return fileLen;
    const uint8_t *lc = p + sizeof(mh);
    const uint8_t *end = p + sizeof(mh) + mh.sizeofcmds;
    if (end > p + codeBytes.length) return fileLen;
    while (lc + sizeof(struct load_command) <= end) {
        struct load_command hdr; memcpy(&hdr, lc, sizeof(hdr));
        if (hdr.cmdsize < sizeof(hdr) || hdr.cmdsize > (size_t)(end - lc)) return fileLen;
        if (hdr.cmd == LC_SEGMENT_64 && hdr.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg; memcpy(&seg, lc, sizeof(seg));
            if (strncmp(seg.segname, "__TEXT", 16) == 0) return seg.vmsize;
        }
        lc += hdr.cmdsize;
    }
    return fileLen;
}

// Returns the Requirements blob of an existing SuperBlob (bounded), or nil. This is
// informational only: signing never reuses it, because a designated requirement taken
// from another signer's certificate would not describe the imported identity.
+ (NSData *)harvestRequirements:(NSData *)wholeBlob {
    const uint8_t *p = wholeBlob.bytes; size_t n = wholeBlob.length;
    if (n < 12 || rd32(p) != KG_MAGIC_EMBEDDED_SIGNATURE) return nil;
    uint32_t sbLen = rd32(p + 4);
    uint32_t count = rd32(p + 8);
    if (sbLen > n || count > 8) return nil;
    for (uint32_t i = 0; i < count; i++) {
        if (12 + (size_t)i * 8 + 8 > n) return nil;
        uint32_t type = rd32(p + 12 + i * 8);
        size_t off = rd32(p + 12 + i * 8 + 4);
        if (type != KG_SLOT_REQUIREMENTS) continue;
        if (off > n || n - off < 12) return nil;
        size_t rqLen = rd32(p + off + 4);
        if (rqLen < 12 || rqLen > 0x1000 || rqLen > n - off) return nil;
        return [NSData dataWithBytes:p + off length:rqLen];
    }
    return nil;
}

// Harvest the ORIGINAL CodeDirectory's identifier (must stay consistent with the
// reused DR blob) plus its three special slot hashes (Info.plist / requirements /
// CodeResources — those reference unchanged external files, so they stay valid).
// Returns @{ identNSData, specM1, specM3 } or nil.
+ (NSDictionary *)harvestCDInfo:(NSData *)wholeBlob {
    const uint8_t *p = wholeBlob.bytes; size_t n = wholeBlob.length;
    if (n < 12) return nil;
    if (rd32(p) != KG_MAGIC_EMBEDDED_SIGNATURE) return nil;
    uint32_t sbLen = rd32(p + 4);
    uint32_t count = rd32(p + 8);
    if (sbLen > n || count > 8) return nil;
    for (uint32_t i = 0; i < count; i++) {
        if (12 + (size_t)i * 8 + 8 > n) return nil;
        uint32_t type = rd32(p + 12 + i * 8);
        size_t off = rd32(p + 12 + i * 8 + 4);
        if (type != KG_SLOT_CODEDIRECTORY) continue;
        if (off > n || n - off < 0x28) return nil;
        const uint8_t *c = p + off;
        size_t cdLen = rd32(c + 4);
        if (cdLen > n - off || cdLen < 0x28) return nil;
        size_t hashOff  = rd32(c + 0x10);
        size_t identOff = rd32(c + 0x14);
        uint32_t nSpec  = rd32(c + 0x18);
        if (c[0x24] != CD_HASHLEN || nSpec == 0 || nSpec > 8) return nil;
        if (identOff < 0x28 || identOff >= hashOff || hashOff > cdLen || hashOff < (size_t)nSpec * CD_HASHLEN) return nil;
        size_t identLen = strnlen((const char *)(c + identOff), hashOff - identOff);
        if (identLen == 0 || identLen >= hashOff - identOff) return nil;
        NSMutableDictionary *r = [@{ @"ident": [NSData dataWithBytes:c + identOff length:identLen] } mutableCopy];
        r[@"specM1"] = [NSData dataWithBytes:c + hashOff - 1 * CD_HASHLEN length:CD_HASHLEN];   // Info.plist
        if (nSpec >= 3) r[@"specM3"] = [NSData dataWithBytes:c + hashOff - 3 * CD_HASHLEN length:CD_HASHLEN]; // CodeResources
        return r;
    }
    return nil;
}

// DER helper for indefinite-length (BER-style) wrappers — Apple's outer CMS layers.
static void der_indef(DERBuf *d, uint8_t tag, const void *body, size_t len) {
    uint8_t h[2] = { tag, 0x80 };
    static const uint8_t eoc[2] = { 0x00, 0x00 };
    [d appendBytes:h length:2]; [d appendBytes:body length:len]; [d appendBytes:eoc length:2];
}

// CMS in Apple codesign's exact shape (verified against an on-device valid blob):
//   SEQUENCE(indef){ OID signedData, [0](indef){ SEQUENCE(indef){
//      INTEGER 1, SET(def) { SEQ{ OID sha256, NULL } },
//      SEQUENCE(indef){ OID pkcs7-data },           // detached — no eContent
//      [0](def) certificates, SET(def) signerInfos } } }
// signerInfo: INTEGER 1, SEQ{ issuer, serial }, SEQ{ OID sha256, NULL },
//             [0] signedAttrs {contentType, signingTime, messageDigest},
//             SEQ{ OID sha256RSA, NULL }, OCTET STRING sig
// The RSA signature = SHA256( 0x31-tagged attrs bytes ) (Apple signs its stored bytes).
+ (NSData *)buildCMSForCD:(NSData *)cd
                issuerDER:(NSData *)issuerDER
                serialDER:(NSData *)serialDER
                  leafDER:(NSData *)leafDER
                chainDERs:(NSArray<NSData *> *)chainDERs
                   keyRef:(SecKeyRef)privKey
                    error:(NSError **)err {
    // The signer identity comes from the imported certificate, never from constants:
    //   issuerDER  complete issuer Name SEQUENCE TLV, exactly as encoded in leafDER
    //   serialDER  complete serialNumber INTEGER TLV, exactly as encoded in leafDER
    //   leafDER    the signing certificate; chainDERs the other certificates (leaf optional)
    NSData *certIssuer = nil, *certSerial = nil;
    NSString *bad = nil;
    if (!cd.length || !privKey) bad = @"missing code directory or key";
    else if (!kg_is_single_tlv(issuerDER, 0x30) || !kg_is_single_tlv(serialDER, 0x02)) bad = @"issuer/serial must be complete DER TLVs";
    else if (!kg_cert_issuer_serial(leafDER, &certIssuer, &certSerial)) bad = @"unparseable signing certificate";
    else if (![certIssuer isEqualToData:issuerDER] || ![certSerial isEqualToData:serialDER]) bad = @"issuer/serial do not belong to the signing certificate";
    else if (!SecKeyIsAlgorithmSupported(privKey, kSecKeyOperationTypeSign, kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256)) bad = @"signing key is not an RSA key usable for SHA-256 PKCS#1";
    if (bad) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:7 userInfo:@{NSLocalizedDescriptionKey: bad}];
        return nil;
    }
    unsigned char cdSha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(cd.bytes, (CC_LONG)cd.length, cdSha);
    NSData *cdShaData = [NSData dataWithBytes:cdSha length:CC_SHA256_DIGEST_LENGTH];

    // ---- signedAttrs (Apple's exact order: contentType, signingTime, messageDigest)
    // contentType attr = SEQ { OID-id-contentType (1.2.840.113549.1.9.3),
    //                          SET { OID-id-data (pkcs7-data) } }
    DERBuf *aCT = [NSMutableData data];
    { DERBuf *v = [NSMutableData data]; der_oid(v, OID_contentType, sizeof(OID_contentType));
      { DERBuf *val = [NSMutableData data]; der_oid(val, OID_id_data, sizeof(OID_id_data));
        DERBuf *valSet = [NSMutableData data]; der_set(valSet, val);
        [v appendData:valSet]; }
      der_seq(aCT, v); }
    DERBuf *aST = [NSMutableData data];
    { NSDateFormatter *df = [[NSDateFormatter alloc] init];
      df.dateFormat = @"yyMMddHHmmss'Z'";
      df.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
      NSString *ts = [df stringFromDate:[NSDate date]].uppercaseString;
      DERBuf *v = [NSMutableData data]; der_oid(v, OID_signingTime, sizeof(OID_signingTime));
      { // SET { UTCTIME }
        DERBuf *tv = [NSMutableData data];
        uint8_t tt[2] = { 0x17, (uint8_t)ts.length };
        [tv appendBytes:tt length:2];
        [tv appendBytes:ts.UTF8String length:ts.length];
        DERBuf *tset = [NSMutableData data]; der_set(tset, tv);
        [v appendData:tset]; }
      der_seq(aST, v); }
    DERBuf *aMD = [NSMutableData data];
    { DERBuf *v = [NSMutableData data];
      der_oid(v, OID_msgDigest, sizeof(OID_msgDigest));
      { DERBuf *val = [NSMutableData data]; der_oct(val, cdShaData);
        DERBuf *valSet = [NSMutableData data]; der_set(valSet, val);
        [v appendData:valSet]; }
      der_seq(aMD, v); }

    // AppleV2: cdhash attribute (1.2.840.113635.100.9.2):
    //   SEQ { OID.9.2, SET { SEQ { OID sha256, OCTET STRING cdhash } } }
    DERBuf *aCD = [NSMutableData data];
    { DERBuf *v = [NSMutableData data]; der_oid(v, OID_appleV2, sizeof(OID_appleV2));
      { DERBuf *inner = [NSMutableData data];
        der_oid(inner, OID_sha256Full, sizeof(OID_sha256Full));
        der_oct(inner, cdShaData);
        DERBuf *innerSeq = [NSMutableData data]; der_seq(innerSeq, inner);
        DERBuf *valSet = [NSMutableData data]; der_set(valSet, innerSeq);
        [v appendData:valSet]; }
      der_seq(aCD, v); }

    // AppleV1: cdhashesDER-plist attribute (1.2.840.113635.100.9.1):
    //   SEQ { OID.9.1, SET { OCTET STRING (XML plist: cdhashes=[<base64 cdhash>]) } }
    DERBuf *aPL = [NSMutableData data];
    { // codesign stores the SHA-256 cdhash TRUNCATED to 20 bytes in the plist
      unsigned char cdShaT20[20];
      memcpy(cdShaT20, cdSha, 20);
      NSData *trunc = [NSData dataWithBytes:cdShaT20 length:20];
      NSString *b64s = [trunc base64EncodedStringWithOptions:0];
      NSString *plist = [NSString stringWithFormat:
          @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>cdhashes</key>\n\t<array>\n\t\t<data>\n\t\t%@\n\t\t</data>\n\t</array>\n</dict>\n</plist>\n",
          b64s];
      const char *pc = plist.UTF8String; size_t plen = strlen(pc);
      DERBuf *v = [NSMutableData data]; der_oid(v, OID_appleV1, sizeof(OID_appleV1));
      { DERBuf *p8 = [NSMutableData data];
        uint8_t ph[4] = { 0x04, 0x82, 0, 0 };
        ph[2] = (uint8_t)((plen >> 8) & 0xFF); ph[3] = (uint8_t)(plen & 0xFF);
        [p8 appendBytes:ph length:4]; [p8 appendBytes:pc length:plen];
        DERBuf *plw = [NSMutableData data];
        uint8_t ss[4] = { 0x31, 0x82, 0, 0 };
        ss[2] = (uint8_t)(((plen + 4) >> 8) & 0xFF); ss[3] = (uint8_t)((plen + 4) & 0xFF);
        [plw appendBytes:ss length:4]; [plw appendData:p8];
        [v appendData:plw]; }
      der_seq(aPL, v); }

    DERBuf *attrs = [NSMutableData data];
    [attrs appendData:aCT]; [attrs appendData:aST]; [attrs appendData:aMD];
    [attrs appendData:aCD]; [attrs appendData:aPL];

    // RFC 5652 / Apple practice: the CMS signature input is the attrs block with the
    // [0] IMPLICIT tag replaced by the SET OF tag (0x31).
    NSMutableData *saForHash = [NSMutableData data];
    { uint8_t t = 0x31; [saForHash appendBytes:&t length:1]; der_len(saForHash, attrs.length); [saForHash appendData:attrs]; }
    unsigned char saSha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(saForHash.bytes, (CC_LONG)saForHash.length, saSha);
    NSData *saShaData = [NSData dataWithBytes:saSha length:CC_SHA256_DIGEST_LENGTH];

    CFErrorRef sigErr = NULL;
    NSData *sig = CFBridgingRelease(SecKeyCreateSignature(privKey,
                            kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256,
                            (__bridge CFDataRef)saShaData, &sigErr));
    if (!sig) {
        if (err) *err = (__bridge NSError *)sigErr;
        return nil;
    }

    // ---- SignerInfo (all definite)
    // sid = IssuerAndSerialNumber = SEQ { NameTLV (raw), SerialTLV (raw) } — the Name
    // replicates ONE of these bytes directly (by definition Name is an SEQ itself).
    DERBuf *sid = [NSMutableData data];
    [sid appendData:issuerDER];
    [sid appendData:serialDER];
    DERBuf *sidSeq = [NSMutableData data]; der_seq(sidSeq, sid);

    DERBuf *dAlg = [NSMutableData data];
    der_oid(dAlg, OID_sha256, sizeof(OID_sha256));
    { uint8_t nu[2] = {0x05, 0x00}; [dAlg appendBytes:nu length:2]; }
    DERBuf *dAlgSeq = [NSMutableData data]; der_seq(dAlgSeq, dAlg);

    DERBuf *attrsCtx = [NSMutableData data];
    { uint8_t t = 0xA0; [attrsCtx appendBytes:&t length:1]; der_len(attrsCtx, attrs.length); [attrsCtx appendData:attrs]; }

    DERBuf *sigAlg = [NSMutableData data];
    der_oid(sigAlg, OID_sha256RSA, sizeof(OID_sha256RSA));
    { uint8_t nu[2] = {0x05, 0x00}; [sigAlg appendBytes:nu length:2]; }
    DERBuf *sigAlgSeq = [NSMutableData data]; der_seq(sigAlgSeq, sigAlg);

    DERBuf *si = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [si appendBytes:v length:3]; }  // version=1
    [si appendData:sidSeq]; [si appendData:dAlgSeq]; [si appendData:attrsCtx]; [si appendData:sigAlgSeq];
    der_oct(si, sig);
    DERBuf *siSeq = [NSMutableData data]; der_seq(siSeq, si);
    DERBuf *siSet = [NSMutableData data]; der_set(siSet, siSeq);

    // ---- certificates [0]: the imported chain (intermediates, root) then the signing
    // certificate LAST, matching codesign's ordering. Duplicates are dropped.
    DERBuf *certsSeq = [NSMutableData data];
    NSMutableArray<NSData *> *emitted = [NSMutableArray array];
    for (NSData *c in chainDERs) {
        if ([c isEqualToData:leafDER] || [emitted containsObject:c] || !kg_is_single_tlv(c, 0x30)) continue;
        [emitted addObject:c]; [certsSeq appendData:c];
    }
    [certsSeq appendData:leafDER];
    DERBuf *certsCtx = [NSMutableData data]; der_ctx(certsCtx, 0, certsSeq);

    // ---- SignedData body (indefinite SEQUENCE wrapper applied below)
    DERBuf *sdBody = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [sdBody appendBytes:v length:3]; }  // version=1
    { DERBuf *alg = [NSMutableData data];
      der_oid(alg, OID_sha256, sizeof(OID_sha256));
      { uint8_t nu[2] = {0x05, 0x00}; [alg appendBytes:nu length:2]; }
      DERBuf *algSeq = [NSMutableData data]; der_seq(algSeq, alg);
      DERBuf *algSet = [NSMutableData data]; der_set(algSet, algSeq);
      [sdBody appendData:algSet]; }
    { DERBuf *encapBody = [NSMutableData data];
      der_oid(encapBody, OID_id_data, sizeof(OID_id_data));
      DERBuf *encap = [NSMutableData data];
      der_indef(encap, 0x30, encapBody.bytes, encapBody.length);
      [sdBody appendData:encap]; }
    [sdBody appendData:certsCtx];
    [sdBody appendData:siSet];
    DERBuf *sdSeq = [NSMutableData data];      // SEQUENCE (indefinite)
    der_indef(sdSeq, 0x30, sdBody.bytes, sdBody.length);

    // ---- ContentInfo [0] (indefinite)
    DERBuf *ctx0 = [NSMutableData data];
    der_indef(ctx0, 0xA0, sdSeq.bytes, sdSeq.length);

    // ---- outer SEQUENCE (indefinite)
    DERBuf *outer = [NSMutableData data];
    der_oid(outer, OID_id_signedData, sizeof(OID_id_signedData));
    [outer appendData:ctx0];
    DERBuf *cms = [NSMutableData data];
    der_indef(cms, 0x30, outer.bytes, outer.length);

    if (err) *err = nil;
    return cms;
}

+ (NSData *)buildSuperBlobCD:(NSData *)cd requirements:(NSData *)req cms:(NSData *)cms {
    uint32_t blobLen = 12 + 3 * 8 + (uint32_t)cd.length + (uint32_t)req.length + 8 + (uint32_t)cms.length;   // +8: CMS SignatureBlob wrapper
    NSMutableData *blob = [NSMutableData dataWithCapacity:blobLen];
    struct { uint32_t magic, length, count; } hdr = { be32(KG_MAGIC_EMBEDDED_SIGNATURE), be32(blobLen), be32(3) };
    [blob appendBytes:&hdr length:12];
    uint32_t off = 12 + 3 * 8;
    struct { uint32_t type, offset; } e;
    e.type = be32(KG_SLOT_CODEDIRECTORY); e.offset = be32(off); [blob appendBytes:&e length:8]; off += (uint32_t)cd.length;
    e.type = be32(KG_SLOT_REQUIREMENTS);  e.offset = be32(off); [blob appendBytes:&e length:8]; off += (uint32_t)req.length;
    e.type = be32(KG_SLOT_CMS);           e.offset = be32(off); off += (uint32_t)(8 + cms.length); (void)off;
    // CMS lives inside the "SignatureBlob" wrapper: magic 0xfade0b01 + BE length + DER.
    uint32_t cmsWrapLen = (uint32_t)(8 + cms.length);
    [blob appendBytes:&e length:8];
    struct { uint32_t magic, length; } wh = { be32(KG_MAGIC_CMS_SIGNATURE), be32(cmsWrapLen) };
    [blob appendData:cd]; [blob appendData:req];
    [blob appendBytes:&wh length:8]; [blob appendData:cms];
    return blob;
}

+ (NSData *)addSignatureSlotToFile:(NSData *)file coff:(uint32_t *)coffOut error:(NSError **)err {
    if (file.length < sizeof(struct mach_header_64)) return nil;
    struct mach_header_64 mh; memcpy(&mh, file.bytes, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.sizeofcmds > file.length - sizeof(mh)) return nil;
    uint64_t headerEnd = sizeof(mh) + mh.sizeofcmds;
    uint64_t ceiling = file.length;
    { const uint8_t *ptr = (const uint8_t *)file.bytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          const struct load_command *lc = (const struct load_command *)ptr;
          if (lc->cmdsize < sizeof(*lc) || (uint64_t)(ptr - (const uint8_t *)file.bytes) + lc->cmdsize > headerEnd) return nil;
          if (lc->cmd == LC_SEGMENT_64) {
              const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
              if (seg->fileoff == 0) {
                  const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                  for (uint32_t s = 0; s < seg->nsects; s++)
                      if (sec[s].offset && sec[s].offset < ceiling) ceiling = sec[s].offset;
              }
          }
          ptr += lc->cmdsize;
      } }
    if (headerEnd + sizeof(struct linkedit_data_command) > ceiling)
        return nil;
    uint64_t sigOff = (file.length + 15) & ~15ULL;
    NSMutableData *body = [file mutableCopy];
    if (body.length < sigOff) [body increaseLengthBy:(NSUInteger)(sigOff - body.length)];
    struct linkedit_data_command command = { .cmd = LC_CODE_SIGNATURE, .cmdsize = sizeof(command),
                                             .dataoff = (uint32_t)sigOff, .datasize = 0 };
    memcpy((uint8_t *)body.mutableBytes + headerEnd, &command, sizeof(command));
    mh.ncmds++;
    mh.sizeofcmds += sizeof(command);
    memcpy(body.mutableBytes, &mh, sizeof(mh));
    *coffOut = (uint32_t)sigOff;
    return body;
}

+ (NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    return [self signFileAt:path p12:p12 pass:pass dynamicRequirements:NO error:err];
}

+ (NSData *)requirementsForIdentifier:(NSString *)identifier certificate:(NSData *)certificate {
    // Designated requirement: identifier <id> AND certificate leaf = H<sha1>.
    // Bind to the actual imported certificate, never the development template's team.
    NSMutableData *expression = [NSMutableData data];
    void (^word)(uint32_t) = ^(uint32_t value) {
        uint32_t big = be32(value); [expression appendBytes:&big length:4];
    };
    void (^bytes)(NSData *) = ^(NSData *data) {
        word((uint32_t)data.length); [expression appendData:data];
        uint8_t padding[3] = {0}; [expression appendBytes:padding length:(4 - data.length % 4) % 4];
    };
    word(6); // opAnd
    word(2); // opIdent
    bytes([identifier dataUsingEncoding:NSUTF8StringEncoding]);
    word(4); word(0); // opAnchorHash, leaf slot
    unsigned char hash[CC_SHA1_DIGEST_LENGTH]; CC_SHA1(certificate.bytes, (CC_LONG)certificate.length, hash);
    bytes([NSData dataWithBytes:hash length:sizeof(hash)]);
    uint32_t set[] = {be32(0xfade0c01), be32((uint32_t)(32 + expression.length)), be32(1), be32(3), be32(20),
                      be32(0xfade0c00), be32((uint32_t)(12 + expression.length)), be32(1)};
    NSMutableData *result = [NSMutableData dataWithBytes:set length:sizeof(set)];
    [result appendData:expression];
    return result;
}

+ (NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass dynamicRequirements:(BOOL)dynamicRequirements error:(NSError **)err {
    return [self signFileAt:path p12:p12 pass:pass identifier:nil error:err];
}

+ (NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass identifier:(NSString *)forcedIdentifier error:(NSError **)err {
    NSError *e = nil;
    NSDictionary *info = [self identityInfoForP12:p12 pass:pass error:&e];
    if (!info) { if (err) *err = e; return nil; }
    SecIdentityRef identity = (__bridge SecIdentityRef)info[@"identity"];
    NSString *team = info[@"team"];
    NSData *leafDER = info[@"leafDER"];
    NSArray<NSData *> *chain = info[@"chain"];

    NSData *file = [NSData dataWithContentsOfFile:path];
    if (!file || file.length < 64) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:3 userInfo:@{NSLocalizedDescriptionKey: @"file too small"}];
        return nil;
    }
    struct mach_header_64 mh; memcpy(&mh, file.bytes, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.sizeofcmds > file.length - sizeof(mh) || mh.ncmds > mh.sizeofcmds / 8) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:4 userInfo:@{NSLocalizedDescriptionKey:@"Invalid arm64 Mach-O header"}];
        return nil;
    }
    uint32_t coff = 0, csize = 0;
    { uint8_t *ptr = (uint8_t*)file.bytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          size_t offset = (size_t)(ptr - (uint8_t *)file.bytes);
          if (offset + sizeof(struct load_command) > sizeof(mh) + mh.sizeofcmds) return nil;
          struct linkedit_data_command *led = (struct linkedit_data_command*)ptr;
          if (led->cmdsize < sizeof(struct load_command) || led->cmdsize > sizeof(mh) + mh.sizeofcmds - offset ||
              (led->cmd == LC_CODE_SIGNATURE && led->cmdsize < sizeof(*led))) return nil;
          if (led->cmd == LC_CODE_SIGNATURE) { coff = led->dataoff; csize = led->datasize; }
          ptr += led->cmdsize;
      } }
    if (!coff) {
        uint32_t newCoff = 0;
        NSData *withSlot = [self addSignatureSlotToFile:file coff:&newCoff error:&e];
        if (!withSlot) {
            if (err) *err = e ?: [NSError errorWithDomain:@"KGCSigner" code:4
                userInfo:@{NSLocalizedDescriptionKey: @"no room for an LC_CODE_SIGNATURE"}];
            return nil;
        }
        file = withSlot;
        coff = newCoff;
        csize = 0;
        memcpy(&mh, file.bytes, sizeof(mh));
    }
    if (coff > file.length) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:4 userInfo:@{NSLocalizedDescriptionKey: @"invalid LC_CODE_SIGNATURE"}];
        return nil;
    }

    NSData *codePrefix = [file subdataWithRange:NSMakeRange(0, coff)];

    // Harvest (the blob region, not the whole file!): an existing valid SuperBlob's
    // Requirements + CD identifier + external-file
    // special hashes (Info.plist / CodeResources) stay valid across a re-sign — they do
    // not depend on the bytes we change (the CS blob lives beyond the hashed code range).
    NSData *blobRegion = [file subdataWithRange:NSMakeRange(coff, file.length - coff)];
    NSDictionary *cdInfo = [self harvestCDInfo:blobRegion];
    // Identifier: keep the one already sealed in the file; otherwise derive it. The
    // designated requirement is ALWAYS generated from the imported certificate, so it
    // never carries another signer's identity. `dynamicRequirements` is retained for
    // API compatibility and no longer selects a different behaviour.
    NSString *ident = nil;
    if (forcedIdentifier.length) {
        // A file loaded into a process is validated against that process's provisioning
        // profile, which AMFI selects by team + CodeDirectory identifier; the caller passes
        // the loading process's identifier instead of the guest's own.
        ident = forcedIdentifier;
    } else {
        if (cdInfo) ident = [[NSString alloc] initWithData:cdInfo[@"ident"] encoding:NSUTF8StringEncoding];
        if (!ident.length) ident = [@"jp.amania.kagura.guest." stringByAppendingString:path.lastPathComponent];
    }
    KGCSignerLog(@"sign: ident %@, DR generated from imported certificate", ident);
    NSData *req = [self requirementsForIdentifier:ident certificate:leafDER];
    unsigned char reqSha[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(req.bytes, (CC_LONG)req.length, reqSha);
    NSData *reqHash = [NSData dataWithBytes:reqSha length:CC_SHA256_DIGEST_LENGTH];

    // Signer identifiers are the certificate's own encoded issuer/serial.
    NSData *issuerDER = nil, *serialDER = nil;
    if (!kg_cert_issuer_serial(leafDER, &issuerDER, &serialDER)) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:7 userInfo:@{NSLocalizedDescriptionKey: @"unparseable signing certificate"}];
        return nil;
    }
    SecKeyRef privKey = NULL;
    SecIdentityCopyPrivateKey(identity, &privKey);
    if (!privKey) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:2 userInfo:@{NSLocalizedDescriptionKey: @"identity has no private key"}];
        return nil;
    }
    NSError *e2 = nil;

    // PASS 1: determine blobLen (CD length is content-independent: page count, ident and
    // team string lengths stay stable), then prepare the FINAL file body — truncation +
    // LC updates. The page hashes are computed AFTER, over the final body bytes.
    // nSpecial=2: slot -2 = sha256(Requirements blob), slot -1 = Info.plist (left zero:
    // a bare Mach-O has none, and a bundle main binary's Info.plist is not bound here).
    NSData *cd1 = [self buildCodeDirectoryFor:codePrefix identifier:ident team:team
                          specialSlotM1Bytes:nil
                          specialSlotM2Bytes:reqHash
                          specialSlotM3Bytes:nil
                        specialSlotCount:2];
    if (!cd1) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:6 userInfo:@{NSLocalizedDescriptionKey: @"CD build failed"}];
        CFRelease(privKey);
        return nil;
    }
    NSData *cms1 = [self buildCMSForCD:cd1 issuerDER:issuerDER serialDER:serialDER leafDER:leafDER
                            chainDERs:chain keyRef:privKey error:&e2];
    if (!cms1) { if (err) *err = e2; CFRelease(privKey); return nil; }
    uint32_t blobLen = (uint32_t)(12 + 3 * 8 + cd1.length + req.length + 8 + cms1.length);
    // Arbitrary IPAs reserve a small signature slot (often 1440 bytes) while a
    // certificate chain needs more. Grow the file at EOF and update the
    // LC_CODE_SIGNATURE size / __LINKEDIT extent; the hashed code prefix and its
    // length are unchanged.
    NSMutableData *body = [file mutableCopy];
    { uint8_t *ptr = (uint8_t*)body.mutableBytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          struct load_command *lc = (struct load_command *)ptr;
          if (lc->cmd == LC_CODE_SIGNATURE) ((struct linkedit_data_command *)lc)->datasize = blobLen;
          if (lc->cmd == LC_SEGMENT_64) {
              struct segment_command_64 *seg = (struct segment_command_64 *)lc;
              if (!strncmp(seg->segname, "__LINKEDIT", 16)) {
                  uint64_t end = coff + blobLen;
                  if (end > body.length) [body increaseLengthBy:(NSUInteger)(end - body.length)];
                  seg->filesize = end - seg->fileoff;
                  uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
                  seg->vmsize = (seg->filesize + page - 1) & ~(page - 1);
              }
          }
          ptr += lc->cmdsize;
      } }
    if (body.length < coff + blobLen) [body increaseLengthBy:(NSUInteger)(coff + blobLen - body.length)];
    // __LINKEDIT now ends exactly at the new blob. An oversized original slot (or any
    // bytes after it) would otherwise survive as stale trailing data outside every
    // segment and outside LC_CODE_SIGNATURE, which `codesign --strict` rejects.
    if (body.length > coff + blobLen) [body setLength:(NSUInteger)(coff + blobLen)];

    // PASS 2: page hashes over the FINAL body bytes (the LC edits above live in page 0!)
    NSData *codePrefix2 = [body subdataWithRange:NSMakeRange(0, coff)];
    NSData *cd = [self buildCodeDirectoryFor:codePrefix2 identifier:ident team:team
                          specialSlotM1Bytes:nil
                          specialSlotM2Bytes:reqHash
                          specialSlotM3Bytes:nil
                        specialSlotCount:2];
    NSMutableData *newFile = body;
    NSData *cms = [self buildCMSForCD:cd issuerDER:issuerDER serialDER:serialDER leafDER:leafDER
                            chainDERs:chain keyRef:privKey error:&e2];
    CFRelease(privKey);
    if (!cms) { if (err) *err = e2; return nil; }
    NSData *blob = [self buildSuperBlobCD:cd requirements:req cms:cms];
    NSAssert(blob.length == blobLen, @"blobLen drift %lu != %u", (unsigned long)blob.length, blobLen);
    memcpy(newFile.mutableBytes + coff, blob.bytes, blob.length);
    if (![newFile writeToFile:path atomically:YES]) {
        if (err) *err = [NSError errorWithDomain:@"KGCSigner" code:6 userInfo:@{NSLocalizedDescriptionKey: @"write failed"}];
        return nil;
    }
    return @{ @"blobLength": @(blob.length), @"team": team,
              @"cdSize": @(cd.length), @"cmsSize": @(cms.length) };
}

// ---------- bounded page-hash integrity check ----------
//
// SCOPE: this is an INTEGRITY check only. It parses the LC_CODE_SIGNATURE SuperBlob,
// selects the primary CodeDirectory, and recomputes every SHA-256 page hash (plus the
// Requirements special-slot hash) from the CURRENT file bytes. It catches stale
// signatures and same-length in-place edits that size/mtime stamps miss.
//
// It does NOT validate the CMS signature, the signer's certificate chain, trust,
// entitlements, expiry or revocation, and a PASS says nothing about whether iOS will
// accept the signature. Anyone able to write the file can recompute page hashes, so
// a PASS is not an authenticity claim.
//
// Every offset, count and length is range-checked with 64-bit arithmetic before use.

static NSError *kg_verify_error(NSInteger code, NSString *what) {
    return [NSError errorWithDomain:@"KGCSigner" code:code userInfo:
            @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"verify failed: %@", what]}];
}

// Validates a CodeDirectory at `cd` (cdLen bytes, already inside the file) against `code`.
// Returns nil on success or a failure description; *mismatch=YES for a hash mismatch.
static NSString *kg_check_codedirectory(const uint8_t *cd, size_t cdLen, const uint8_t *file, size_t fileLen,
                                        uint64_t sigOff, const uint8_t *reqBlob, size_t reqLen, BOOL *mismatch) {
    if (cdLen < 0x30) return @"code directory too small";
    if (rd32(cd) != KG_MAGIC_CODEDIRECTORY) return @"bad code directory magic";
    if (rd32(cd + 4) != cdLen) return @"code directory length disagrees with superblob";
    uint32_t version = rd32(cd + 8);
    if (version < 0x20001 || version > 0x2ffff) return @"unsupported code directory version";
    size_t minHeader = version >= 0x20400 ? 0x58 : version >= 0x20300 ? 0x40 : version >= 0x20200 ? 0x38
                     : version >= 0x20100 ? 0x34 : 0x30;
    if (cdLen < minHeader) return @"code directory shorter than its version's header";

    uint64_t hashOffset = rd32(cd + 0x10), identOffset = rd32(cd + 0x14);
    uint64_t nSpecial = rd32(cd + 0x18), nCode = rd32(cd + 0x1c);
    uint64_t codeLimit = rd32(cd + 0x20);
    uint8_t hashSize = cd[0x24], hashType = cd[0x25], pageExp = cd[0x27];     // all single BYTES
    if (version >= 0x20300 && codeLimit == 0) {
        uint64_t hi; memcpy(&hi, cd + 0x38, 8); codeLimit = __builtin_bswap64(hi);
    }
    if (hashType != CD_HASHTYPE_SHA256 || hashSize != CD_HASHLEN) return @"unsupported hash type/size (SHA-256 only)";
    if (pageExp != 0 && (pageExp < 12 || pageExp > 24)) return @"page size exponent out of range";
    if (nSpecial > 64) return @"too many special slots";
    if (codeLimit == 0 || codeLimit > fileLen) return @"codeLimit outside file";
    if (codeLimit > sigOff) return @"hashed range overlaps the signature";

    uint64_t pageSize = pageExp ? (1ull << pageExp) : codeLimit;     // exponent 0 = one page
    uint64_t expectSlots = (codeLimit + pageSize - 1) / pageSize;
    if (nCode != expectSlots) return @"code slot count does not match codeLimit/page size";

    if (identOffset < minHeader || identOffset >= cdLen) return @"identifier offset out of range";
    if (!memchr(cd + identOffset, 0, (size_t)(cdLen - identOffset))) return @"identifier not terminated";
    if (version >= 0x20100) {
        uint64_t teamOffset = rd32(cd + 0x30);
        if (teamOffset) {
            if (teamOffset < minHeader || teamOffset >= cdLen) return @"team offset out of range";
            if (!memchr(cd + teamOffset, 0, (size_t)(cdLen - teamOffset))) return @"team id not terminated";
        }
    }
    // Hash array: [hashOffset - nSpecial*32, hashOffset + nCode*32) must lie inside the CD.
    uint64_t specialBytes = nSpecial * hashSize, codeBytes = nCode * hashSize;
    if (hashOffset > cdLen || hashOffset < specialBytes || hashOffset - specialBytes < minHeader) return @"hash offset out of range";
    if (codeBytes > cdLen - hashOffset) return @"code hashes overflow the code directory";

    // Requirements special slot (-2) must match the Requirements blob that ships with it.
    if (reqBlob && nSpecial >= 2) {
        uint8_t sha[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(reqBlob, (CC_LONG)reqLen, sha);
        if (memcmp(sha, cd + hashOffset - 2 * (uint64_t)hashSize, hashSize) != 0) { *mismatch = YES; return @"requirements slot hash mismatch"; }
    }
    for (uint64_t slot = 0; slot < nCode; slot++) {
        uint64_t start = slot * pageSize;
        uint64_t len = MIN(pageSize, codeLimit - start);
        uint8_t sha[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(file + start, (CC_LONG)len, sha);
        if (memcmp(sha, cd + hashOffset + slot * hashSize, hashSize) != 0) {
            *mismatch = YES;
            return [NSString stringWithFormat:@"page hash mismatch at slot %llu", slot];
        }
    }
    return nil;
}

+ (BOOL)verifyFileAt:(NSString *)path error:(NSError **)err {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data || data.length < sizeof(struct mach_header_64)) {
        if (err) *err = kg_verify_error(10, @"unreadable or too small");
        return NO;
    }
    const uint8_t *file = data.bytes; size_t fileLen = data.length;
    struct mach_header_64 mh; memcpy(&mh, file, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) { if (err) *err = kg_verify_error(10, @"not a thin 64-bit little-endian Mach-O"); return NO; }
    if (mh.sizeofcmds > fileLen - sizeof(mh) || mh.ncmds > mh.sizeofcmds / sizeof(struct load_command)) {
        if (err) *err = kg_verify_error(10, @"load command area out of range");
        return NO;
    }
    uint64_t cmdsEnd = sizeof(mh) + (uint64_t)mh.sizeofcmds;
    uint64_t pos = sizeof(mh), sigOff = 0, sigSize = 0; BOOL haveSig = NO;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (cmdsEnd - pos < sizeof(struct load_command)) { if (err) *err = kg_verify_error(10, @"truncated load command"); return NO; }
        struct load_command lc; memcpy(&lc, file + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(lc) || lc.cmdsize % 4 || lc.cmdsize > cmdsEnd - pos) {
            if (err) *err = kg_verify_error(10, @"invalid load command size");
            return NO;
        }
        if (lc.cmd == LC_CODE_SIGNATURE) {
            if (haveSig) { if (err) *err = kg_verify_error(10, @"duplicate LC_CODE_SIGNATURE"); return NO; }
            if (lc.cmdsize < sizeof(struct linkedit_data_command)) { if (err) *err = kg_verify_error(10, @"short LC_CODE_SIGNATURE"); return NO; }
            struct linkedit_data_command led; memcpy(&led, file + pos, sizeof(led));
            sigOff = led.dataoff; sigSize = led.datasize; haveSig = YES;
        }
        pos += lc.cmdsize;
    }
    if (!haveSig || sigSize == 0) { if (err) *err = kg_verify_error(10, @"no signature blob"); return NO; }
    if (sigSize < 12 || sigOff > fileLen || sigSize > fileLen - sigOff) {
        if (err) *err = kg_verify_error(10, @"signature blob outside file");
        return NO;
    }
    if (sigOff + sigSize != fileLen) { if (err) *err = kg_verify_error(10, @"trailing bytes after the signature"); return NO; }
    const uint8_t *blob = file + sigOff;
    if (rd32(blob) != KG_MAGIC_EMBEDDED_SIGNATURE) { if (err) *err = kg_verify_error(10, @"bad superblob magic"); return NO; }
    uint64_t blobLen = rd32(blob + 4), count = rd32(blob + 8);
    if (blobLen < 12 || blobLen > sigSize) { if (err) *err = kg_verify_error(10, @"superblob length outside signature"); return NO; }
    if (count > (blobLen - 12) / 8 || count > 64) { if (err) *err = kg_verify_error(10, @"superblob index overflows"); return NO; }
    uint64_t indexEnd = 12 + count * 8;

    const uint8_t *cd = NULL, *req = NULL; size_t cdLen = 0, reqLen = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint32_t type = rd32(blob + 12 + i * 8);
        uint64_t off = rd32(blob + 12 + i * 8 + 4);
        if (off < indexEnd || off > blobLen || blobLen - off < 8) { if (err) *err = kg_verify_error(10, @"blob offset out of range"); return NO; }
        uint64_t len = rd32(blob + off + 4);
        if (len < 8 || len > blobLen - off) { if (err) *err = kg_verify_error(10, @"blob length out of range"); return NO; }
        if (type == KG_SLOT_CODEDIRECTORY) {
            if (cd) { if (err) *err = kg_verify_error(10, @"duplicate code directory"); return NO; }
            cd = blob + off; cdLen = (size_t)len;
        } else if (type == KG_SLOT_REQUIREMENTS) {
            if (req) { if (err) *err = kg_verify_error(10, @"duplicate requirements"); return NO; }
            req = blob + off; reqLen = (size_t)len;
        }
    }
    if (!cd) { if (err) *err = kg_verify_error(10, @"no code directory"); return NO; }
    BOOL mismatch = NO;
    NSString *why = kg_check_codedirectory(cd, cdLen, file, fileLen, sigOff, req, reqLen, &mismatch);
    if (why) { if (err) *err = kg_verify_error(mismatch ? 11 : 10, why); return NO; }
    return YES;
}

// ---------- generation, team lookup, atomic ensure-signed ----------

// Bump when signFileAt: output changes. History: 1 = personal-cert CMS + misplaced special
// slots (rejected by dyld although page hashes verify); 2 = imported-identity CMS and
// correct Requirements/Info.plist slots; 3 = chain repair; 4 = file truncated to the end
// of the new signature (no stale trailing bytes from an oversized original slot);
// 5 = guest Mach-O signed under the loading process's own CodeDirectory identifier (AMFI
// matches a provisioning profile by team + identifier; a guest-derived identifier matched none);
// 6 = the same for everything the host signs, including tweaks it loads itself.
#define KG_SIGNER_GENERATION 6

+ (NSUInteger)signerGeneration { return KG_SIGNER_GENERATION; }

+ (NSString *)teamIDOfFileAt:(NSString *)path { return [self codeDirectoryStringOfFileAt:path identifier:NO]; }
+ (NSString *)identifierOfFileAt:(NSString *)path { return [self codeDirectoryStringOfFileAt:path identifier:YES]; }

+ (NSString *)codeDirectoryStringOfFileAt:(NSString *)path identifier:(BOOL)wantIdentifier {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    if (!data || data.length < sizeof(struct mach_header_64)) return nil;
    const uint8_t *file = data.bytes; uint64_t fileLen = data.length;
    struct mach_header_64 mh; memcpy(&mh, file, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.sizeofcmds > fileLen - sizeof(mh)) return nil;
    uint64_t cmdsEnd = sizeof(mh) + (uint64_t)mh.sizeofcmds, pos = sizeof(mh);
    uint64_t sigOff = 0, sigSize = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (cmdsEnd - pos < sizeof(struct load_command)) return nil;
        struct load_command lc; memcpy(&lc, file + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(lc) || lc.cmdsize > cmdsEnd - pos) return nil;
        if (lc.cmd == LC_CODE_SIGNATURE && lc.cmdsize >= sizeof(struct linkedit_data_command)) {
            struct linkedit_data_command led; memcpy(&led, file + pos, sizeof(led));
            sigOff = led.dataoff; sigSize = led.datasize;
        }
        pos += lc.cmdsize;
    }
    if (sigSize < 12 || sigOff > fileLen || sigSize > fileLen - sigOff) return nil;
    const uint8_t *blob = file + sigOff;
    if (rd32(blob) != KG_MAGIC_EMBEDDED_SIGNATURE) return nil;
    uint64_t blobLen = rd32(blob + 4), count = rd32(blob + 8);
    if (blobLen < 12 || blobLen > sigSize || count > (blobLen - 12) / 8) return nil;
    for (uint64_t i = 0; i < count; i++) {
        if (rd32(blob + 12 + i * 8) != KG_SLOT_CODEDIRECTORY) continue;
        uint64_t off = rd32(blob + 12 + i * 8 + 4);
        if (off > blobLen || blobLen - off < 0x34) return nil;
        const uint8_t *cd = blob + off;
        uint64_t cdLen = rd32(cd + 4);
        if (rd32(cd) != KG_MAGIC_CODEDIRECTORY || cdLen > blobLen - off || cdLen < 0x34) return nil;
        if (wantIdentifier) {
            uint64_t identOffset = rd32(cd + 0x14);
            if (identOffset < 0x34 || identOffset >= cdLen) return nil;
            const uint8_t *ident = cd + identOffset;
            const uint8_t *end = memchr(ident, 0, (size_t)(cdLen - identOffset));
            if (!end || end == ident) return nil;
            return [[NSString alloc] initWithBytes:ident length:(NSUInteger)(end - ident) encoding:NSUTF8StringEncoding];
        }
        if (rd32(cd + 8) < 0x20200) return nil;              // no team field before 0x20200
        uint64_t teamOffset = rd32(cd + 0x30);
        if (!teamOffset || teamOffset >= cdLen) return nil;
        const uint8_t *team = cd + teamOffset;
        const uint8_t *nul = memchr(team, 0, (size_t)(cdLen - teamOffset));
        if (!nul || nul == team) return nil;
        return [[NSString alloc] initWithBytes:team length:(NSUInteger)(nul - team) encoding:NSUTF8StringEncoding];
    }
    return nil;
}

static NSError *kg_ensure_error(NSString *path, NSString *what) {
    return [NSError errorWithDomain:@"KGCSigner" code:20 userInfo:
            @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"%@: %@", path.lastPathComponent, what]}];
}

+ (NSString *)ensureSignedFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass
                    expectedTeam:(NSString *)expectedTeam force:(BOOL)force error:(NSError **)err {
    return [self ensureSignedFileAt:path p12:p12 pass:pass expectedTeam:expectedTeam identifier:nil force:force error:err];
}

+ (NSString *)ensureSignedFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass
                    expectedTeam:(NSString *)expectedTeam identifier:(NSString *)identifier
                           force:(BOOL)force error:(NSError **)err {
    NSString *want = expectedTeam.length ? expectedTeam : nil;
    NSString *wantIdentifier = identifier.length ? identifier : nil;
    if (p12.length && !want) {
        NSError *identityError = nil;
        NSString *identityTeam = [self identityInfoForP12:p12 pass:pass ?: @"" error:&identityError][@"team"];
        if (!identityTeam) {
            if (err) *err = identityError ?: kg_ensure_error(path, @"signing identity unreadable");
            return nil;
        }
        if (identityTeam.length) want = identityTeam;
    }
    NSError *verifyError = nil;
    BOOL valid = [self verifyFileAt:path error:&verifyError];
    NSString *have = valid ? [self teamIDOfFileAt:path] : nil;
    BOOL teamOK = !want || [have isEqualToString:want];
    NSString *haveIdentifier = valid ? [self identifierOfFileAt:path] : nil;
    BOOL identifierOK = !wantIdentifier || [haveIdentifier isEqualToString:wantIdentifier];
    if (valid && teamOK && identifierOK && !force) return @"current";
    if (!p12.length) {
        if (valid && teamOK && identifierOK) return @"current";
        if (err) *err = kg_ensure_error(path, valid && !teamOK
            ? [NSString stringWithFormat:@"signed for a different team (%@, expected %@); import a signing identity", have ?: @"none", want ?: @"-"]
            : valid ? [NSString stringWithFormat:@"signed under identifier %@, expected %@; import a signing identity", haveIdentifier ?: @"none", wantIdentifier ?: @"-"]
            : [NSString stringWithFormat:@"%@; import a signing identity to re-sign", verifyError.localizedDescription ?: @"signature invalid"]);
        return nil;
    }

    // Sign a sibling candidate and swap it in with rename(2). The original (possibly
    // mmap'd or still referenced) is never written to, and a failure leaves it as it was.
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *candidate = [[path stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:[NSString stringWithFormat:@".kgsign-%@", NSUUID.UUID.UUIDString]];
    struct stat original;
    if (stat(path.fileSystemRepresentation, &original) != 0) {
        if (err) *err = kg_ensure_error(path, @"cannot stat original");
        return nil;
    }
    NSError *step = nil;
    if (![fm copyItemAtPath:path toPath:candidate error:&step]) {
        if (err) *err = kg_ensure_error(path, [NSString stringWithFormat:@"cannot create signing candidate (%@)", step.localizedDescription]);
        return nil;
    }
    NSString *failure = nil;
    // The identifier must not come from the candidate's temporary name.
    NSString *signIdentifier = wantIdentifier;
    if (!signIdentifier.length && ![self identifierOfFileAt:path].length)
        signIdentifier = [@"jp.amania.kagura.guest." stringByAppendingString:path.lastPathComponent];
    if (![self signFileAt:candidate p12:p12 pass:pass ?: @"" identifier:signIdentifier error:&step]) {
        failure = [NSString stringWithFormat:@"signing failed (%@)", step.localizedDescription ?: @"unknown"];
    } else if (![self verifyFileAt:candidate error:&step]) {
        failure = [NSString stringWithFormat:@"signed output failed verification (%@)", step.localizedDescription];
    } else if (wantIdentifier && ![[self identifierOfFileAt:candidate] isEqualToString:wantIdentifier]) {
        failure = [NSString stringWithFormat:@"signed output carries identifier %@, expected %@",
                   [self identifierOfFileAt:candidate] ?: @"none", wantIdentifier];
    } else if (want && ![[self teamIDOfFileAt:candidate] isEqualToString:want]) {
        failure = [NSString stringWithFormat:@"signed output carries team %@, expected %@",
                   [self teamIDOfFileAt:candidate] ?: @"none", want];
    } else if (chmod(candidate.fileSystemRepresentation, original.st_mode & 07777) != 0) {
        failure = @"cannot restore file mode";
    } else if (rename(candidate.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
        failure = [NSString stringWithFormat:@"cannot replace file (errno %d)", errno];
    }
    if (failure) {
        unlink(candidate.fileSystemRepresentation);
        if (err) *err = kg_ensure_error(path, failure);
        return nil;
    }
    return @"resigned";
}

+ (BOOL)ensureSignedTreeAt:(NSString *)directory p12:(NSData *)p12 pass:(NSString *)pass
              expectedTeam:(NSString *)expectedTeam force:(BOOL)force
                   summary:(NSDictionary **)summary error:(NSError **)err {
    return [self ensureSignedTreeAt:directory p12:p12 pass:pass expectedTeam:expectedTeam identifier:nil
                              force:force summary:summary error:err];
}

+ (BOOL)ensureSignedTreeAt:(NSString *)directory p12:(NSData *)p12 pass:(NSString *)pass
              expectedTeam:(NSString *)expectedTeam identifier:(NSString *)identifier force:(BOOL)force
                   summary:(NSDictionary **)summary error:(NSError **)err {
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDirectory = NO;
    if (![fm fileExistsAtPath:directory isDirectory:&isDirectory] || !isDirectory) {
        if (err) *err = kg_ensure_error(directory, @"directory missing");
        return NO;
    }
    __block NSError *enumerationError = nil;
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtURL:[NSURL fileURLWithPath:directory]
        includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLIsSymbolicLinkKey] options:0
        errorHandler:^BOOL(NSURL *url, NSError *error) {
            enumerationError = error;
            return NO;
        }];
    NSUInteger checked = 0, current = 0, resigned = 0, skipped = 0;
    for (NSURL *url in enumerator) {
        NSNumber *regular = nil, *link = nil;
        [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        [url getResourceValue:&link forKey:NSURLIsSymbolicLinkKey error:nil];
        if (!regular.boolValue || link.boolValue) continue;
        if ([url.lastPathComponent hasPrefix:@".kgsign-"]) { unlink(url.path.fileSystemRepresentation); continue; }   // crashed run
        FILE *fp = fopen(url.path.fileSystemRepresentation, "rb");
        if (!fp) { if (err) *err = kg_ensure_error(url.path, @"unreadable"); return NO; }
        uint32_t magic = 0; size_t got = fread(&magic, 1, 4, fp); fclose(fp);
        if (got < 4) continue;
        if (magic != MH_MAGIC_64) {
            // Other Mach-O flavours (universal, 32-bit, big-endian) cannot be signed here.
            if (magic == 0xbebafecau || magic == 0xcafebabeu || magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_CIGAM_64) skipped++;
            continue;
        }
        NSError *fileError = nil;
        NSString *state = [self ensureSignedFileAt:url.path p12:p12 pass:pass expectedTeam:expectedTeam
                                        identifier:identifier force:force error:&fileError];
        if (!state) {
            if (err) *err = fileError;
            return NO;
        }
        checked++;
        if ([state isEqualToString:@"resigned"]) resigned++; else current++;
    }
    if (enumerationError) {
        if (err) *err = kg_ensure_error(directory, [NSString stringWithFormat:@"enumeration failed (%@)", enumerationError.localizedDescription]);
        return NO;
    }
    if (summary) *summary = @{@"checked": @(checked), @"current": @(current), @"resigned": @(resigned), @"skipped": @(skipped)};
    return YES;
}

@end
