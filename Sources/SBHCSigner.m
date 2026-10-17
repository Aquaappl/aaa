//
//  SBHCSigner.m
//  SBHost
//
//  In-app Mach-O team-signer. Replaces codesign(1)/zsign for file-backed loads:
//   * loads the bundled PKCS#12 (Resources/P12/devidentity.p12) via SecPKCS12Import
//   * builds CodeDirectory + Requirements + CMS (hand DER; RFC 5652 shape identical to
//     codesign/libsecurity_codesigning output)
//   * writes the SuperBlob into an existing Mach-O whose LC_CODE_SIGNATURE reserves space.
//

#import "SBHCSigner.h"
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/loader.h>

// ---------- blob constants (XNU cs_blobs.h) ----------
#define SBH_MAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define SBH_MAGIC_CODEDIRECTORY      0xfade0c02u
#define SBH_MAGIC_REQUIREMENTS       0xfade0c01u
#define SBH_SLOT_CODEDIRECTORY       0x0000u
#define SBH_SLOT_REQUIREMENTS        0x0002u
#define SBH_SLOT_CMS                 0x10000u

static const uint32_t CD_PAGE_Z = 12;       // log2(4096)
static const uint32_t CD_PAGE   = 1u << CD_PAGE_Z;
static const uint32_t CD_HASHLEN = 32;      // sha256
static const uint32_t CD_HASHTYPE_SHA256 = 2;
static const uint32_t CD_VERSION = 0x00020400;

#pragma pack(push, 1)
struct SBH_CodeDirectory {
    uint32_t magic;          // 0xfade0c02
    uint32_t length;
    uint32_t version;        // 0x00020400
    uint32_t flags;
    uint32_t hashOffset;
    uint32_t identOffset;
    uint32_t nSpecialSlots;
    uint32_t nCodeSlots;
    uint32_t codeLimit;
    uint32_t hashSize;
    uint32_t hashType;
    uint32_t platform;
    uint32_t pageSize;
    uint32_t spare2;
    uint32_t scatterOffset;
    uint32_t teamOffset;
    uint32_t spare3;
    uint64_t codeLimit64;
    uint64_t execSegBase;
    uint64_t execSegLimit;
    uint64_t execSegFlags;
};
#pragma pack(pop)

static inline uint32_t be32(uint32_t v) { return __builtin_bswap32(v); }
static inline uint64_t be64(uint64_t v) { return __builtin_bswap64(v); }

// ---------- DER writer ----------
typedef NSMutableData DERBuf;
static void der_len(DERBuf *d, size_t len) {
    if (len < 0x80) { uint8_t b = (uint8_t)len; [d appendBytes:&b length:1]; }
    else if (len <= 0xFF) { uint8_t h[2] = {0x81, (uint8_t)len}; [d appendBytes:h length:2]; }
    else { uint8_t h[3] = {0x82, (uint8_t)(len >> 8), (uint8_t)(len & 0xFF)}; [d appendBytes:h length:3]; }
}
static void der_seq(DERBuf *d, NSData *p) { uint8_t t = 0x30; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_set(DERBuf *d, NSData *p) { uint8_t t = 0x31; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_ctx(DERBuf *d, uint8_t n, NSData *p) { uint8_t t = (uint8_t)(0xA0 | n); [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_int(DERBuf *d, NSData *p) { uint8_t t = 0x02; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }
static void der_oid(DERBuf *d, const uint8_t *o, size_t n) { uint8_t t = 0x06; [d appendBytes:&t length:1]; der_len(d, n); [d appendBytes:o length:n]; }
static void der_oct(DERBuf *d, NSData *p) { uint8_t t = 0x04; [d appendBytes:&t length:1]; der_len(d, p.length); [d appendData:p]; }

static const uint8_t OID_id_signedData[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
static const uint8_t OID_id_data[]       = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
static const uint8_t OID_msgDigest[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
static const uint8_t OID_sha256[]        = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const uint8_t OID_sha256RSA[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
static const uint8_t OID_ou[]            = {0x55, 0x04, 0x0B};   // 2.5.4.11 OU

@implementation SBHCSigner

// Load P12 -> { identity, team, leafDER, chainDERs }
+ (NSDictionary *)identityInfoForP12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    NSDictionary *opts = @{(__bridge id)kSecImportExportPassphrase: pass};
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || items == NULL || CFArrayGetCount(items) == 0) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:1 userInfo:
                         @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"SecPKCS12Import %d", (int)st]}];
        return nil;
    }
    NSDictionary *item = (__bridge NSDictionary *)CFArrayGetValueAtIndex(items, 0);
    id identObj = item[(__bridge id)kSecImportItemIdentity];
    if (!identObj) { if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:2 userInfo:nil]; return nil; }
    SecIdentityRef ident = (__bridge SecIdentityRef)identObj;
    CFRetain(ident);    // keep past the temp pool

    SecCertificateRef cert = NULL;
    SecIdentityCopyCertificate(ident, &cert);
    NSData *leafDER = [(__bridge NSData *)SecCertificateCopyData(cert) copy];
    CFRelease(cert);

    // chain: leaf + issuer intermediates + root
    NSMutableArray<NSData *> *chain = [NSMutableArray array];
    NSArray<id> *chainItems = item[(__bridge id)kSecImportItemCertChain];
    for (id c in chainItems) {
        SecCertificateRef cc = (__bridge SecCertificateRef)c;
        if (!cc) continue;
        NSData *der = [(__bridge NSData *)SecCertificateCopyData(cc) copy];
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

    if (err) *err = nil;
    return @{ @"identity": (__bridge id)ident,
              @"leafDER": leafDER,
              @"chain": chain,
              @"team": team ?: @"" };
}


+ (NSData *)buildCodeDirectoryFor:(NSData *)codeBytes
                       identifier:(NSString *)ident
                             team:(NSString *)team
                  specialReqHash:(NSData *)reqHash {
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
    size_t nSpecial = 3;   // -1:info(zeros), -2:requirements hash, -3:reserved(zeros)

    // Apple's actual v0x20400 layout (verified by parsing the device's binary):
    //   0x00 magic(4) 0x04 length(4) 0x08 version(4) 0x0c flags(4) 0x10 hashOffset(4)
    //   0x14 identOffset(4) 0x18 nSpecialSlots(4) 0x1c nCodeSlots(4) 0x20 codeLimit(4)
    //   0x24 hashSize(1) 0x25 hashType(1) 0x26 platform(1) 0x27 pageSize(1)
    //   0x28 spare2(4) 0x2c scatterOffset(4) 0x30 teamOffset(4) 0x34 spare3(4)
    //   0x38 codeLimit64(8) 0x40 execSegBase(8) 0x48 execSegLimit(8) 0x50 execSegFlags(8)
    //   => header size = 0x58 (88 bytes)
    //   [0x58..] identifier\0
    //   [hashStart..] 3 special slots (32 bytes each), then nPages page hashes
    //   [teamOff..] team\0
    size_t headSize  = 0x58;
    size_t hashStart = (headSize + identLen + 31) & ~(size_t)31;   // hash array 32-byte aligned
    size_t teamOff   = hashStart + (nSpecial + nPages) * CD_HASHLEN;
    size_t cdSize    = teamOff + teamLen;

    NSMutableData *cd = [NSMutableData dataWithCapacity:cdSize + 64];
    [cd increaseLengthBy:cdSize];
    uint8_t *B = cd.mutableBytes;
    memset(B, 0, cdSize);

    *(uint32_t*)(B + 0x00) = __builtin_bswap32(SBH_MAGIC_CODEDIRECTORY);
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
    *(uint64_t*)(B + 0x40) = 0;                                    // execSegBase
    *(uint64_t*)(B + 0x48) = __builtin_bswap64((uint64_t)fileLen);  // execSegLimit = code extent
    *(uint64_t*)(B + 0x50) = 0;                                    // execSegFlags

    memcpy(B + headSize, identC, identLen);
    // special slots: [-3] zero, [-2] requirements hash, [-1] zero
    if (reqHash && reqHash.length == CD_HASHLEN) {
        memcpy(B + hashStart + CD_HASHLEN, reqHash.bytes, CD_HASHLEN);
    }
    for (size_t p = 0; p < nPages; p++) {
        size_t off = p * PAGE;
        size_t len = (p == nPages - 1) ? (fileLen - off) : PAGE;
        unsigned char sha[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256((const char*)codeBytes.bytes + off, (CC_LONG)len, sha);
        memcpy(B + hashStart + (nSpecial + p) * CD_HASHLEN, sha, CD_HASHLEN);
    }
    memcpy(B + teamOff, teamC, teamLen);
    return cd;
}

+ (NSData *)emptyRequirements {
    NSMutableData *r = [NSMutableData data];
    uint32_t hdr[3] = { be32(SBH_MAGIC_REQUIREMENTS), be32(8), be32(0) };
    [r appendBytes:hdr length:12];
    return r;
}

+ (NSData *)buildCMSForCD:(NSData *)cd
                issuerDER:(NSData *)issuerDER
                serialDER:(NSData *)serialDER
                  leafDER:(NSData *)leafDER
                chainDERs:(NSArray<NSData *> *)chainDERs
                   keyRef:(SecKeyRef)privKey
                    error:(NSError **)err {
    unsigned char cdSha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(cd.bytes, (CC_LONG)cd.length, cdSha);
    NSData *cdShaData = [NSData dataWithBytes:cdSha length:CC_SHA256_DIGEST_LENGTH];

    // signedAttrs (sorted by DER)
    DERBuf *attrCT = [NSMutableData data];
    { DERBuf *v = [NSMutableData data]; der_oid(v, OID_id_data, sizeof(OID_id_data)); der_seq(attrCT, v); }
    DERBuf *attrMD = [NSMutableData data];
    { DERBuf *v = [NSMutableData data];
      der_oid(v, OID_msgDigest, sizeof(OID_msgDigest)); der_oct(v, cdShaData); der_seq(attrMD, v); }
    DERBuf *attrs = [NSMutableData data];
    NSData *a = attrCT, *b = attrMD;
    int aFirst = memcmp(a.bytes, b.bytes, MIN(a.length, b.length)) < 0;
    if (aFirst) [attrs appendData:a], [attrs appendData:b]; else [attrs appendData:b], [attrs appendData:a];

    DERBuf *sid = [NSMutableData data];
    der_seq(sid, issuerDER);
    der_int(sid, serialDER);

    DERBuf *dAlg = [NSMutableData data];
    der_oid(dAlg, OID_sha256, sizeof(OID_sha256));
    { uint8_t nu[2] = {0x05, 0x00}; [dAlg appendBytes:nu length:2]; }
    DERBuf *sigAlg = [NSMutableData data];
    der_oid(sigAlg, OID_sha256RSA, sizeof(OID_sha256RSA));
    { uint8_t nu[2] = {0x05, 0x00}; [sigAlg appendBytes:nu length:2]; }

    // RFC 5652: the CMS signature is computed over DER(signedAttrs) *with the SET OF tag
    // (0x31)* — NOT over the messageDigest attr's value. (The [0] IMPLICIT tag in the encoded
    // form is replaced by 0x31 for the hash input.)
    DERBuf *saForHash = [NSMutableData data];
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

    DERBuf *si = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [si appendBytes:v length:3]; }  // version=1
    [si appendData:sid];
    [si appendData:dAlg];
    { DERBuf *ctx = [NSMutableData data]; der_ctx(ctx, 0, attrs); [si appendData:ctx]; }
    [si appendData:sigAlg];
    der_oct(si, sig);

    DERBuf *siSet = [NSMutableData data]; der_set(siSet, si);

    DERBuf *certsSeq = [NSMutableData data];
    der_seq(certsSeq, leafDER);
    // chain (skip the leaf if it appears again)
    for (NSData *ccDER in chainDERs) { if (![ccDER isEqualToData:leafDER]) der_seq(certsSeq, ccDER); }
    DERBuf *certsCtx = [NSMutableData data]; der_ctx(certsCtx, 0, certsSeq);

    DERBuf *sd = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [sd appendBytes:v length:3]; }
    { DERBuf *algSet = [NSMutableData data]; DERBuf *alg = [NSMutableData data];
      der_oid(alg, OID_sha256, sizeof(OID_sha256));
      { uint8_t nu[2] = {0x05, 0x00}; [alg appendBytes:nu length:2]; }   // NULL param
      der_seq(algSet, alg); der_set(sd, algSet); }
    { DERBuf *encap = [NSMutableData data]; der_oid(encap, OID_id_data, sizeof(OID_id_data));
      DERBuf *encSeq = [NSMutableData data]; der_seq(encSeq, encap); [sd appendData:encSeq]; }
    [sd appendData:certsCtx];
    [sd appendData:siSet];

    DERBuf *sdSeq = [NSMutableData data]; der_seq(sdSeq, sd);
    DERBuf *ctx0 = [NSMutableData data]; der_ctx(ctx0, 0, sdSeq);
    DERBuf *ci = [NSMutableData data]; der_oid(ci, OID_id_signedData, sizeof(OID_id_signedData)); [ci appendData:ctx0];
    DERBuf *cms = [NSMutableData data]; der_seq(cms, ci);
    if (err) *err = nil;
    return cms;
}

+ (NSData *)buildSuperBlobCD:(NSData *)cd requirements:(NSData *)req cms:(NSData *)cms {
    uint32_t blobLen = 12 + 3 * 8 + (uint32_t)cd.length + (uint32_t)req.length + (uint32_t)cms.length;
    NSMutableData *blob = [NSMutableData dataWithCapacity:blobLen];
    struct { uint32_t magic, length, count; } hdr = { be32(SBH_MAGIC_EMBEDDED_SIGNATURE), be32(blobLen), be32(3) };
    [blob appendBytes:&hdr length:12];
    uint32_t off = 12 + 3 * 8;
    struct { uint32_t type, offset; } e;
    e.type = be32(SBH_SLOT_CODEDIRECTORY); e.offset = be32(off); [blob appendBytes:&e length:8]; off += (uint32_t)cd.length;
    e.type = be32(SBH_SLOT_REQUIREMENTS);  e.offset = be32(off); [blob appendBytes:&e length:8]; off += (uint32_t)req.length;
    e.type = be32(SBH_SLOT_CMS);           e.offset = be32(off); [blob appendBytes:&e length:8]; off += (uint32_t)cms.length; (void)off;
    [blob appendData:cd]; [blob appendData:req]; [blob appendData:cms];
    return blob;
}

+ (NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    NSError *e = nil;
    NSDictionary *info = [self identityInfoForP12:p12 pass:pass error:&e];
    if (!info) { if (err) *err = e; return nil; }
    SecIdentityRef identity = (__bridge SecIdentityRef)info[@"identity"];
    NSString *team = info[@"team"];
    NSData *leafDER = info[@"leafDER"];
    NSArray<NSData *> *chain = info[@"chain"];

    NSData *file = [NSData dataWithContentsOfFile:path];
    if (!file || file.length < 64) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:3 userInfo:@{NSLocalizedDescriptionKey: @"file too small"}];
        return nil;
    }
    struct mach_header_64 mh; memcpy(&mh, file.bytes, sizeof(mh));
    uint32_t coff = 0, csize = 0;
    { uint8_t *ptr = (uint8_t*)file.bytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          struct linkedit_data_command *led = (struct linkedit_data_command*)ptr;
          if (led->cmd == LC_CODE_SIGNATURE) { coff = led->dataoff; csize = led->datasize; }
          ptr += led->cmdsize;
      } }
    if (!coff) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:4 userInfo:@{NSLocalizedDescriptionKey: @"no LC_CODE_SIGNATURE"}];
        return nil;
    }

    NSData *codePrefix = [file subdataWithRange:NSMakeRange(0, coff)];
    NSData *req = [self emptyRequirements];
    unsigned char reqSha[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(req.bytes, (CC_LONG)req.length, reqSha);
    NSData *reqHash = [NSData dataWithBytes:reqSha length:CC_SHA256_DIGEST_LENGTH];
    NSData *cd = [self buildCodeDirectoryFor:codePrefix identifier:@"com.test.sbhost.guest" team:team specialReqHash:reqHash];

    // signer id pieces
    SecCertificateRef cert = NULL;
    SecIdentityCopyCertificate(identity, &cert);
    NSData *issuerDER = [(__bridge NSData *)SecCertificateCopyNormalizedIssuerSequence(cert) copy];
    NSData *serialDER = [(__bridge NSData *)SecCertificateCopySerialNumberData(cert, NULL) copy];
    SecKeyRef privKey = NULL;
    SecIdentityCopyPrivateKey(identity, &privKey);
    CFRelease(cert);

    NSData *cms = [self buildCMSForCD:cd issuerDER:issuerDER serialDER:serialDER leafDER:leafDER
                            chainDERs:chain keyRef:privKey error:&e];
    CFRelease(privKey);
    if (!cms) { if (err) *err = e; return nil; }

    NSData *blob = [self buildSuperBlobCD:cd requirements:req cms:cms];
    if (blob.length > csize) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:5 userInfo:
                         @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"blob %lu > reserved %lu",
                             (unsigned long)blob.length, (unsigned long)csize]}];
        return nil;
    }
    NSMutableData *newFile = [file mutableCopy];
    memset(newFile.mutableBytes + coff, 0, file.length - coff);
    memcpy(newFile.mutableBytes + coff, blob.bytes, blob.length);
    { uint8_t *ptr = (uint8_t*)newFile.mutableBytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          struct linkedit_data_command *led = (struct linkedit_data_command*)ptr;
          if (led->cmd == LC_CODE_SIGNATURE) led->datasize = (uint32_t)blob.length;
          ptr += led->cmdsize;
      } }
    if (![newFile writeToFile:path atomically:YES]) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:6 userInfo:@{NSLocalizedDescriptionKey: @"write failed"}];
        return nil;
    }
    return @{ @"blobLength": @(blob.length), @"team": team,
              @"cdSize": @(cd.length), @"cmsSize": @(cms.length) };
}

@end
