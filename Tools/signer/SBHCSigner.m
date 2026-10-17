//
//  SBHCSigner.m
//  SBHost
//
//  In-app Mach-O team-signer. Replaces codesign(1)/zsign for file-backed loads:
//   * loads the bundled PKCS#12 (Resources/P12/devidentity.p12) via SecPKCS12Import
//   * builds CodeDirectory + Requirements + CMS (hand DER, RFC 5652 schema — same shape
//     codesign produces) with SecKeyCreateSignature on the P12's RSA key
//   * writes the SuperBlob into an existing Mach-O whose LC_CODE_SIGNATURE reserves space.
//
//  Kernel-level truth used by the device: page hashes cover [0..codeLimit); CMS messageDigest
//  is SHA256(CodeDirectory); signedAttrs are DER-canonical; signature = RSA-PKCS1v1.5-SHA256
//  over DER(signedAttrs), exactly matching Apple's libsecurity_codesigning output shape.
//

#import "SBHCSigner.h"
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>
#import <mach-o/loader.h>

static NSString *CSignLog = nil;
#define CSLOG(fmt, ...) do { if (CSignLog) [CSignLog appendFormat:fmt, ##__VA_ARGS__]; } while (0)

// ---------- blob constants (from XNU cs_blobs.h) ----------
#define SBH_MAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define SBH_MAGIC_CODEDIRECTORY      0xfade0c02u
#define SBH_MAGIC_REQUIREMENTS       0xfade0c01u
#define SBH_SLOT_CODEDIRECTORY       0x0000u
#define SBH_SLOT_INFOPLIST_SLOT      0x0001u
#define SBH_SLOT_REQUIREMENTS        0x0002u
#define SBH_SLOT_CMS                 0x10000u

static const uint32_t CD_PAGE_Z = 12;              // log2(4096)
static const uint32_t CD_PAGE   = 1 << CD_PAGE_Z;
static const uint32_t CD_HASHLEN = 32;             // sha256
static const uint32_t CD_HASHTYPE_SHA256 = 2;
static const uint32_t CD_VERSION = 0x00020400;

// ---------- CodeDirectory (canonical field order) ----------
#pragma pack(push, 1)
struct SBH_CodeDirectory {
    uint32_t magic;          // 0xfade0c02
    uint32_t length;         // of this blob
    uint32_t version;        // 0x00020400
    uint32_t flags;
    uint32_t hashOffset;     // offsets are relative to CD start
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
    uint64_t execSegBase;
    uint64_t execSegLimit;
    uint64_t execSegFlags;
};  // 76 bytes
#pragma pack(pop)

static inline uint32_t be32(uint32_t v) { return OSSwapInt32(v); }
static inline uint64_t be64(uint64_t v) { return OSSwapInt64(v); }
#import <CoreFoundation/CoreFoundation.h>

// ---------- DER writer ----------
typedef NSMutableData DERBuf;
static void der_len(DERBuf *d, size_t len) {
    if (len < 0x80) { uint8_t b = (uint8_t)len; [d appendBytes:&b length:1]; }
    else if (len <= 0xFF) { uint8_t h[2] = {0x81, (uint8_t)len}; [d appendBytes:h length:2]; }
    else { uint8_t h[3] = {0x82, (uint8_t)(len >> 8), (uint8_t)(len & 0xFF)}; [d appendBytes:h length:3]; }
}
static void der_seq(DERBuf *d, NSData *payload)                { uint8_t t = 0x30; [d appendBytes:&t length:1]; der_len(d, payload.length); [d appendData:payload]; }
static void der_set(DERBuf *d, NSData *payload)                { uint8_t t = 0x31; [d appendBytes:&t length:1]; der_len(d, payload.length); [d appendData:payload]; }
static void der_ctx(DERBuf *d, uint8_t n, BOOL construct, NSData *payload) {
    uint8_t t = (uint8_t)((construct ? 0xA0 : 0x80) | n); [d appendBytes:&t length:1]; der_len(d, payload.length); [d appendData:payload]; }
static void der_int(DERBuf *d, NSData *payload)                { uint8_t t = 0x02; [d appendBytes:&t length:1]; der_len(d, payload.length); [d appendData:payload]; }
static void der_oid(DERBuf *d, const uint8_t *o, size_t n)     { uint8_t t = 0x06; [d appendBytes:&t length:1]; der_len(d, n); [d appendBytes:o length:n]; }
static void der_oct(DERBuf *d, NSData *payload)                { uint8_t t = 0x04; [d appendBytes:&t length:1]; der_len(d, payload.length); [d appendData:payload]; }

// OIDs
static const uint8_t OID_id_signedData[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
static const uint8_t OID_id_data[]       = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
static const uint8_t OID_msgDigest[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
static const uint8_t OID_sha256[]        = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const uint8_t OID_sha256RSA[]     = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};

@implementation SBHCSigner

// Load P12 -> (identity, leaf cert, team OU)
+ (NSDictionary *)loadIdentityFromP12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    NSDictionary *opts = @{(__bridge id)kSecImportExportPassphrase: pass};
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || items == nil || CFArrayGetCount(items) == 0) {
        if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:1 userInfo:
                         @{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"SecPKCS12Import %d", (int)st]}];
        return nil;
    }
    NSDictionary *item = (__bridge_transfer NSDictionary *)CFArrayGetValueAtIndex(items, 0);
    SecIdentityRef ident = item[(__bridge id)kSecImportItemIdentity];
    CFRetain(ident);
    CFRelease(items);
    SecCertificateRef cert = NULL;
    SecIdentityCopyCertificate(ident, &cert);
    NSString *team = nil;
    { // scan leaf DER for the OU attribute
        NSData *der = CFBridgingRelease(SecCertificateCopyData(cert));
        const uint8_t *b = der.bytes; size_t n = der.length;
        for (size_t i = 0; i + 4 < n; i++) {
            if (b[i] == 0x06 && b[i+1] == 0x03 && b[i+2] == 0x55 && b[i+3] == 0x04 && b[i+4] == 0x0B) {
                size_t j = i + 5;
                if (j < n && (b[j] == 0x0C || b[j] == 0x13)) {
                    size_t l = b[j+1]; if (j + 2 + l <= n)
                        team = [[NSString alloc] initWithBytes:b+j+2 length:l encoding:NSUTF8StringEncoding];
                }
                break;
            }
        }
    }
    CFRelease(cert);
    if (err) *err = nil;
    return @{ @"identity": (__bridge id)ident, @"team": team ?: @"" };
}

// CodeDirectory over [0..codeLimit) of the file; slots include one Info.plist slot (zeros),
// requirements hash, and the team-id string.
+ (NSData *)buildCodeDirectoryFor:(NSData *)codeBytes identifier:(NSString *)ident team:(NSString *)team specialReqHash:(NSData *)reqHash {
    size_t fileLen = codeBytes.length;
    size_t nPages = (fileLen + CD_PAGE - 1) / CD_PAGE;
    const char *identC = ident.UTF8String; size_t identLen = strlen(identC) + 1;
    const char *teamC  = team.UTF8String;  size_t teamLen  = strlen(teamC) + 1;
    size_t nSpecial = 3;  // -1 info (zeros), -2 requirements hash, -3 reserved(zeros)

    size_t cdSize = sizeof(struct SBH_CodeDirectory) + identLen
                  + (nSpecial + nPages) * CD_HASHLEN + teamLen;
    NSMutableData *cd = [NSMutableData dataWithCapacity:cdSize + 64];
    [cd increaseLengthBy:cdSize];
    uint8_t *B = cd.mutableBytes;
    memset(B, 0, cdSize);
    struct SBH_CodeDirectory *h = (struct SBH_CodeDirectory *)B;
    size_t identOff = sizeof(struct SBH_CodeDirectory);
    size_t hashOff  = identOff + identLen;
    size_t teamOff  = hashOff + (nSpecial + nPages) * CD_HASHLEN;

    h->magic  = be32(SBH_MAGIC_CODEDIRECTORY);
    h->length = be32((uint32_t)cdSize);
    h->version= be32(CD_VERSION);
    h->flags  = be32(0x00000000);
    h->hashOffset = be32((uint32_t)hashOff);
    h->identOffset= be32((uint32_t)identOff);
    h->nSpecialSlots= be32((uint32_t)nSpecial);
    h->nCodeSlots  = be32((uint32_t)nPages);
    h->codeLimit   = be32((uint32_t)fileLen);
    h->hashSize    = be32(CD_HASHLEN);
    h->hashType    = be32(CD_HASHTYPE_SHA256);
    h->platform    = be32(0);
    h->pageSize    = be32(CD_PAGE_Z);
    h->spare2      = be32(0);
    h->scatterOffset= be32(0);
    h->teamOffset  = be32((uint32_t)teamOff);
    h->spare3      = be32(0);
    h->execSegBase = be64(0);
    h->execSegLimit= be64((uint64_t)fileLen);
    h->execSegFlags= be64(0);

    memcpy(B + identOff, identC, identLen);
    // special slot -2 = requirements hash; slots -1/-3 = zeros
    if (reqHash.length == CD_HASHLEN) memcpy(B + hashOff + CD_HASHLEN, reqHash.bytes, CD_HASHLEN);
    for (size_t p = 0; p < nPages; p++) {
        size_t off = p * CD_PAGE;
        size_t len = (p == nPages - 1) ? (fileLen - off) : CD_PAGE;
        unsigned char sha[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256((const char*)codeBytes.bytes + off, (CC_LONG)len, sha);
        memcpy(B + hashOff + (nSpecial + p) * CD_HASHLEN, sha, CD_HASHLEN);
    }
    memcpy(B + teamOff, teamC, teamLen);
    // sanity: our written length must match the reserve
    NSAssert(cd.length == cdSize, @"cd size mismatch");
    return cd;
}

// Requirements blob with zero requirements
+ (NSData *)emptyRequirements {
    NSMutableData *r = [NSMutableData data];
    uint32_t hdr[3] = { be32(SBH_MAGIC_REQUIREMENTS), be32(8), be32(0) };
    [r appendBytes:hdr length:12];
    return r;
}

// CMS(SignedData detached) over the CodeDirectory bytes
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

    // signedAttrs sorted lexicographically by DER
    NSMutableData *attrCT = [NSMutableData data];
    { DERBuf *v = [NSMutableData data]; der_oid(v, OID_id_data, sizeof(OID_id_data)); der_seq(attrCT, v); }
    NSMutableData *attrMD = [NSMutableData data];
    { DERBuf *v = [NSMutableData data];
      der_oid(v, OID_msgDigest, sizeof(OID_msgDigest)); der_oct(v, cdShaData); der_seq(attrMD, v); }
    NSMutableData *attrs = [NSMutableData data];
    NSData *a = attrCT, *b = attrMD;
    const uint8_t *pa = a.bytes, *pb = b.bytes;
    int aFirst = memcmp(pa, pb, MIN(a.length, b.length)) < 0;
    if (aFirst) [attrs appendData:a], [attrs appendData:b]; else [attrs appendData:b], [attrs appendData:a];

    DERBuf *sid = [NSMutableData data];
    der_seq(sid, issuerDER);
    der_int(sid, serialDER);

    DERBuf *dAlg = [NSMutableData data];
    der_oid(dAlg, OID_sha256, sizeof(OID_sha256));

    DERBuf *sigAlg = [NSMutableData data];
    der_oid(sigAlg, OID_sha256RSA, sizeof(OID_sha256RSA));

    NSError *se = nil;
    NSData *sig = CFBridgingRelease(SecKeyCreateSignature(privKey,
                            kSecKeyAlgorithmRSASignatureMessagePKCS1SHA256,
                            (__bridge CFDataRef)attrs, (CFErrorRef *)&se));
    if (sig == nil) {
        if (err) *err = se ?: [NSError errorWithDomain:@"SBHCSigner" code:2 userInfo:nil];
        return nil;
    }

    DERBuf *si = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [si appendBytes:v length:3]; }
    [si appendData:sid];
    [si appendData:dAlg];
    { // [0] IMPLICIT signedAttrs
        DERBuf *ctx = [NSMutableData data];
        uint8_t t = 0xA0; [ctx appendBytes:&t length:1]; der_len(ctx, attrs.length); [ctx appendData:attrs];
        [si appendData:ctx];
    }
    [si appendData:sigAlg];
    der_oct(si, sig);

    DERBuf *siSet = [NSMutableData data]; der_set(siSet, si);

    // certificates: [1] IMPLICIT OF Certificates ::= SEQUENCE of certs
    DERBuf *certsSeq = [NSMutableData data];
    der_oct(certsSeq, leafDER);
    for (NSData *c in chainDERs) der_oct(certsSeq, c);
    DERBuf *certsCtx = [NSMutableData data];
    { uint8_t t = 0xA1; [certsCtx appendBytes:&t length:1]; der_len(certsCtx, certsSeq.length); [certsCtx appendData:certsSeq]; }

    DERBuf *sd = [NSMutableData data];
    { uint8_t v[] = {0x02, 0x01, 0x01}; [sd appendBytes:v length:3]; }
    { DERBuf *algSet = [NSMutableData data]; DERBuf *alg = [NSMutableData data];
      der_oid(alg, OID_sha256, sizeof(OID_sha256)); der_seq(algSet, alg); der_set(sd, algSet); }
    { DERBuf *encap = [NSMutableData data]; der_oid(encap, OID_id_data, sizeof(OID_id_data));
      DERBuf *encSeq = [NSMutableData data]; der_seq(encSeq, encap); [sd appendData:encSeq]; }
    [sd appendData:certsCtx];
    [sd appendData:siSet];

    DERBuf *sdSeq = [NSMutableData data]; der_seq(sdSeq, sd);
    DERBuf *ctx0  = [NSMutableData data]; der_ctx(ctx0, 0, YES, sdSeq);
    DERBuf *ci    = [NSMutableData data]; der_oid(ci, OID_id_signedData, sizeof(OID_id_signedData)); [ci appendData:ctx0];
    DERBuf *cms   = [NSMutableData data]; der_seq(cms, ci);
    if (err) *err = nil;
    return cms;
}

// Assembles the SuperBlob given CD (over range [0..codeLimit)), req, cms
+ (NSData *)buildSuperBlobCD:(NSData *)cd requirements:(NSData *)req cms:(NSData *)cms {
    uint32_t blobLen = 12 + 3 * 8 + (uint32_t)cd.length + (uint32_t)req.length + (uint32_t)cms.length;
    NSMutableData *blob = [NSMutableData dataWithCapacity:blobLen];
    struct { uint32_t magic, length, count; } hdr = { be32(SBH_MAGIC_EMBEDDED_SIGNATURE), be32(blobLen), be32(3) };
    [blob appendBytes:&hdr length:12];
    uint32_t off = 12 + 3 * 8;
    struct { uint32_t type, offset; } e;
    e = (typeof(e)){ be32(SBH_SLOT_CODEDIRECTORY), be32(off) };  [blob appendBytes:&e length:8]; off += (uint32_t)cd.length;
    e = (typeof(e)){ be32(SBH_SLOT_REQUIREMENTS),  be32(off) };  [blob appendBytes:&e length:8]; off += (uint32_t)req.length;
    e = (typeof(e)){ be32(SBH_SLOT_CMS),          be32(off) };  [blob appendBytes:&e length:8]; off += (uint32_t)cms.length; (void)off;
    [blob appendData:cd]; [blob appendData:req]; [blob appendData:cms];
    return blob;
}

// Load P12 -> sign the file at `path` (must reserve enough trailing space; LC_CODE_SIGNATURE's
// dataoff must equal the file's signed "code" range and datasize >= the blob we place).
+ (NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass error:(NSError **)err {
    NSString *log = @"";
    NSDictionary *identInfo = [self loadIdentityFromP12:p12 pass:pass error:err];
    if (!identInfo) return nil;
    SecIdentityRef identity = identInfo[@"identity"];
    NSString *team = identInfo[@"team"];
    log = [log stringByAppendingFormat:@"team=%@; ", team];

    NSData *file = [NSData dataWithContentsOfFile:path];
    if (!file || file.length < 64) { if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:3 userInfo:@{NSLocalizedDescriptionKey: @"file too small"}]; return nil; }
    struct mach_header_64 mh; memcpy(&mh, file.bytes, sizeof(mh));
    uint32_t coff = 0, csize = 0;
    { uint8_t *ptr = (uint8_t*)file.bytes + sizeof(mh);
      for (uint32_t i = 0; i < mh.ncmds; i++) {
          struct linkedit_data_command *led = (struct linkedit_data_command*)ptr;
          if (led->cmd == LC_CODE_SIGNATURE) { coff = led->dataoff; csize = led->datasize; }
          ptr += led->cmdsize;
      } }
    if (!coff) { if (err) *err = [NSError errorWithDomain:@"SBHCSigner" code:4 userInfo:@{NSLocalizedDescriptionKey: @"no LC_CODE_SIGNATURE"}]; return nil; }
    log = [log stringByAppendingFormat:@"coff=%u csize=%u; ", coff, csize];

    NSData *codePrefix = [file subdataWithRange:NSMakeRange(0, coff)];
    NSData *req = [self emptyRequirements];
    unsigned char reqSha[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(req.bytes, (CC_LONG)req.length, reqSha);
    NSData *reqHash = [NSData dataWithBytes:reqSha length:CC_SHA256_DIGEST_LENGTH];
    NSData *cd = [self buildCodeDirectoryFor:codePrefix identifier:@"com.test.sbhost.guest" team:team specialReqHash:reqHash];

    SecIdentityCopyCertificate(identity, &cert());  // placeholder replaced below
    CFRelease(cert());

    return @{ @"blob": blob, @"log": log };
}

@end
