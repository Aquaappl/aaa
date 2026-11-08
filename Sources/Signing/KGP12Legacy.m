#import "KGP12Legacy.h"
#import <dlfcn.h>
#import <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>

extern void CLOG(const char *format, ...);

// Opaque OpenSSL types. We only use pointers.
typedef struct pkcs12_st PKCS12;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct x509_st X509;
typedef struct stack_st_X509 STACK_OF_X509;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ossl_provider_st OSSL_PROVIDER;

typedef PKCS12 *(*KGP12D2IFn)(PKCS12 **, const unsigned char **, long);
typedef int (*KGP12ParseFn)(PKCS12 *, const char *, EVP_PKEY **, X509 **, STACK_OF_X509 **);
typedef PKCS12 *(*KGP12CreateExFn)(const char *, const char *, EVP_PKEY *, X509 *,
    STACK_OF_X509 *, int, int, int, int, int, OSSL_LIB_CTX *, const char *);
typedef int (*KGP12I2DFn)(PKCS12 *, unsigned char **);
typedef void (*KGP12FreeFn)(PKCS12 *);
typedef void (*KGPKeyFreeFn)(EVP_PKEY *);
typedef void (*KGX509FreeFn)(X509 *);
typedef OSSL_PROVIDER *(*KGProviderLoadFn)(OSSL_LIB_CTX *, const char *);
typedef void (*KGOpenSSLFreeFn)(void *, const char *, int);

@interface KGP12OpenSSL : NSObject
@property (nonatomic) void *handle;
@property (nonatomic) KGP12D2IFn d2i;
@property (nonatomic) KGP12ParseFn parse;
@property (nonatomic) KGP12CreateExFn create;
@property (nonatomic) KGP12I2DFn i2d;
@property (nonatomic) KGP12FreeFn freeP12;
@property (nonatomic) KGPKeyFreeFn freeKey;
@property (nonatomic) KGX509FreeFn freeCert;
@property (nonatomic) KGOpenSSLFreeFn freeBuffer;
@end

@implementation KGP12OpenSSL
@end

static NSString *g_cryptoSource;
static BOOL g_cryptoLogged;

// Search the app bundle first: signing import must work before firmware setup
// installs /var/jb, and p12 normalization is needed to reach that setup.
static NSArray<NSString *> *KGCryptoDirectories(void) {
    NSMutableArray *directories = [NSMutableArray array];
    const char *exe = _dyld_get_image_name(0);
    if (exe) {
        NSString *bundle = [@(exe) stringByDeletingLastPathComponent];
        [directories addObject:[bundle stringByAppendingPathComponent:@"CryptoPayload"]];
    }
    NSString *home = NSHomeDirectory();
    [directories addObject:[home stringByAppendingPathComponent:
        @"Documents/bindfs/var/jb/usr/lib"]];
    [directories addObject:@"/var/jb/usr/lib"];
    return directories;
}

static KGP12OpenSSL *KGOpenSSL(void) {
    static KGP12OpenSSL *openssl;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *handle = NULL;
        NSString *loadedFrom = nil;
        for (NSString *libDir in KGCryptoDirectories()) {
            NSString *modules = [libDir stringByAppendingPathComponent:@"ossl-modules"];
            BOOL isDirectory = NO;
            if ([NSFileManager.defaultManager fileExistsAtPath:modules isDirectory:&isDirectory] && isDirectory)
                setenv("OPENSSL_MODULES", modules.fileSystemRepresentation, 1);
            else
                unsetenv("OPENSSL_MODULES");
            // libcrypto declares @rpath/libiosexec.1.dylib; load that first so the
            // dependent lookup can reuse the already-loaded image.
            NSString *iosexec = [libDir stringByAppendingPathComponent:@"libiosexec.1.dylib"];
            dlopen(iosexec.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
            NSString *crypto = [libDir stringByAppendingPathComponent:@"libcrypto.3.dylib"];
            handle = dlopen(crypto.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
            if (handle) { loadedFrom = libDir; break; }
        }
        if (!handle) {
            g_cryptoSource = @"unavailable";
            if (!g_cryptoLogged) {
                g_cryptoLogged = YES;
                CLOG("[p12] libcrypto unavailable: %s", dlerror() ?: "-");
            }
            return;
        }
        g_cryptoSource = [loadedFrom hasSuffix:@"CryptoPayload"] ? @"bundled" : @"firmware";
        KGP12OpenSSL *api = [KGP12OpenSSL new];
        api.handle = handle;
        api.d2i = (KGP12D2IFn)dlsym(handle, "d2i_PKCS12");
        api.parse = (KGP12ParseFn)dlsym(handle, "PKCS12_parse");
        api.create = (KGP12CreateExFn)dlsym(handle, "PKCS12_create_ex");
        api.i2d = (KGP12I2DFn)dlsym(handle, "i2d_PKCS12");
        api.freeP12 = (KGP12FreeFn)dlsym(handle, "PKCS12_free");
        api.freeKey = (KGPKeyFreeFn)dlsym(handle, "EVP_PKEY_free");
        api.freeCert = (KGX509FreeFn)dlsym(handle, "X509_free");
        api.freeBuffer = (KGOpenSSLFreeFn)dlsym(handle, "CRYPTO_free");
        if (!api.d2i || !api.parse || !api.create || !api.i2d) return;
        KGProviderLoadFn loadProvider = (KGProviderLoadFn)dlsym(handle, "OSSL_PROVIDER_load");
        if (loadProvider) {
            loadProvider(NULL, "default");
            loadProvider(NULL, "legacy");
        }
        openssl = api;
    });
    return openssl;
}

BOOL KGP12CryptoAvailable(void) { return KGOpenSSL() != nil; }
NSString *KGP12CryptoSource(void) {
    KGOpenSSL();
    return g_cryptoSource ?: @"unavailable";
}

static BOOL KGP12Contains(NSData *data, const uint8_t *needle, size_t length) {
    if (!data.length || data.length < length) return NO;
    const uint8_t *bytes = data.bytes;
    for (size_t i = 0; i + length <= data.length; i++)
        if (memcmp(bytes + i, needle, length) == 0) return YES;
    return NO;
}

NSDictionary<NSString *, NSString *> *KGP12Describe(NSData *p12) {
    if (!p12.length) return @{@"container": @"unknown", @"pbe": @"unknown", @"bags": @"none"};
    const uint8_t *b = p12.bytes;
    NSString *container = @"unknown";
    if (p12.length > 11 && !memcmp(b, "-----BEGIN", 10)) {
        container = @"pem";
    } else if (p12.length > 8 && b[0] == 0x30) {
        // PKCS#12 starts with SEQUENCE { INTEGER version(3), ... }; DER certificates
        // and keys also start with SEQUENCE but not with that version field.
        BOOL version3 = NO;
        for (NSUInteger i = 2; i + 3 <= MIN(p12.length, (NSUInteger)16); i++)
            if (b[i] == 0x02 && b[i + 1] == 0x01 && b[i + 2] == 0x03) { version3 = YES; break; }
        container = version3 ? @"pkcs12" : @"der";
    }
    BOOL pbes2 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x05,0x0D}, 9);
    BOOL aes256 = KGP12Contains(p12, (const uint8_t[]){0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x2A}, 9);
    BOOL aes128 = KGP12Contains(p12, (const uint8_t[]){0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x02}, 9);
    BOOL aes192 = KGP12Contains(p12, (const uint8_t[]){0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x01,0x16}, 9);
    // PKCS#12 PBES1 uses 1.2.840.113549.1.12.1.x, not the 1.2.840.113549.3.x
    // cipher OIDs that appear inside PBES2 parameters.
    BOOL pbes1Des3 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x03}, 10) ||
                     KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x04}, 10);
    BOOL pbes1RC2 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x05}, 10) ||
                    KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x06}, 10);
    BOOL pbes1RC4 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x01}, 10) ||
                    KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x01,0x02}, 10);
    BOOL des3 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x03,0x07}, 8);
    BOOL rc2 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x03,0x02}, 8);
    BOOL rc4 = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x03,0x04}, 8);
    BOOL keyBag = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x0A,0x01,0x01}, 11);
    BOOL shrouded = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x0A,0x01,0x02}, 11);
    BOOL certBag = KGP12Contains(p12, (const uint8_t[]){0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x0C,0x0A,0x01,0x03}, 11);
    NSString *pbe = @"unknown";
    if (pbes2 && aes256) pbe = @"pbes2_aes256";
    else if (pbes2 && aes192) pbe = @"pbes2_aes192";
    else if (pbes2 && aes128) pbe = @"pbes2_aes128";
    else if (pbes1Des3 || des3) pbe = @"legacy_3des_sha1";
    else if (pbes1RC2 || rc2) pbe = @"legacy_rc2";
    else if (pbes2 && rc4) pbe = @"pbes2_rc4";
    else if (pbes1RC4) pbe = @"legacy_rc4";
    else if (keyBag || shrouded || certBag) pbe = @"none";
    NSMutableArray *bags = [NSMutableArray array];
    if (keyBag) [bags addObject:@"keyBag"];
    if (shrouded) [bags addObject:@"shroudedKeyBag"];
    if (certBag) [bags addObject:@"certBag"];
    // The key bag's type OID is plaintext, but the certificate bag may live
    // inside encrypted content. Absence therefore means "unknown", not "no key";
    // KGCSigner's missing-identity error is authoritative for that case.
    NSString *key = (keyBag || shrouded) ? @"present" : @"unknown";
    return @{@"container": container, @"pbe": pbe, @"key": key,
             @"bags": bags.count ? [bags componentsJoinedByString:@","] : @"none"};
}

NSData *KGP12ReexportLegacy(NSData *p12, NSString *password) {
    if (!p12.length) return nil;
    KGP12OpenSSL *api = KGOpenSSL();
    if (!api) return nil;
    const unsigned char *bytes = p12.bytes;
    PKCS12 *source = api.d2i(NULL, &bytes, (long)p12.length);
    if (!source) return nil;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    STACK_OF_X509 *chain = NULL;
    const char *pass = password.length ? password.UTF8String : "";
    int parsed = api.parse(source, pass, &key, &cert, &chain);
    if (!parsed) {
        // Some exports use an empty password represented as NULL.
        parsed = api.parse(source, NULL, &key, &cert, &chain);
    }
    if (!parsed) CLOG("[p12] OpenSSL could not parse the modern p12");
    if (!parsed || !key || !cert) {
        if (api.freeKey && key) api.freeKey(key);
        if (api.freeCert && cert) api.freeCert(cert);
        if (api.freeP12) api.freeP12(source);
        return nil;
    }
    // 146 = NID_pbe_WithSHA1And3_Key_TripleDES_CBC. Both the key and the
    // certificate bags use it so SecPKCS12Import accepts the output.
    PKCS12 *legacy = api.create(pass, "KAGURA", key, cert, chain,
        146, 146, 2048, 2048, 0, NULL, NULL);
    NSData *result = nil;
    if (legacy) CLOG("[p12] re-exported modern p12 as 3DES/SHA1");
    if (legacy) {
        unsigned char *out = NULL;
        int length = api.i2d(legacy, &out);
        if (length > 0 && out) {
            result = [NSData dataWithBytes:out length:(NSUInteger)length];
            if (api.freeBuffer) api.freeBuffer(out, __FILE__, __LINE__);
        }
        api.freeP12(legacy);
    }
    if (api.freeKey) api.freeKey(key);
    if (api.freeCert) api.freeCert(cert);
    if (api.freeP12) api.freeP12(source);
    return result;
}
