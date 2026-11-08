#import "KGP12Legacy.h"
#import <dlfcn.h>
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

static KGP12OpenSSL *KGOpenSSL(void) {
    static KGP12OpenSSL *openssl;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *home = NSHomeDirectory();
        NSString *libDir = [home stringByAppendingPathComponent:
            @"Documents/bindfs/var/jb/usr/lib"];
        NSString *modules = [libDir stringByAppendingPathComponent:@"ossl-modules"];
        setenv("OPENSSL_MODULES", modules.fileSystemRepresentation, 1);
        // libcrypto declares @rpath/libiosexec.1.dylib; load that first so the
        // dependent lookup can reuse the already-loaded image.
        NSString *iosexec = [libDir stringByAppendingPathComponent:@"libiosexec.1.dylib"];
        dlopen(iosexec.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        NSString *crypto = [libDir stringByAppendingPathComponent:@"libcrypto.3.dylib"];
        void *handle = dlopen(crypto.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) handle = dlopen("/var/jb/usr/lib/libcrypto.3.dylib", RTLD_NOW | RTLD_GLOBAL);
        if (!handle) { CLOG("[p12] libcrypto unavailable: %s", dlerror() ?: "-"); return; }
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
