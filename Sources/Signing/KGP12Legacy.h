#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Re-exports a modern PKCS#12 (PBES2/AES) as a legacy 3DES/SHA1 PKCS#12
/// using the OpenSSL dylib shipped by the KAGURA firmware. Returns nil when
/// OpenSSL is unavailable or the password does not open the input.
NSData * _Nullable KGP12ReexportLegacy(NSData *p12, NSString *password);

/// Non-secret format description: container, pbe, bag OIDs and key presence.
NSDictionary<NSString *, NSString *> *KGP12Describe(NSData *p12);

/// Whether the OpenSSL shim could be loaded, and where it came from
/// ("bundled", "firmware" or "unavailable"). No secret material is exposed.
BOOL KGP12CryptoAvailable(void);
NSString *KGP12CryptoSource(void);

NS_ASSUME_NONNULL_END
