//
//  KGCSigner.h
//  KAGURA
//
//  In-app Mach-O team-signer (zsign/codesign replacement). Page-hashes the file, builds
//  CodeDirectory + Requirements + CMS (hand DER), and writes the SuperBlob into an
//  existing Mach-O at its reserved LC_CODE_SIGNATURE slot.
//
//  Uses only Apple-blessed primitives on device: SecPKCS12Import (Resources/P12),
//  SecCertificateCopy*, SecKeyCreateSignature with kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256.
//
#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN

@interface KGCSigner : NSObject

// team-signs the Mach-O at `path` (must carry an LC_CODE_SIGNATURE reservation).
// Returns a log dictionary, or nil with *err populated.
+ (nullable NSDictionary *)signFileAt:(NSString *)path
                                  p12:(NSData *)p12
                                 pass:(NSString *)pass
                                 error:(NSError * _Nullable * _Nullable)err;
+ (nullable NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass
                   dynamicRequirements:(BOOL)dynamicRequirements error:(NSError * _Nullable * _Nullable)err;
// Recomputes the code directory's page hashes from the current file bytes.
// NO when the signature is stale relative to the content (in-place edits).
+ (BOOL)verifyFileAt:(NSString *)path error:(NSError * _Nullable * _Nullable)error;

// pieces (for probing/pairs)
+ (nullable NSDictionary *)identityInfoForP12:(NSData *)p12 pass:(NSString *)pass error:(NSError * _Nullable * _Nullable)err;
+ (nullable NSData *)buildCodeDirectoryFor:(NSData *)codeBytes
                                identifier:(NSString *)ident
                                      team:(NSString *)team
                        specialSlotM1Bytes:(nullable NSData *)specM1     // Info.plist hash (slot -1)
                        specialSlotM2Bytes:(nullable NSData *)reqHash     // requirements hash (slot -2)
                        specialSlotM3Bytes:(nullable NSData *)specM3     // CodeResources hash (slot -3)
                       specialSlotCount:(uint32_t)specialCount;
+ (nullable NSData *)buildCMSForCD:(NSData *)cd
                         issuerDER:(NSData *)issuerDER
                         serialDER:(NSData *)serialDER
                            leafDER:(NSData *)leafDER
                         chainDERs:(NSArray<NSData *> *)chainDERs
                            keyRef:(SecKeyRef)privKey
                             error:(NSError * _Nullable * _Nullable)err;
+ (nullable NSData *)harvestRequirements:(NSData *)wholeBlob;
+ (nullable NSDictionary *)harvestCDInfo:(NSData *)wholeBlob;
+ (nonnull NSData *)buildSuperBlobCD:(NSData *)cd requirements:(nullable NSData *)req cms:(nullable NSData *)cms;

@end

NS_ASSUME_NONNULL_END
