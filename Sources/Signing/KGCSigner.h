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
// Bounded INTEGRITY check: validates the SuperBlob/CodeDirectory structure and recomputes
// every SHA-256 page hash (and the Requirements slot hash) from the current file bytes.
// NO when the signature is stale, truncated or malformed. This does NOT verify the CMS
// signature, certificate chain or trust, and a YES is not proof iOS will accept the file.
+ (BOOL)verifyFileAt:(NSString *)path error:(NSError * _Nullable * _Nullable)error;

// Version of the signature OUTPUT format. Bump it whenever a fix changes what signFileAt:
// emits, so receipts/stamps that record it re-sign files produced by older builds (their
// page hashes can look valid to verifyFileAt: while dyld still rejects them).
+ (NSUInteger)signerGeneration;
// Team identifier sealed in the file's CodeDirectory, or nil (unsigned, ad-hoc, malformed).
+ (nullable NSString *)teamIDOfFileAt:(NSString *)path;
// Makes the Mach-O at `path` carry a signature that passes the integrity check and whose
// team equals `expectedTeam` (default: the team of `p12`). Returns @"current" when nothing had
// to change, @"resigned" after replacing the file, or nil with *err. `force` re-signs even a
// valid file (use when the signer generation or identity changed). A new file is signed as a
// sibling candidate, verified, and renamed over `path`; on any failure `path` is untouched.
// With no `p12` nothing can be re-signed, so an invalid/other-team file is an error.
+ (nullable NSString *)ensureSignedFileAt:(NSString *)path
                                      p12:(nullable NSData *)p12
                                     pass:(nullable NSString *)pass
                             expectedTeam:(nullable NSString *)expectedTeam
                                    force:(BOOL)force
                                    error:(NSError * _Nullable * _Nullable)err;
// CodeDirectory identifier sealed in the file, or nil.
+ (nullable NSString *)identifierOfFileAt:(NSString *)path;
// Signs under `identifier` (nil keeps the file's own, else derives one). A Mach-O loaded into a
// process is checked by AMFI against that process's provisioning profile, chosen by team +
// CodeDirectory identifier, so guests loaded in-process must carry the loading process's
// identifier rather than their own app identity. No entitlements are added.
+ (nullable NSDictionary *)signFileAt:(NSString *)path p12:(NSData *)p12 pass:(NSString *)pass
                           identifier:(nullable NSString *)identifier error:(NSError * _Nullable * _Nullable)err;
// ensureSignedFileAt: that also requires (and signs under) `identifier` when non-empty.
+ (nullable NSString *)ensureSignedFileAt:(NSString *)path
                                      p12:(nullable NSData *)p12
                                     pass:(nullable NSString *)pass
                             expectedTeam:(nullable NSString *)expectedTeam
                               identifier:(nullable NSString *)identifier
                                    force:(BOOL)force
                                    error:(NSError * _Nullable * _Nullable)err;
+ (BOOL)ensureSignedTreeAt:(NSString *)directory
                       p12:(nullable NSData *)p12
                      pass:(nullable NSString *)pass
              expectedTeam:(nullable NSString *)expectedTeam
                identifier:(nullable NSString *)identifier
                     force:(BOOL)force
                   summary:(NSDictionary * _Nullable * _Nullable)summary
                     error:(NSError * _Nullable * _Nullable)err;
// ensureSignedFileAt: for every thin arm64 Mach-O below `directory` (symlinks skipped).
// Enumeration errors, unreadable files and signing failures all fail the call. summary
// keys: checked/current/resigned/skipped (NSNumber). Stops at the first failing file.
+ (BOOL)ensureSignedTreeAt:(NSString *)directory
                       p12:(nullable NSData *)p12
                      pass:(nullable NSString *)pass
              expectedTeam:(nullable NSString *)expectedTeam
                     force:(BOOL)force
                   summary:(NSDictionary * _Nullable * _Nullable)summary
                     error:(NSError * _Nullable * _Nullable)err;

// pieces (for probing/pairs)
// buildCMSForCD: issuerDER/serialDER must be the complete issuer Name SEQUENCE and serial
// INTEGER TLVs exactly as encoded in leafDER; they are cross-checked against it.
+ (nullable NSDictionary *)identityInfoForP12:(NSData *)p12 pass:(NSString *)pass error:(NSError * _Nullable * _Nullable)err;
// Public bundled Apple WWDR intermediates, and the chain completion used on import:
// the issuer is appended only if its key verifies the leaf's signature.
+ (NSArray<NSData *> *)appleIntermediateCandidates;
+ (NSArray<NSData *> *)completeChain:(NSArray<NSData *> *)chain leafDER:(NSData *)leafDER candidates:(NSArray<NSData *> *)candidates;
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
