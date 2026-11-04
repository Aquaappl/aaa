//
//  KGGuestSigning.h
//  KAGURA
//
//  Final signing gate for a staged guest app, shared by the guest extension and the host's
//  in-process route. Runs immediately before the guest is dlopen'ed and either leaves every
//  thin arm64 Mach-O in the bundle with a valid signature for the right team, or fails.
//
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface KGGuestSigning : NSObject

// Install-owned metadata, NOT an integrity proof. Used only by the IPA/apex route.
+ (BOOL)writePreparedReceiptAt:(NSString *)appPath team:(NSString *)team identifier:(NSString *)identifier
                  fingerprint:(NSString *)fingerprint error:(NSError **)error;
+ (nullable NSDictionary *)preparedReceiptAt:(NSString *)appPath team:(NSString *)team
                                 identifier:(NSString *)identifier fingerprint:(NSString *)fingerprint;
// Process-local reporter; unconfigured (host/inproc) calls are no-ops. Messages are
// fixed categories, never raw dlerror, URLs, credentials or caller-provided text.
+ (void)configureLaunchReport:(NSDictionary *)request;
+ (void)reportLaunchStage:(NSString *)stage code:(NSInteger)code;
// Same-volume atomic directory publication. On failure both trees stay intact.
// With keepPrevious, the candidate path becomes the retained old bundle.
+ (BOOL)publishCandidate:(NSString *)candidate atPath:(NSString *)destination
            keepPrevious:(BOOL)keepPrevious error:(NSError **)error;

// Verifies/re-signs every Mach-O below appPath.
//  * p12/pass: the imported identity (nil when none was handed over: verify only).
//  * processTeam: Team ID the loading process is signed with (nil/empty = unknown). It wins
//    over the identity's team as the required one, and a differing identity team is an
//    error because dyld library validation would reject every file signed with it.
//  * stampPath: receipt recording signer generation + identity + the Mach-O fingerprint
//    (path/size/mtime) of the tree after signing. A matching receipt skips the full pass
//    (the main executable is still verified). A missing/mismatched receipt forces a
//    complete re-sign when an identity is available, so output of older signer builds is
//    replaced even though it passes the page-hash check.
// Returns NO with *error and no receipt written on any failure (including enumeration).
+ (BOOL)finalizeGuestAt:(NSString *)appPath
              stampPath:(NSString *)stampPath
                    p12:(nullable NSData *)p12
                   pass:(nullable NSString *)pass
            processTeam:(nullable NSString *)processTeam
                 report:(NSString * _Nullable * _Nullable)report
                  error:(NSError * _Nullable * _Nullable)error;

// Same, signing (and requiring) every Mach-O under `processIdentifier`: the CodeDirectory
// identifier of the process that will load them. AMFI selects the provisioning profile by team +
// identifier and rejects a guest-derived identifier with -415 "best matching profile does not
// match the entitlements"; the guest keeps running with the host's rights, so its metadata
// follows the host, never the guest's app identity. nil/empty keeps each file's own identifier.
+ (BOOL)finalizeGuestAt:(NSString *)appPath
              stampPath:(NSString *)stampPath
                    p12:(nullable NSData *)p12
                   pass:(nullable NSString *)pass
            processTeam:(nullable NSString *)processTeam
      processIdentifier:(nullable NSString *)processIdentifier
                 report:(NSString * _Nullable * _Nullable)report
                  error:(NSError * _Nullable * _Nullable)error;

// Fingerprint (relative path/size/mtime of every entry) of a directory that a guest's cached
// copy must follow, such as its PreferenceBundles. nil when the directory is absent.
+ (nullable NSString *)contentSignatureOfDirectoryAt:(NSString *)directory;

// Exposed for tests.
+ (NSString *)machOFingerprintOfTreeAt:(NSString *)directory;
+ (NSString *)wantedReceiptWithFingerprint:(nullable NSString *)identityFingerprint
                              expectedTeam:(nullable NSString *)team
                                      tree:(NSString *)tree;

@end

NS_ASSUME_NONNULL_END
