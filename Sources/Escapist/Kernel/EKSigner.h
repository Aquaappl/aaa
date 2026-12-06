// Escapist — making guest code loadable: every Mach-O a guest runs or loads is signed with the
// user's certificate (JIT-less), and executables are turned into loadable dylibs (LiveContainer's
// LCPatchExecSlice) because a guest program runs by being dlopen()ed inside the extension.
//
// Before a file is re-signed for the first time, the entitlements it was built with are read
// from its original signature and kept in State/sigdb.plist: they are what the program declared,
// and the kernel answers entitlement questions about guests with them (a re-signed file no longer
// carries them).
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKSigner : NSObject
@property (class, readonly) EKSigner *shared;

// Certificate (p12 + password), kept in State/certificate.plist.
@property (readonly) BOOL hasCertificate;
@property (readonly, nullable) NSString *certificateSummary;   // team / expiry, for the UI
- (BOOL)setCertificate:(NSData *)p12 password:(NSString *)password error:(NSString *_Nullable *_Nullable)error;
- (void)removeCertificate;

/// Is `path` a Mach-O file (thin or fat)?
+ (BOOL)isMachO:(NSString *)path;

/// Makes an executable runnable as a guest: converts it to a dylib if needed and signs it.
/// `linkeditBypass` is set when the converted file needs LiveContainer's iOS 27 linkedit bypass.
- (BOOL)prepareExecutable:(NSString *)path linkeditBypass:(BOOL *_Nullable)linkeditBypass error:(NSString *_Nullable *_Nullable)error;
/// Makes a library loadable (signs it), and the jbroot libraries it depends on.
- (BOOL)prepareLibrary:(NSString *)path error:(NSString *_Nullable *_Nullable)error;
/// Signs every Mach-O under `directory` that is not prepared yet (executables are converted).
/// Returns the number of files signed; failures go to `errors`.
- (NSUInteger)prepareTree:(NSString *)directory errors:(NSMutableArray<NSString *> *_Nullable)errors
                 progress:(void (^_Nullable)(NSUInteger done, NSUInteger total))progress;
/// Signs exactly these files (already-known Mach-Os).
- (NSUInteger)prepareFiles:(NSArray<NSString *> *)files errors:(NSMutableArray<NSString *> *_Nullable)errors;

/// The entitlements `path` was built with (from its original signature), or nil.
- (nullable NSDictionary *)entitlementsForPath:(NSString *)path;
/// Writes pending database changes to disk.
- (void)flush;
@end

NS_ASSUME_NONNULL_END
