#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN

@interface KGEnvironmentStore : NSObject
+ (nullable NSString *)componentPath:(NSString *)component;
+ (nullable NSDictionary *)firmwareInfo;
+ (nullable NSDictionary *)signingInfo;
+ (BOOL)hasImportedIdentity;
+ (BOOL)importIdentity:(NSData *)p12 password:(NSString *)password error:(NSError * _Nullable * _Nullable)error;
// method: manual_p12 / sidestore / altstore / feather / store_callback.
// report contains only non-secret format metadata (never the password or p12 bytes).
+ (BOOL)importIdentity:(NSData *)p12 password:(NSString *)password method:(nullable NSString *)method
                report:(NSDictionary<NSString *, id> * _Nullable * _Nullable)report
                 error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)removeIdentity:(NSError * _Nullable * _Nullable)error;
+ (BOOL)importFirmware:(NSURL *)url error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)hasImportedFirmware;
+ (BOOL)uninstallFirmware:(NSError * _Nullable * _Nullable)error;
+ (BOOL)signGuestAt:(NSString *)path error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)signMachOFilesAt:(NSString *)directory error:(NSError * _Nullable * _Nullable)error;
// The imported identity's raw material (@{p12: NSData, password: NSString}) for
// passing to the guest extension, whose process cannot read this keychain item
// by itself. Returns nil when no identity is imported. Never contains the
// bundled development identity.
+ (nullable NSDictionary *)signingCredentials;
// Imported identity, or the bundled development identity when this build carries one.
+ (nullable NSDictionary *)runtimeSigningCredentials;
+ (nullable NSString *)bootError;
+ (BOOL)seedDefaultRepositories:(NSError * _Nullable * _Nullable)error;
+ (BOOL)runSetup:(NSError * _Nullable * _Nullable)error;
+ (NSString *)setupLogPath;
// Records host-provided capabilities (ellekit API, arm64e CPU) in the dpkg database.
// Safe to call on every launch: leaves other packages alone and skips while dpkg is busy.
+ (BOOL)ensureRuntimeCapabilityPackages:(NSError * _Nullable * _Nullable)error;
@end
NS_ASSUME_NONNULL_END
