#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN

@interface KGEnvironmentStore : NSObject
+ (nullable NSString *)componentPath:(NSString *)component;
+ (nullable NSDictionary *)firmwareInfo;
+ (nullable NSDictionary *)signingInfo;
+ (BOOL)hasImportedIdentity;
+ (BOOL)importIdentity:(NSData *)p12 password:(NSString *)password error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)removeIdentity:(NSError * _Nullable * _Nullable)error;
+ (BOOL)importFirmware:(NSURL *)url error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)hasImportedFirmware;
+ (BOOL)uninstallFirmware:(NSError * _Nullable * _Nullable)error;
+ (BOOL)signGuestAt:(NSString *)path error:(NSError * _Nullable * _Nullable)error;
+ (BOOL)signMachOFilesAt:(NSString *)directory error:(NSError * _Nullable * _Nullable)error;
+ (nullable NSString *)bootError;
+ (BOOL)seedDefaultRepositories:(NSError * _Nullable * _Nullable)error;
+ (BOOL)runSetup:(NSError * _Nullable * _Nullable)error;
+ (NSString *)setupLogPath;
@end
NS_ASSUME_NONNULL_END
