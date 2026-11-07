#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// File-system operations for the Bootloader Extensions screen.
@interface KGBootExtensionStore : NSObject

+ (NSString *)systemRoot;
+ (NSString *)userRoot;

+ (NSArray<NSString *> *)systemIdentifiers;
+ (NSArray<NSString *> *)userIdentifiers;

/// System manifest by directory name; includes valid/error keys.
+ (NSDictionary *)inspectSystem:(NSString *)identifier;
+ (NSDictionary *)inspectUser:(NSString *)identifier;

/// Full load order (system + user ids, missing ids appended).
+ (NSArray<NSString *> *)order;
+ (BOOL)writeOrder:(NSArray<NSString *> *)order error:(NSError **)error;
+ (NSArray<NSString *> *)orderWithUserIdentifiers:(NSArray<NSString *> *)userIdentifiers;

/// Copies, signs, writes extension.json and appends the id to order.json.
/// Must run off the main thread. overrideID forces a system id.
+ (BOOL)installDylibAtURL:(NSURL *)url overrideID:(nullable NSString *)overrideID
                    error:(NSError **)error;
+ (void)deleteExtension:(NSString *)identifier;

+ (BOOL)safeMode;
+ (void)setSafeMode:(BOOL)enabled;

@end

NS_ASSUME_NONNULL_END
