#import "KGBootExtensionStore.h"
#import "KGExtension.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"

@implementation KGBootExtensionStore

+ (NSString *)systemRoot {
    return [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"];
}
+ (NSString *)userRoot {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/Extensions/user"];
}

+ (NSArray<NSString *> *)identifiersAt:(NSString *)root {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    for (NSString *name in [[fm contentsOfDirectoryAtPath:root error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
        if ([name hasPrefix:@"."]) continue;
        BOOL directory = NO;
        if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:name] isDirectory:&directory] && directory)
            [ids addObject:name];
    }
    return ids;
}
+ (NSArray<NSString *> *)systemIdentifiers { return [self identifiersAt:self.systemRoot]; }
+ (NSArray<NSString *> *)userIdentifiers { return [self identifiersAt:self.userRoot]; }

+ (NSDictionary *)inspectSystem:(NSString *)identifier {
    return KGExtensionInspect([self.systemRoot stringByAppendingPathComponent:identifier],
                              identifier, KGExtensionHostVersion);
}
+ (NSDictionary *)inspectUser:(NSString *)identifier {
    return KGExtensionInspect([[self.userRoot stringByAppendingPathComponent:identifier]
                                  stringByAppendingPathComponent:@"current"],
                              identifier, KGExtensionHostVersion);
}

+ (NSArray<NSString *> *)order {
    NSMutableArray<NSString *> *order = [KGExtensionReadOrder(self.userRoot) mutableCopy];
    NSArray *all = [self.systemIdentifiers arrayByAddingObjectsFromArray:self.userIdentifiers];
    for (NSString *identifier in all) if (![order containsObject:identifier]) [order addObject:identifier];
    return order;
}
+ (BOOL)writeOrder:(NSArray<NSString *> *)order error:(NSError **)error {
    return KGExtensionWriteOrder(self.userRoot, order, error);
}
+ (NSArray<NSString *> *)orderWithUserIdentifiers:(NSArray<NSString *> *)userIdentifiers {
    NSMutableArray<NSString *> *order = [self.order mutableCopy];
    NSMutableArray<NSNumber *> *slots = [NSMutableArray array];
    NSMutableSet<NSString *> *userSet = [NSMutableSet setWithArray:userIdentifiers];
    for (NSUInteger i = 0; i < order.count; i++)
        if ([userSet containsObject:order[i]]) [slots addObject:@(i)];
    // Remove every user id, then put the new user order into the old slots.
    for (NSString *identifier in userSet) [order removeObject:identifier];
    NSUInteger added = 0;
    for (NSNumber *slot in slots) {
        NSUInteger index = MIN(slot.unsignedIntegerValue, order.count);
        if (added < userIdentifiers.count) {
            [order insertObject:userIdentifiers[added++] atIndex:index];
        }
    }
    for (NSUInteger i = added; i < userIdentifiers.count; i++) [order addObject:userIdentifiers[i]];
    return order;
}

+ (BOOL)installDylibAtURL:(NSURL *)url overrideID:(NSString *)overrideID error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableString *identifier = [NSMutableString string];
    NSString *source = overrideID.length ? overrideID : url.lastPathComponent.stringByDeletingPathExtension;
    for (NSUInteger i = 0; i < source.length; i++) {
        unichar c = [source characterAtIndex:i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '.' || c == '-' || c == '_') [identifier appendFormat:@"%C", c];
    }
    if (!identifier.length) [identifier setString:@"user-extension"];
    NSString *binaryName = url.lastPathComponent.length ? url.lastPathComponent : @"extension.dylib";
    NSString *base = [self.userRoot stringByAppendingPathComponent:identifier];
    NSString *current = [base stringByAppendingPathComponent:@"current"];
    NSString *previous = [base stringByAppendingPathComponent:@"previous"];
    [fm removeItemAtPath:previous error:nil];
    if ([fm fileExistsAtPath:current]) [fm moveItemAtPath:current toPath:previous error:nil];
    if (![fm createDirectoryAtPath:current withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    NSString *binary = [current stringByAppendingPathComponent:binaryName];
    BOOL scoped = [url startAccessingSecurityScopedResource];
    BOOL copied = [fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:binary] error:error];
    if (scoped) [url stopAccessingSecurityScopedResource];
    if (!copied) { [fm removeItemAtPath:base error:nil]; return NO; }
    NSDictionary *credentials = [KGEnvironmentStore runtimeSigningCredentials];
    if (!credentials[@"p12"]) {
        [fm removeItemAtPath:base error:nil];
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Extensions" code:1 userInfo:@{
            NSLocalizedDescriptionKey: @"Import a signing identity first (Signing)."}];
        return NO;
    }
    NSString *processIdentifier = [KGCSigner identifierOfFileAt:NSBundle.mainBundle.executablePath]
        ?: NSBundle.mainBundle.bundleIdentifier;
    NSString *result = [KGCSigner ensureSignedFileAt:binary p12:credentials[@"p12"]
        pass:credentials[@"password"] expectedTeam:nil identifier:processIdentifier force:YES error:error];
    NSString *hostTeam = [KGCSigner teamIDOfFileAt:NSBundle.mainBundle.executablePath];
    NSString *fileTeam = [KGCSigner teamIDOfFileAt:binary];
    if (!result || (hostTeam.length && fileTeam.length && ![hostTeam isEqual:fileTeam])) {
        [fm removeItemAtPath:base error:nil];
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Extensions" code:2 userInfo:@{
            NSLocalizedDescriptionKey: result
                ? [NSString stringWithFormat:@"The dylib is signed for team %@, but KAGURA is signed for %@.", fileTeam, hostTeam]
                : (error && *error ? (*error).localizedDescription : @"The dylib could not be signed.")}];
        return NO;
    }
    NSDictionary *manifest = @{
        @"schema": @1, @"id": identifier, @"version": @"0.0.0-user",
        @"minHost": @(KGExtensionHostVersion), @"binary": binaryName,
        @"load": @"eager", @"required": @NO, @"after": @[], @"provides": @[],
        @"scope": @"host",
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:error];
    if (!json || ![json writeToFile:[current stringByAppendingPathComponent:@"extension.json"]
                            options:NSDataWritingAtomic error:error]) {
        [fm removeItemAtPath:base error:nil];
        return NO;
    }
    NSMutableArray<NSString *> *order = [[self order] mutableCopy];
    if (![order containsObject:identifier]) [order addObject:identifier];
    [self writeOrder:order error:nil];
    return YES;
}

+ (void)deleteExtension:(NSString *)identifier {
    [NSFileManager.defaultManager removeItemAtPath:[self.userRoot stringByAppendingPathComponent:identifier]
                                             error:nil];
    NSMutableArray<NSString *> *order = [[self order] mutableCopy];
    [order removeObject:identifier];
    [self writeOrder:order error:nil];
}

+ (BOOL)safeMode { return KGExtensionSafeModeEnabled(self.userRoot); }
+ (void)setSafeMode:(BOOL)enabled { KGExtensionSetSafeMode(self.userRoot, enabled); }

@end
