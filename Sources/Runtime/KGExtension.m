#import "KGExtension.h"

const NSInteger KGExtensionHostVersion = 1;

@interface KGExtension ()
@property (nonatomic, copy) NSString *identifier, *version, *binaryPath;
@property (nonatomic) BOOL eager, required;
@property (nonatomic, copy) NSArray<NSString *> *after, *provides;
@end

@implementation KGExtension
@end

static NSError *KGExtensionError(NSString *message) {
    return [NSError errorWithDomain:@"KGExtension" code:1 userInfo:@{NSLocalizedDescriptionKey: message}];
}

static BOOL KGStringArray(id value) {
    if (!value) return YES;
    if (![value isKindOfClass:NSArray.class]) return NO;
    for (id item in value) if (![item isKindOfClass:NSString.class] || ![item length]) return NO;
    return YES;
}

// A single directory's manifest; nil with error when it is not usable.
static KGExtension *KGExtensionRead(NSString *directory, NSString *expectedId, NSInteger hostVersion,
    NSError **error) {
    NSData *data = [NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:@"extension.json"]];
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![json isKindOfClass:NSDictionary.class]) {
        if (error) *error = KGExtensionError([NSString stringWithFormat:@"%@: extension.json is missing or malformed", expectedId]);
        return nil;
    }
    NSDictionary *manifest = json;
    NSString *problem = nil;
    NSString *binary = manifest[@"binary"], *load = manifest[@"load"];
    if ([manifest[@"schema"] integerValue] != 1) problem = @"unsupported schema";
    else if (![manifest[@"id"] isEqual:expectedId]) problem = @"id does not match its directory";
    else if (![manifest[@"version"] isKindOfClass:NSString.class] || ![manifest[@"version"] length]) problem = @"missing version";
    else if (![manifest[@"minHost"] isKindOfClass:NSNumber.class]) problem = @"missing minHost";
    else if ([manifest[@"minHost"] integerValue] > hostVersion) problem = @"requires a newer host";
    else if (![binary isKindOfClass:NSString.class] || !binary.length || [binary containsString:@"/"]) problem = @"invalid binary";
    else if (![load isEqual:@"eager"] && ![load isEqual:@"link"]) problem = @"load must be eager or link";
    else if (!KGStringArray(manifest[@"after"]) || !KGStringArray(manifest[@"provides"])) problem = @"after/provides must be string arrays";
    else if (![NSFileManager.defaultManager fileExistsAtPath:[directory stringByAppendingPathComponent:binary]])
        problem = @"binary is missing";
    if (problem) {
        if (error) *error = KGExtensionError([NSString stringWithFormat:@"%@: %@", expectedId, problem]);
        return nil;
    }
    KGExtension *extension = [KGExtension new];
    extension.identifier = expectedId;
    extension.version = manifest[@"version"];
    extension.binaryPath = [directory stringByAppendingPathComponent:binary];
    extension.eager = [load isEqual:@"eager"];
    extension.required = [manifest[@"required"] boolValue];
    extension.after = manifest[@"after"] ?: @[];
    extension.provides = manifest[@"provides"] ?: @[];
    return extension;
}

NSArray<KGExtension *> *KGExtensionsDiscover(NSString *bundledRoot, NSString *userRoot,
    NSInteger hostVersion, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableDictionary<NSString *, KGExtension *> *byId = [NSMutableDictionary dictionary];
    for (NSString *name in [[fm contentsOfDirectoryAtPath:bundledRoot error:nil]
                              sortedArrayUsingSelector:@selector(compare:)]) {
        if ([name hasPrefix:@"."]) continue;
        BOOL directory = NO;
        NSString *path = [bundledRoot stringByAppendingPathComponent:name];
        if (![fm fileExistsAtPath:path isDirectory:&directory] || !directory) continue;
        KGExtension *extension = KGExtensionRead(path, name, hostVersion, error);
        if (!extension) return nil;
        byId[name] = extension;
        KGExtension *update = userRoot.length ? KGExtensionRead(
            [[userRoot stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"current"],
            name, hostVersion, nil) : nil;
        if (update) byId[name] = update;
    }
    // Dependency order; ties break on id so the result is stable.
    NSMutableArray<KGExtension *> *ordered = [NSMutableArray array];
    NSMutableSet<NSString *> *placed = [NSMutableSet set];
    NSArray<NSString *> *ids = [byId.allKeys sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *identifier in ids)
        for (NSString *dependency in byId[identifier].after)
            if (!byId[dependency]) {
                if (error) *error = KGExtensionError([NSString stringWithFormat:
                    @"%@: unknown dependency %@", identifier, dependency]);
                return nil;
            }
    while (ordered.count < ids.count) {
        BOOL progressed = NO;
        for (NSString *identifier in ids) {
            if ([placed containsObject:identifier]) continue;
            BOOL ready = YES;
            for (NSString *dependency in byId[identifier].after)
                if (![placed containsObject:dependency]) { ready = NO; break; }
            if (!ready) continue;
            [ordered addObject:byId[identifier]];
            [placed addObject:identifier];
            progressed = YES;
            break;
        }
        if (!progressed) {
            if (error) *error = KGExtensionError(@"dependency cycle between extensions");
            return nil;
        }
    }
    return ordered;
}

NSArray<NSString *> *KGExtensionsLoad(NSArray<KGExtension *> *extensions,
    BOOL (^loader)(KGExtension *extension), NSString **blocked, void (^log)(NSString *message)) {
    NSMutableArray<NSString *> *ready = [NSMutableArray array];
    NSMutableSet<NSString *> *failed = [NSMutableSet set];
    for (KGExtension *extension in extensions) {
        BOOL skip = NO;
        for (NSString *dependency in extension.after) if ([failed containsObject:dependency]) skip = YES;
        BOOL ok = !skip && (!extension.eager || loader(extension));
        if (ok) {
            [ready addObject:extension.identifier];
            if (log) log([NSString stringWithFormat:@"%@ %@ ready", extension.identifier, extension.version]);
            continue;
        }
        [failed addObject:extension.identifier];
        if (log) log([NSString stringWithFormat:@"%@ %@", extension.identifier,
            skip ? @"skipped: a dependency failed" : @"failed to load"]);
        if (extension.required) {
            if (blocked) *blocked = extension.identifier;
            break;
        }
    }
    return ready;
}
