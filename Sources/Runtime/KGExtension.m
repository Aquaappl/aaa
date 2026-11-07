#import "KGExtension.h"

const NSInteger KGExtensionHostVersion = 1;

@interface KGExtension ()
@property (nonatomic, copy) NSString *identifier, *version, *binaryPath, *directory, *scope;
@property (nonatomic) BOOL eager, required, system, overridden;
@property (nonatomic) NSInteger loadIndex;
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
    NSString *scope = manifest[@"scope"] ?: @"host";
    if ([manifest[@"schema"] integerValue] != 1) problem = @"unsupported schema";
    else if (![manifest[@"id"] isEqual:expectedId]) problem = @"id does not match its directory";
    else if (![manifest[@"version"] isKindOfClass:NSString.class] || ![manifest[@"version"] length]) problem = @"missing version";
    else if (![manifest[@"minHost"] isKindOfClass:NSNumber.class]) problem = @"missing minHost";
    else if ([manifest[@"minHost"] integerValue] > hostVersion) problem = @"requires a newer host";
    else if (![binary isKindOfClass:NSString.class] || !binary.length || [binary containsString:@"/"]) problem = @"invalid binary";
    else if (![load isEqual:@"eager"] && ![load isEqual:@"link"]) problem = @"load must be eager or link";
    else if (![scope isEqual:@"host"] && ![scope isEqual:@"appex"] && ![scope isEqual:@"both"]) problem = @"scope must be host, appex or both";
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
    extension.directory = directory;
    extension.scope = scope;
    extension.eager = [load isEqual:@"eager"];
    extension.required = [manifest[@"required"] boolValue];
    extension.after = manifest[@"after"] ?: @[];
    extension.provides = manifest[@"provides"] ?: @[];
    return extension;
}

NSDictionary<NSString *, id> *KGExtensionInspect(NSString *directory, NSString *expectedId,
    NSInteger hostVersion) {
    NSData *data = [NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:@"extension.json"]];
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSDictionary *manifest = [json isKindOfClass:NSDictionary.class] ? json : @{};
    NSError *error = nil;
    KGExtension *extension = KGExtensionRead(directory, expectedId, hostVersion, &error);
    return @{
        @"id": expectedId ?: @"",
        @"version": extension.version ?: (manifest[@"version"] ?: @"-"),
        @"binary": manifest[@"binary"] ?: @"-",
        @"scope": manifest[@"scope"] ?: @"host",
        @"valid": @(extension != nil),
        @"error": error.localizedDescription ?: @"",
    };
}

NSArray<NSString *> *KGExtensionReadOrder(NSString *userRoot) {
    NSString *path = [userRoot stringByAppendingPathComponent:@"order.json"];
    NSData *data = [NSData dataWithContentsOfFile:path];
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![json isKindOfClass:NSArray.class]) return @[];
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    for (id item in json) if ([item isKindOfClass:NSString.class] && [item length]) [ids addObject:item];
    return ids;
}

BOOL KGExtensionWriteOrder(NSString *userRoot, NSArray<NSString *> *identifiers, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:userRoot withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    NSData *data = [NSJSONSerialization dataWithJSONObject:identifiers ?: @[] options:NSJSONWritingPrettyPrinted error:error];
    return data && [data writeToFile:[userRoot stringByAppendingPathComponent:@"order.json"] options:NSDataWritingAtomic error:error];
}

NSString *KGExtensionSafeModePath(NSString *userRoot) {
    return [[userRoot stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"safe-mode"];
}
BOOL KGExtensionSafeModeEnabled(NSString *userRoot) {
    NSString *value = [NSString stringWithContentsOfFile:KGExtensionSafeModePath(userRoot)
                                                encoding:NSUTF8StringEncoding error:nil];
    value = [value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return value.length > 0 && ![value isEqualToString:@"0"];
}
void KGExtensionSetSafeMode(NSString *userRoot, BOOL enabled) {
    NSString *path = KGExtensionSafeModePath(userRoot);
    if (enabled) {
        [NSFileManager.defaultManager createDirectoryAtPath:path.stringByDeletingLastPathComponent
                               withIntermediateDirectories:YES attributes:nil error:nil];
        [@"1" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        [NSFileManager.defaultManager removeItemAtPath:path error:nil];
    }
}

// Return the ready id with the smallest user rank (ties broken by id).
static NSString *KGPickReady(NSArray<NSString *> *ids, NSSet<NSString *> *placed,
    NSDictionary<NSString *, NSNumber *> *rank, NSDictionary<NSString *, KGExtension *> *byId) {
    NSString *best = nil;
    NSInteger bestRank = NSIntegerMax;
    for (NSString *identifier in ids) {
        if ([placed containsObject:identifier]) continue;
        BOOL ready = YES;
        for (NSString *dependency in byId[identifier].after)
            if (![placed containsObject:dependency]) { ready = NO; break; }
        if (!ready) continue;
        NSInteger r = rank[identifier] ? rank[identifier].integerValue : NSIntegerMax;
        if (!best || r < bestRank || (r == bestRank && [identifier compare:best] == NSOrderedAscending)) {
            best = identifier; bestRank = r;
        }
    }
    return best;
}

NSArray<KGExtension *> *KGExtensionsDiscover(NSString *bundledRoot, NSString *userRoot,
    NSInteger hostVersion, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableDictionary<NSString *, KGExtension *> *system = [NSMutableDictionary dictionary];
    for (NSString *name in [[fm contentsOfDirectoryAtPath:bundledRoot error:nil]
                              sortedArrayUsingSelector:@selector(compare:)]) {
        if ([name hasPrefix:@"."]) continue;
        BOOL directory = NO;
        NSString *path = [bundledRoot stringByAppendingPathComponent:name];
        if (![fm fileExistsAtPath:path isDirectory:&directory] || !directory) continue;
        NSError *readError = nil;
        KGExtension *extension = KGExtensionRead(path, name, hostVersion, &readError);
        if (!extension) {
            if (error) *error = readError;
            return nil;
        }
        if ([extension.scope isEqual:@"appex"]) continue;
        extension.system = YES;
        system[name] = extension;
    }

    NSMutableDictionary<NSString *, KGExtension *> *user = [NSMutableDictionary dictionary];
    if (userRoot.length) {
        for (NSString *name in [[fm contentsOfDirectoryAtPath:userRoot error:nil]
                                  sortedArrayUsingSelector:@selector(compare:)]) {
            if ([name hasPrefix:@"."]) continue;
            BOOL directory = NO;
            NSString *base = [userRoot stringByAppendingPathComponent:name];
            NSString *current = [base stringByAppendingPathComponent:@"current"];
            if (![fm fileExistsAtPath:current isDirectory:&directory] || !directory) continue;
            NSError *readError = nil;
            KGExtension *extension = KGExtensionRead(current, name, hostVersion, &readError);
            if (!extension) {
                // A broken user copy must never take the bundled one down with it.
                NSLog(@"[ext] skipping user extension %@: %@", name, readError.localizedDescription ?: @"invalid");
                continue;
            }
            if ([extension.scope isEqual:@"appex"]) continue;
            // User extensions are opt-in and must never block the tweak loader.
            extension.required = NO;
            user[name] = extension;
        }
    }

    NSMutableDictionary<NSString *, KGExtension *> *byId = [system mutableCopy];
    for (NSString *identifier in user) {
        KGExtension *extension = user[identifier];
        if (system[identifier]) {
            extension.system = YES;
            extension.overridden = YES;
        }
        byId[identifier] = extension;
    }

    // Drop user extensions whose dependencies are unknown or were dropped. A
    // user override with a bad dependency falls back to the bundled copy.
    BOOL changed = YES;
    while (changed) {
        changed = NO;
        for (NSString *identifier in byId.allKeys) {
            KGExtension *extension = byId[identifier];
            if (extension.system && !extension.overridden) continue;  // bundled manifests are authoritative
            BOOL missing = NO;
            for (NSString *dependency in extension.after)
                if (!byId[dependency]) { missing = YES; break; }
            if (!missing) continue;
            NSLog(@"[ext] skipping user extension %@: unknown dependency", identifier);
            [byId removeObjectForKey:identifier];
            changed = YES;
            if (system[identifier]) byId[identifier] = system[identifier];
        }
    }

    NSArray<NSString *> *order = KGExtensionReadOrder(userRoot);
    NSMutableDictionary<NSString *, NSNumber *> *rank = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < order.count; i++) if (!rank[order[i]]) rank[order[i]] = @(i);

    NSArray<NSString *> *ids = [byId.allKeys sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray<KGExtension *> *ordered = [NSMutableArray array];
    NSMutableSet<NSString *> *placed = [NSMutableSet set];
    while (ordered.count < ids.count) {
        NSString *ready = KGPickReady(ids, placed, rank, byId);
        if (!ready) {
            if (error) *error = KGExtensionError(@"dependency cycle between extensions");
            return nil;
        }
        KGExtension *extension = byId[ready];
        extension.loadIndex = (NSInteger)ordered.count;
        [ordered addObject:extension];
        [placed addObject:ready];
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
