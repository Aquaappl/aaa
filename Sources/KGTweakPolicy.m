#import "KGTweakPolicy.h"

NSString *KGTweakNameFromCrashMarker(NSString *marker) {
    NSString *prefix = @"constructor-v2:";
    if (![marker hasPrefix:prefix]) return nil;
    NSString *name = [marker substringFromIndex:prefix.length];
    if (!name.length || [name rangeOfCharacterFromSet:
        [NSCharacterSet characterSetWithCharactersInString:@"/\\\r\n:"]].location != NSNotFound) return nil;
    return name;
}

NSArray<NSString *> *KGParseTweakNames(const char *value) {
    if (!value) return @[];
    NSMutableOrderedSet *names = [NSMutableOrderedSet orderedSet];
    for (NSString *part in [@(value) componentsSeparatedByString:@","]) {
        NSString *name = [part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (name.length) [names addObject:name];
    }
    return names.array;
}

BOOL KGTweakNameIsEnabled(NSString *name, NSArray *only, NSArray *skip, NSSet *disabled) {
    return name.length && ![name containsString:@".disabled"] &&
        (!only || [only containsObject:name]) && ![skip containsObject:name] &&
        ![disabled containsObject:name];
}

static BOOL KGStringArray(id value) {
    if (![value isKindOfClass:NSArray.class] || ![value count]) return NO;
    for (id item in value) if (![item isKindOfClass:NSString.class] || ![item length]) return NO;
    return YES;
}

BOOL KGTweakFilterMatches(id plist, NSSet *bundles, NSSet *executables,
                         BOOL (^classExists)(NSString *), double cfVersion) {
    if (!plist) return YES;
    if (![plist isKindOfClass:NSDictionary.class]) return NO;
    id filter = plist[@"Filter"];
    if (![filter isKindOfClass:NSDictionary.class] || ![filter count]) return NO;
    NSSet *supported = [NSSet setWithArray:@[@"Bundles", @"Executables", @"Classes", @"CoreFoundationVersion"]];
    BOOL hasTarget = NO, matched = NO;
    for (NSString *key in filter) {
        if (![supported containsObject:key]) return NO;
        id values = filter[key];
        if ([key isEqualToString:@"CoreFoundationVersion"]) {
            if (![values isKindOfClass:NSArray.class] || [values count] < 1 || [values count] > 2) return NO;
            for (id v in values) if (![v isKindOfClass:NSNumber.class]) return NO;
            if (cfVersion < [values[0] doubleValue]) return NO;
            if ([values count] == 2 && cfVersion >= [values[1] doubleValue]) return NO;
            continue;
        }
        if (!KGStringArray(values)) return NO;
        hasTarget = YES;
        for (NSString *value in values) {
            if ([key isEqualToString:@"Bundles"]) matched |= [bundles containsObject:value];
            else if ([key isEqualToString:@"Executables"]) matched |= [executables containsObject:value];
            else matched |= classExists(value);
        }
    }
    return !hasTarget || matched;
}

NSSet<NSString *> *KGTweakFilterLoadedBundles(id plist) {
    NSMutableSet *loaded = [NSMutableSet set];
    id filter = [plist isKindOfClass:NSDictionary.class] ? plist[@"Filter"] : nil;
    id values = [filter isKindOfClass:NSDictionary.class] ? filter[@"Bundles"] : nil;
    if (!KGStringArray(values)) return loaded;
    for (NSString *identifier in values) {
        CFBundleRef bundle = CFBundleGetBundleWithIdentifier((__bridge CFStringRef)identifier);
        if (bundle && CFBundleIsExecutableLoaded(bundle)) [loaded addObject:identifier];
    }
    return loaded;
}

BOOL KGTweakGuestFilterMatches(id plist, NSSet *bundles, NSSet *executables,
                              BOOL (^classExists)(NSString *), double cfVersion) {
    if (![plist isKindOfClass:NSDictionary.class]) return NO;
    id filter = plist[@"Filter"];
    if (![filter isKindOfClass:NSDictionary.class]) return NO;
    BOOL hasTarget = NO;
    for (NSString *key in @[@"Bundles", @"Executables", @"Classes"])
        hasTarget |= KGStringArray(filter[key]);
    return hasTarget && KGTweakFilterMatches(plist, bundles, executables, classExists, cfVersion);
}

NSArray<NSString *> *KGDiscoverTweakPaths(NSArray<NSString *> *directories) {
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray *paths = [NSMutableArray array];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *directory in directories) {
        NSArray *entries = [[fm contentsOfDirectoryAtPath:directory error:NULL]
            sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *entry in entries) {
            if (![entry.pathExtension isEqualToString:@"dylib"] || [entry containsString:@".disabled"]) continue;
            if ([seen containsObject:entry]) continue;
            BOOL isDirectory = NO;
            NSString *path = [directory stringByAppendingPathComponent:entry];
            if (![fm fileExistsAtPath:path isDirectory:&isDirectory] || isDirectory) continue;
            [seen addObject:entry];
            [paths addObject:path];
        }
    }
    return paths;
}
