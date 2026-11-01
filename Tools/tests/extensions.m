#import <Foundation/Foundation.h>
#import "KGExtension.h"

// Contract tests for KAGURA Extension discovery and loading: dependency order,
// rejected manifests, user-area replacement rules and required/optional failure.

static int gFailures = 0;
static void Check(BOOL condition, const char *name) {
    printf("%s %s\n", condition ? "PASS:" : "FAIL:", name);
    if (!condition) gFailures++;
}

static void Make(NSString *root, NSString *identifier, NSDictionary *overrides) {
    NSMutableDictionary *manifest = [@{@"schema": @1, @"id": identifier, @"version": @"1.0.0",
        @"minHost": @1, @"binary": @"lib.dylib", @"load": @"link", @"required": @NO,
        @"after": @[], @"provides": @[]} mutableCopy];
    [manifest addEntriesFromDictionary:overrides];
    NSString *directory = [root stringByAppendingPathComponent:identifier];
    [NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSJSONSerialization dataWithJSONObject:manifest options:0 error:nil]
        writeToFile:[directory stringByAppendingPathComponent:@"extension.json"] atomically:YES];
    [@"x" writeToFile:[directory stringByAppendingPathComponent:@"lib.dylib"] atomically:YES
        encoding:NSUTF8StringEncoding error:nil];
}

static NSString *Fresh(void) {
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"kagura-ext-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    [NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    return path;
}

static NSString *Ids(NSArray<KGExtension *> *list) {
    NSMutableArray *ids = [NSMutableArray array];
    for (KGExtension *e in list) [ids addObject:e.identifier];
    return [ids componentsJoinedByString:@","];
}

int main(void) {
    @autoreleasepool {
        NSError *error = nil;
        NSString *root = Fresh();
        Make(root, @"c", @{@"after": @[@"b"]});
        Make(root, @"b", @{@"after": @[@"a"]});
        Make(root, @"a", @{});
        Make(root, @"z", @{});
        NSArray<KGExtension *> *list = KGExtensionsDiscover(root, nil, 1, &error);
        Check([Ids(list) isEqual:@"a,b,c,z"], "dependencies come first, ties break on id");

        root = Fresh();
        Make(root, @"a", @{@"after": @[@"b"]});
        Make(root, @"b", @{@"after": @[@"a"]});
        Check(KGExtensionsDiscover(root, nil, 1, &error) == nil && error != nil, "a cycle is rejected");

        root = Fresh();
        Make(root, @"a", @{@"after": @[@"ghost"]});
        Check(KGExtensionsDiscover(root, nil, 1, &error) == nil, "an unknown dependency is rejected");

        root = Fresh();
        Make(root, @"a", @{});
        [@"{ not json" writeToFile:[root stringByAppendingPathComponent:@"a/extension.json"] atomically:YES
            encoding:NSUTF8StringEncoding error:nil];
        Check(KGExtensionsDiscover(root, nil, 1, &error) == nil, "malformed json is rejected");

        for (NSDictionary *bad in @[@{@"id": @"other"}, @{@"load": @"sometimes"}, @{@"binary": @"../x"},
                                    @{@"minHost": @9}, @{@"schema": @2}, @{@"provides": @[@1]}]) {
            root = Fresh();
            Make(root, @"a", bad);
            Check(KGExtensionsDiscover(root, nil, 1, &error) == nil, [[NSString stringWithFormat:
                @"rejects %@", bad.allKeys.firstObject] UTF8String]);
        }
        root = Fresh();
        Make(root, @"a", @{});
        [NSFileManager.defaultManager removeItemAtPath:[root stringByAppendingPathComponent:@"a/lib.dylib"] error:nil];
        Check(KGExtensionsDiscover(root, nil, 1, &error) == nil, "a missing binary is rejected");

        // User area: a valid newer copy replaces the bundled one, an unusable one does not.
        root = Fresh();
        NSString *user = Fresh();
        Make(root, @"a", @{@"version": @"1.0.0"});
        Make([user stringByAppendingPathComponent:@"a"], @"current", @{@"id": @"a", @"version": @"2.0.0"});
        list = KGExtensionsDiscover(root, user, 1, &error);
        Check(list.count == 1 && [list[0].version isEqual:@"2.0.0"], "a valid user copy replaces the bundled one");
        Check([list[0].binaryPath hasPrefix:user], "the replacement's binary comes from the user area");
        Make([user stringByAppendingPathComponent:@"a"], @"current", @{@"id": @"a", @"minHost": @5});
        list = KGExtensionsDiscover(root, user, 1, &error);
        Check(list.count == 1 && [list[0].version isEqual:@"1.0.0"], "a copy needing a newer host falls back to bundled");
        list = KGExtensionsDiscover(root, nil, 1, &error);
        Check([list[0].version isEqual:@"1.0.0"], "the user area is ignored when disabled");

        // Loading.
        root = Fresh();
        Make(root, @"engine", @{@"load": @"eager", @"required": @YES});
        Make(root, @"shim", @{@"after": @[@"engine"], @"required": @YES});
        Make(root, @"extra", @{@"load": @"eager", @"after": @[@"engine"]});
        Make(root, @"tail", @{@"after": @[@"extra"], @"required": @NO});
        list = KGExtensionsDiscover(root, nil, 1, &error);
        NSMutableArray *called = [NSMutableArray array];
        NSString *blocked = nil;
        NSArray *ready = KGExtensionsLoad(list, ^BOOL(KGExtension *e) { [called addObject:e.identifier]; return YES; },
            &blocked, nil);
        Check(ready.count == 4 && blocked == nil, "everything loads when the loader accepts");
        Check([called isEqual:@[@"engine", @"extra"]], "only eager extensions are passed to the loader, in order");

        blocked = nil;
        ready = KGExtensionsLoad(list, ^BOOL(KGExtension *e) { return ![e.identifier isEqual:@"extra"]; }, &blocked, nil);
        Check(blocked == nil && [ready containsObject:@"shim"] && ![ready containsObject:@"extra"] &&
              ![ready containsObject:@"tail"], "an optional failure skips it and its dependents only");

        blocked = nil;
        ready = KGExtensionsLoad(list, ^BOOL(KGExtension *e) { return NO; }, &blocked, nil);
        Check([blocked isEqual:@"engine"] && ready.count == 0, "a required failure stops the sequence");

        printf("%s\n", gFailures ? "FAIL: extensions" : "PASS: extensions");
        return gFailures ? 1 : 0;
    }
}
