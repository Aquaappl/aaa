#import <Foundation/Foundation.h>
#import "KGInstalledTweaks.h"
#import "KGDpkgStatusRepair.h"
static unsigned checks;
static void Check(BOOL value) { checks++; if (!value) { NSLog(@"FAIL installed tweak check %u", checks); exit(1); } }
int main(void) { @autoreleasepool {
    NSString *one = @"Package: fixture\nArchitecture: arm64\nVersion: 1\nDescription: text\n continued\n";
    NSString *same = @"Version: 1\nArchitecture: arm64\nPackage: fixture\nDescription: text\n continued\n";
    Check([KGDpkgRemoveIdenticalDuplicates(one) isEqual:one]);
    Check([KGDpkgRemoveIdenticalDuplicates([NSString stringWithFormat:@"%@\n%@", one, same]) isEqual:one]);
    Check(!KGDpkgRemoveIdenticalDuplicates([NSString stringWithFormat:@"%@\n%@", one, [same stringByReplacingOccurrencesOfString:@"Version: 1" withString:@"Version: 2"]]));
    Check([KGDpkgRemoveIdenticalDuplicates([NSString stringWithFormat:@"%@\n%@", one, [same stringByReplacingOccurrencesOfString:@"arm64" withString:@"arm64e"]]) containsString:@"arm64e"]);
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *root = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *packages = [root stringByAppendingPathComponent:@"packages"];
    NSString *cache = [root stringByAppendingPathComponent:@"cache"];
    [fm createDirectoryAtPath:packages withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *source = [packages stringByAppendingPathComponent:@"Example.dylib"];
    [@"version-one" writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    __block unsigned preparations = 0;
    __block BOOL fail = NO;
    BOOL (^prepare)(NSString *, NSError **) = ^BOOL(NSString *path, NSError **error) {
        preparations++;
        if (fail) return NO;
        return [@"prepared" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:error];
    };
    NSDictionary *(^run)(void) = ^{ return KGReconcileInstalledTweaks(@[packages], cache, @"identity-one", prepare, nil); };
    NSDictionary *result = run();
    Check([result[@"paths"] count] == 1 && preparations == 1);
    Check([result[@"managedNames"] containsObject:@"Example.dylib"]);
    NSString *first = [result[@"paths"] firstObject];
    Check([[NSString stringWithContentsOfFile:source encoding:NSUTF8StringEncoding error:NULL] isEqual:@"version-one"]);
    result = run(); Check(preparations == 1 && [[result[@"paths"] firstObject] isEqual:first]);
    [@"version-two" writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    result = run(); Check(preparations == 2 && [result[@"paths"] count] == 1);
    Check(![[result[@"paths"] firstObject] isEqual:first] && [fm fileExistsAtPath:first]);
    [@"version-three" writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    fail = YES; result = run();
    Check([result[@"paths"] count] == 0 && [result[@"managedNames"] containsObject:@"Example.dylib"]);
    fail = NO; result = run(); Check([result[@"paths"] count] == 1 && preparations == 4);
    [fm removeItemAtPath:source error:NULL]; result = run();
    Check([result[@"paths"] count] == 0 && [result[@"managedNames"] containsObject:@"Example.dylib"]);
    [@"reinstalled" writeToFile:source atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    result = run(); Check([result[@"paths"] count] == 1 && preparations == 5);
    NSString *filter = [packages stringByAppendingPathComponent:@"Example.plist"];
    [@{@"Filter": @{@"Bundles": @[@"com.apple.springboard"]}} writeToFile:filter atomically:YES];
    result = run(); Check(preparations == 6 && [result[@"paths"] count] == 1);
    NSString *cachedFilter = [[[result[@"paths"] firstObject] stringByDeletingPathExtension] stringByAppendingPathExtension:@"plist"];
    Check([[NSDictionary dictionaryWithContentsOfFile:cachedFilter] isEqual:[NSDictionary dictionaryWithContentsOfFile:filter]]);
    [@"invalid" writeToFile:filter atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    result = run(); Check([result[@"paths"] count] == 0 && preparations == 6);
    [fm removeItemAtPath:filter error:NULL];
    result = KGReconcileInstalledTweaks(@[packages], cache, @"identity-two", prepare, nil);
    Check([result[@"paths"] count] == 1 && preparations == 7);
    // A support library is prepared once per source and identity; the package's file stays as shipped.
    NSString *support = [packages stringByAppendingPathComponent:@"Base.dylib"];
    [@"base-one" writeToFile:support atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    NSString *(^prepareSupport)(NSString *) = ^(NSString *context) {
        return KGPrepareInstalledSupportLibrary(support, cache, context, prepare, NULL);
    };
    preparations = 0; fail = YES;
    Check(prepareSupport(@"identity-one") == nil && preparations == 1);
    Check(![fm contentsOfDirectoryAtPath:[cache stringByAppendingPathComponent:@"Support"] error:NULL].count);
    fail = NO;
    NSString *prepared = prepareSupport(@"identity-one");
    Check([[NSString stringWithContentsOfFile:prepared encoding:NSUTF8StringEncoding error:NULL] isEqual:@"prepared"]);
    Check([[NSString stringWithContentsOfFile:support encoding:NSUTF8StringEncoding error:NULL] isEqual:@"base-one"]);
    Check([prepareSupport(@"identity-one") isEqual:prepared] && preparations == 2);
    Check(![prepareSupport(@"identity-two") isEqual:prepared] && preparations == 3);
    [@"base-two" writeToFile:support atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    Check(![prepareSupport(@"identity-one") isEqual:prepared] && preparations == 4);
    // Dependency resolution follows dyld's rules over the package tree.
    NSString *jailRoot = [root stringByAppendingPathComponent:@"bindfs"];
    NSString *jailbreak = [jailRoot stringByAppendingPathComponent:@"var/jb"];
    NSString *libDir = [jailbreak stringByAppendingPathComponent:@"usr/lib"];
    [fm createDirectoryAtPath:libDir withIntermediateDirectories:YES attributes:nil error:NULL];
    [fm createDirectoryAtPath:[jailRoot stringByAppendingPathComponent:@"Library"] withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *(^library)(NSString *) = ^(NSString *name) {
        NSString *path = [libDir stringByAppendingPathComponent:name];
        [@"x" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return path;
    };
    NSString *libA = library(@"libA.dylib"), *libB = library(@"libB.dylib"), *libZ = library(@"libZ.dylib");
    NSString *rootOnly = [jailRoot stringByAppendingPathComponent:@"Library/Root.dylib"];
    [@"x" writeToFile:rootOnly atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    BOOL (^system)(NSString *) = ^BOOL(NSString *path) { return [path isEqual:@"/usr/lib/libZ.dylib"]; };
    NSString *(^resolve)(NSString *, NSArray *) = ^(NSString *name, NSArray *rpaths) {
        return KGResolveBootstrapLibrary(name, rpaths, libDir, jailbreak, jailRoot, system);
    };
    Check([resolve(@"/var/jb/usr/lib/libA.dylib", @[]) isEqual:libA]);
    Check([resolve(@"/usr/lib/libA.dylib", @[]) isEqual:libA]);
    Check([resolve(@"/Library/Root.dylib", @[]) isEqual:rootOnly]);
    Check([resolve(libA, @[]) isEqual:libA]);
    Check([resolve(@"@rpath/libA.dylib", (@[@"/missing", @"/var/jb/usr/lib"])) isEqual:libA]);
    Check([resolve(@"@rpath/libA.dylib", @[@"@loader_path/.jbroot/usr/lib"]) isEqual:libA]);
    Check([resolve(@"@rpath/libA.dylib", @[@"@loader_path"]) isEqual:libA]);
    Check([resolve(@"@loader_path/libA.dylib", @[]) isEqual:libA]);
    Check(resolve(@"/usr/lib/libZ.dylib", @[]) == nil);
    Check(resolve(@"@rpath/libZ.dylib", @[@"/usr/lib"]) == nil);
    Check(resolve(@"/System/Library/Frameworks/Foundation.framework/Foundation", @[]) == nil);
    Check(resolve(@"@loader_path/.KGCydiaSubstrate", @[]) == nil);
    Check(resolve(@"@loader_path/libprefs", @[]) == nil);
    Check(resolve(@"/usr/lib/absent.dylib", @[]) == nil);
    Check([resolve(@"/var/jb/usr/lib/libZ.dylib", @[]) isEqual:libZ]);
    // Dependencies come first, cycles end, and an unpreparable library is reported.
    NSDictionary *graph = @{
        @"tweak": @{@"dylibs": @[@"/var/jb/usr/lib/libA.dylib", @"/usr/lib/libZ.dylib", @"/var/jb/usr/lib/libB.dylib"], @"rpaths": @[]},
        @"libA.dylib": @{@"dylibs": @[@"/var/jb/usr/lib/libB.dylib"], @"rpaths": @[]},
        @"libB.dylib": @{@"dylibs": @[@"/var/jb/usr/lib/libA.dylib"], @"rpaths": @[]},
    };
    NSDictionary *(^inspect)(NSString *) = ^NSDictionary *(NSString *path) { return graph[path.lastPathComponent]; };
    NSArray *closure = KGPrepareDependencyClosure(@"tweak", libDir, jailbreak, jailRoot, system, inspect,
        ^NSString *(NSString *source, NSError **error) { return source; }, nil);
    Check([closure isEqual:(@[libB, libA])]);
    NSMutableArray *reported = [NSMutableArray array];
    closure = KGPrepareDependencyClosure(@"tweak", libDir, jailbreak, jailRoot, system, inspect,
        ^NSString *(NSString *source, NSError **error) { return [source isEqual:libA] ? nil : source; },
        ^(NSString *message) { [reported addObject:message]; });
    Check([closure isEqual:@[libB]] && reported.count == 1 && [reported[0] hasPrefix:@"libA.dylib needed by tweak"]);
    // This test binary is linked with a known rpath and Foundation.
    NSDictionary *own = KGMachOLoadInfo(NSProcessInfo.processInfo.arguments[0]);
    Check([own[@"rpaths"] containsObject:@"/var/jb/usr/lib"]);
    Check([[own[@"dylibs"] componentsJoinedByString:@"\n"] containsString:@"Foundation.framework/"]);
    NSDictionary *notMachO = KGMachOLoadInfo(libA);
    Check(![notMachO[@"dylibs"] count] && ![notMachO[@"rpaths"] count]);
    [fm removeItemAtPath:root error:NULL];
    printf("PASS: installed tweak lifecycle (%u assertions)\n", checks);
} return 0; }
