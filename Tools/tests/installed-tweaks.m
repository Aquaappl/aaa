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
    [fm removeItemAtPath:root error:NULL];
    printf("PASS: installed tweak lifecycle (%u assertions)\n", checks);
} return 0; }
