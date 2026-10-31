#import <Foundation/Foundation.h>
#import "KGTweakPolicy.h"

static void Check(BOOL condition, NSString *label) {
    if (!condition) { NSLog(@"FAIL: %@", label); exit(1); }
}
int main(void) {
    @autoreleasepool {
        NSArray *names = KGParseTweakNames(" Snowboard, Cylinder, Snowboard, ,");
        Check([names isEqual:@[@"Snowboard", @"Cylinder"]], @"trim and deduplicate selectors");
        Check(KGTweakNameIsEnabled(@"Cylinder", nil, @[], [NSSet set]), @"default permitted");
        Check(!KGTweakNameIsEnabled(@"Cylinder", @[], @[], [NSSet set]), @"explicit empty allow-list loads nothing");
        Check(!KGTweakNameIsEnabled(@"Cylinder", names, @[@"Cylinder"], [NSSet set]), @"skip wins");
        Check(!KGTweakNameIsEnabled(@"Cylinder", names, @[], [NSSet setWithObject:@"Cylinder"]), @"disabled wins");
        Check(!KGTweakNameIsEnabled(@"Effect.disabled", nil, @[], [NSSet set]), @"disabled filename");
        Check(KGTweakNameFromCrashMarker(@"Snowboard") == nil, @"legacy marker cannot identify a culprit");
        Check([KGTweakNameFromCrashMarker(@"constructor-v2:Cylinder") isEqual:@"Cylinder"], @"constructor-scope recovery");
        Check(KGTweakNameFromCrashMarker(@"constructor-v2:") == nil, @"empty crash marker");
        Check(KGTweakNameFromCrashMarker(@"constructor-v2:../../x") == nil, @"invalid crash marker");
        NSSet *bundles = [NSSet setWithObject:@"com.apple.springboard"];
        NSSet *executables = [NSSet setWithObject:@"SpringBoard"];
        BOOL (^exists)(NSString *) = ^BOOL(NSString *name) { return [name isEqual:@"SBIconView"]; };
        Check(KGTweakFilterMatches(nil, bundles, executables, exists, 2000), @"manual unfiltered tweak");
        Check(KGTweakFilterMatches(@{@"Filter": @{@"Bundles": @[@"com.apple.springboard"]}}, bundles, executables, exists, 2000), @"home bundle");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"Bundles": @[@"com.apple.Preferences"]}}, bundles, executables, exists, 2000), @"wrong process rejected");
        Check(KGTweakFilterMatches(@{@"Filter": @{@"Classes": @[@"SBIconView"]}}, bundles, executables, exists, 2000), @"class capability");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"Classes": @[@"Missing"]}}, bundles, executables, exists, 2000), @"missing capability");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"Bundles": @"not an array"}}, bundles, executables, exists, 2000), @"malformed filter rejected");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"Unknown": @[@"x"]}}, bundles, executables, exists, 2000), @"unsupported filter rejected");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"CoreFoundationVersion": @[@2100]}}, bundles, executables, exists, 2000), @"minimum version");
        Check(!KGTweakFilterMatches(@{@"Filter": @{@"CoreFoundationVersion": @[@1900, @2000]}}, bundles, executables, exists, 2000), @"exclusive upper bound");
        Check(KGTweakFilterMatches(@{@"Filter": @{@"Executables": @[@"SpringBoard"], @"CoreFoundationVersion": @[@1900, @2100]}}, bundles, executables, exists, 2000), @"executable and version");
        NSSet *guestBundles = [NSSet setWithObject:@"org.example.guest"];
        NSSet *guestExecutables = [NSSet setWithObject:@"Guest"];
        Check(!KGTweakGuestFilterMatches(nil, guestBundles, guestExecutables, exists, 2000), @"unfiltered manual tweaks do not enter guests");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"CoreFoundationVersion": @[@1900] } }, guestBundles, guestExecutables, exists, 2000), @"version-only filter does not select all guests");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Bundles": @[@"com.apple.springboard"] } }, guestBundles, guestExecutables, exists, 2000), @"guest does not impersonate SpringBoard");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Executables": @[@"Preferences"] } }, guestBundles, guestExecutables, exists, 2000), @"guest does not impersonate Preferences");
        Check(KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Bundles": @[@"org.example.guest"] } }, guestBundles, guestExecutables, exists, 2000), @"explicit guest bundle matches");
        Check(KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Executables": @[@"Guest"] } }, guestBundles, guestExecutables, exists, 2000), @"explicit guest executable matches");
        Check(KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Classes": @[@"SBIconView"] } }, guestBundles, guestExecutables, exists, 2000), @"explicit guest capability matches");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Bundles": @[@"org.example.guest"], @"Unknown": @[@"x"] } }, guestBundles, guestExecutables, exists, 2000), @"guest filter still rejects unsupported constraints");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Bundles": @[@"org.example.guest"], @"CoreFoundationVersion": @[@2100] } }, guestBundles, guestExecutables, exists, 2000), @"guest filter still enforces version");
        Check(!KGTweakGuestFilterMatches(@{ @"Filter": @{ @"Bundles": @[@"org.example.guest"], @"Executables": @"Guest" } }, guestBundles, guestExecutables, exists, 2000), @"guest filter still rejects malformed targets");
        NSString *root = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *first = [root stringByAppendingPathComponent:@"first"];
        NSString *second = [root stringByAppendingPathComponent:@"second"];
        [fm createDirectoryAtPath:first withIntermediateDirectories:YES attributes:nil error:NULL];
        [fm createDirectoryAtPath:second withIntermediateDirectories:YES attributes:nil error:NULL];
        for (NSString *p in @[@"first/Z.dylib", @"first/A.dylib", @"second/A.dylib", @"second/B.dylib", @"second/C.disabled.dylib", @"second/Config.plist"])
            [@"fixture" writeToFile:[root stringByAppendingPathComponent:p] atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        NSArray *paths = KGDiscoverTweakPaths(@[first, second]);
        Check([paths isEqual:@[[first stringByAppendingPathComponent:@"A.dylib"], [first stringByAppendingPathComponent:@"Z.dylib"], [second stringByAppendingPathComponent:@"B.dylib"]]], @"stable order and first-directory precedence");
        [fm removeItemAtPath:root error:NULL];
        NSSet *loaded = KGTweakFilterLoadedBundles(@{@"Filter": @{@"Bundles": @[@"com.apple.Foundation", @"com.example.absent"]}});
        Check([loaded isEqual:[NSSet setWithObject:@"com.apple.Foundation"]], @"only loaded filter bundles match");
        Check(!KGTweakFilterLoadedBundles(@{@"Filter": @{@"Bundles": @"not an array"}}).count, @"malformed bundle list matches nothing");
        puts("PASS: tweak policy (33 assertions)");
    }
    return 0;
}
