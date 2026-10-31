#import <Foundation/Foundation.h>
#import "KGHostPaths.h"
#import "KGSharedPreferencesPath.h"
#import "KGSharedPreferenceDomains.h"
#import "KGHomeGridPolicy.h"
#import "KGHomeBackgroundPolicy.h"
static void Check(BOOL c) { if (!c) exit(1); }
int main(void) {
    @autoreleasepool {
        Check(KGHomeBackgroundMayEndEditing(1, 0, 0));
        Check(!KGHomeBackgroundMayEndEditing(0, 0, 0));
        Check(!KGHomeBackgroundMayEndEditing(1, 1, 0));
        Check(!KGHomeBackgroundMayEndEditing(1, 0, 1));
        Check(!KGHomeBackgroundMayEndEditing(1, 1, 1));
        KGGridSize grid = KGHomeRootGridFallback((KGGridSize){3,3}, 1, 0);
        Check(grid.columns == 4 && grid.rows == 6);
        grid = KGHomeRootGridFallback((KGGridSize){3,3}, 0, 0);
        Check(grid.columns == 3 && grid.rows == 3);
        grid = KGHomeRootGridFallback((KGGridSize){3,3}, 1, 1);
        Check(grid.columns == 3 && grid.rows == 3);
        grid = KGHomeRootGridFallback((KGGridSize){5,7}, 1, 0);
        Check(grid.columns == 5 && grid.rows == 7);
        NSMutableSet *domains = [NSMutableSet set];
        KGCollectPreferenceDomains(@{@"items": @[@{@"defaults": @"org.example.tweak"},
            @{@"defaults": @"com.apple.springboard"}, @{@"defaults": @"../escape"},
            @{@"defaults": @"group.example.shared"}, @{@"defaults": @42},
            @{@"defaults": @"org.example.tweak"}]}, domains);
        Check([domains isEqualToSet:[NSSet setWithObject:@"org.example.tweak"]]);
        Check(KGInstalledPreferenceDomains(nil).count == 0);
        char mapped[512];
        Check(KGMapSharedPreferencesPath("/var/mobile/Library/Preferences/example.plist", "/host/bindfs", mapped, sizeof(mapped)) &&
              !strcmp(mapped, "/host/bindfs/var/mobile/Library/Preferences/example.plist"));
        Check(KGMapSharedPreferencesPath("/private/var/mobile/Library/Preferences/example.plist", "/host/bindfs", mapped, sizeof(mapped)) &&
              !strcmp(mapped, "/host/bindfs/var/mobile/Library/Preferences/example.plist"));
        Check(KGMapSharedPreferencesPath("/var/mobile/Library/Preferences", "/host/bindfs", mapped, sizeof(mapped)) != NULL);
        Check(!KGMapSharedPreferencesPath("/var/mobile/Library/PreferencesOther/x", "/host/bindfs", mapped, sizeof(mapped)));
        Check(!KGMapSharedPreferencesPath("/var/mobile/Containers/Data/Application/guest/Library/Preferences/x", "/host/bindfs", mapped, sizeof(mapped)));
        Check(!KGMapSharedPreferencesPath("/host/bindfs/var/mobile/Library/Preferences/x", "/host/bindfs", mapped, sizeof(mapped)));
        Check(!KGMapSharedPreferencesPath(NULL, "/host/bindfs", mapped, sizeof(mapped)));
        Check(!KGMapSharedPreferencesPath("/var/mobile/Library/Preferences/x", "", mapped, sizeof(mapped)));
        Check(!KGMapSharedPreferencesPath("/var/mobile/Library/Preferences/x", "/host/bindfs", mapped, 2));
        {
            NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
            void (^mk)(NSString *, NSString *, NSString *) = ^(NSString *app, NSString *hostID, NSString *extID) {
                NSString *a = [base stringByAppendingPathComponent:app];
                NSString *x = [a stringByAppendingPathComponent:@"PlugIns/LiveProcess.appex"];
                [NSFileManager.defaultManager createDirectoryAtPath:x withIntermediateDirectories:YES attributes:nil error:NULL];
                if (hostID) [@{@"CFBundleIdentifier": hostID} writeToFile:[a stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
                if (extID) [@{@"CFBundleIdentifier": extID} writeToFile:[x stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
            };
            mk(@"dev/KAGURA.app", @"jp.amania.kagura", @"jp.amania.kagura.LiveProcess");
            mk(@"alt/KAGURA.app", @"jp.amania.kagura.ABCDE12345", @"jp.amania.kagura.ABCDE12345.LiveProcess");
            mk(@"noext/KAGURA.app", @"jp.amania.kagura", nil);
            mk(@"foreign/KAGURA.app", @"jp.amania.kagura.ABCDE12345", @"jp.amania.kagura.LiveProcess");
            mk(@"nohost/KAGURA.app", nil, @"jp.amania.kagura.LiveProcess");
            NSString *host = nil; NSError *err = nil;
            NSString *a = [base stringByAppendingPathComponent:@"dev/KAGURA.app"];
            Check([KGResolveLiveProcessExtensionIdentifier(a, &host, &err) isEqual:@"jp.amania.kagura.LiveProcess"] && [host isEqual:@"jp.amania.kagura"]);
            a = [base stringByAppendingPathComponent:@"alt/KAGURA.app"];
            Check([KGResolveLiveProcessExtensionIdentifier(a, &host, &err) isEqual:@"jp.amania.kagura.ABCDE12345.LiveProcess"]);
            Check([host isEqual:@"jp.amania.kagura.ABCDE12345"]);
            err = nil;
            Check(!KGResolveLiveProcessExtensionIdentifier([base stringByAppendingPathComponent:@"noext/KAGURA.app"], NULL, &err) && err);
            err = nil;
            Check(!KGResolveLiveProcessExtensionIdentifier([base stringByAppendingPathComponent:@"foreign/KAGURA.app"], NULL, &err) && err);
            Check(!KGResolveLiveProcessExtensionIdentifier([base stringByAppendingPathComponent:@"nohost/KAGURA.app"], NULL, NULL));
            Check(!KGResolveLiveProcessExtensionIdentifier([base stringByAppendingPathComponent:@"missing/KAGURA.app"], NULL, NULL));
            Check(!KGResolveLiveProcessExtensionIdentifier(nil, NULL, NULL));
            Check([KGHostAppBundlePathFromExecutable(@"/p/alt/KAGURA.app/KAGURA") isEqual:@"/p/alt/KAGURA.app"]);
            Check(!KGHostAppBundlePathFromExecutable(@"/p/KAGURA.app/PlugIns/LiveProcess.appex/LiveProcess"));
            Check(!KGHostAppBundlePathFromExecutable(@""));
            [NSFileManager.defaultManager removeItemAtPath:base error:NULL];
        }
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *root = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        [fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:NULL];
        NSString *link = [root stringByAppendingPathComponent:@".bridge"];
        Check(KGRefreshHostLink(link, @"/old/app/bridge", NULL));
        Check(KGRefreshHostLink(link, @"/old/app/bridge", NULL));
        Check(KGRefreshHostLink(link, @"/new/app/bridge", NULL));
        Check([[fm destinationOfSymbolicLinkAtPath:link error:NULL] isEqual:@"/new/app/bridge"]);
        [fm removeItemAtPath:link error:NULL];
        [@"original library" writeToFile:link atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        Check(!KGRefreshHostLink(link, @"/new/app/bridge", NULL));
        Check([[NSString stringWithContentsOfFile:link encoding:NSUTF8StringEncoding error:NULL] isEqual:@"original library"]);
        [fm removeItemAtPath:root error:NULL];
        puts("PASS: host paths, preferences and home policies (26 assertions)");
    }
    return 0;
}
