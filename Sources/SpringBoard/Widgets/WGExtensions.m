// Finding the widget extensions of the installed apps.
//
// Escapist's kernel lists the apps; each app's PlugIns folder is looked through for
// NSExtensionPointIdentifier = com.apple.widgetkit-extension. The list is saved
// (extensions.plist), so SpringBoardHome's questions while it builds the home screen ("is this
// widget valid?") are answered at once; it is refreshed in the background a little after launch
// and whenever the gallery opens.

#import "WGSpringBoard.h"

static NSDictionary<NSString *, WGExtension *> *gAll;
static NSDictionary<NSString *, WGExtension *> *gByScheme;

static NSString *WGListPath(void) {
    return WGWorkPath(@"extensions.plist");
}

static void WGSetAll(NSDictionary<NSString *, WGExtension *> *all) {
    gAll = [all copy];
    NSMutableDictionary *schemes = [NSMutableDictionary dictionary];
    for (WGExtension *e in all.allValues) {
        for (NSString *s in e.urlSchemes) schemes[s] = e;
    }
    gByScheme = schemes;
}

// Escapist's apps (the kernel's list, as SpringBoard shows them; main thread): plain values only.
static NSArray<NSDictionary *> *WGInstalledApps(void) {
    NSMutableArray *apps = [NSMutableArray array];
    for (SBApplication *a in SBApplicationController.sharedInstance.allApplications) {
        if (!a.bundleIdentifier.length || !a.path.length) continue;
        NSMutableDictionary *app = [@{ @"path" : a.path, @"id" : a.bundleIdentifier, @"name" : a.displayName ?: a.bundleIdentifier } mutableCopy];
        if (a.dataPath.length) app[@"data"] = a.dataPath;
        [apps addObject:app];
    }
    return apps;
}

// The widget extensions in the apps' bundles (any thread).
static NSDictionary<NSString *, WGExtension *> *WGScanApps(NSArray<NSDictionary *> *apps) {
    NSMutableDictionary *found = [NSMutableDictionary dictionary];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSDictionary *app in apps) {
        NSString *plugins = [app[@"path"] stringByAppendingPathComponent:@"PlugIns"];
        NSArray *items = [fm contentsOfDirectoryAtPath:plugins error:nil];
        if (!items.count) continue;
        NSArray *schemes = nil;
        for (NSString *item in items) {
            if (![item.pathExtension isEqualToString:@"appex"]) continue;
            NSString *extPath = [plugins stringByAppendingPathComponent:item];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[extPath stringByAppendingPathComponent:@"Info.plist"]];
            NSDictionary *ns = [info[@"NSExtension"] isKindOfClass:[NSDictionary class]] ? info[@"NSExtension"] : nil;
            if (![ns[@"NSExtensionPointIdentifier"] isEqual:@"com.apple.widgetkit-extension"]) continue;
            if (!schemes) {
                NSMutableArray *list = [NSMutableArray array];
                NSDictionary *appInfo = [NSDictionary dictionaryWithContentsOfFile:[app[@"path"] stringByAppendingPathComponent:@"Info.plist"]];
                for (NSDictionary *type in [appInfo[@"CFBundleURLTypes"] isKindOfClass:[NSArray class]] ? appInfo[@"CFBundleURLTypes"] : @[]) {
                    if (![type isKindOfClass:[NSDictionary class]]) continue;
                    for (NSString *s in [type[@"CFBundleURLSchemes"] isKindOfClass:[NSArray class]] ? type[@"CFBundleURLSchemes"] : @[]) {
                        if ([s isKindOfClass:[NSString class]] && s.length) [list addObject:s.lowercaseString];
                    }
                }
                schemes = list;
            }
            NSString *exe = [info[@"CFBundleExecutable"] isKindOfClass:[NSString class]] ? info[@"CFBundleExecutable"] : item.stringByDeletingPathExtension;
            WGExtension *e = [WGExtension extensionWithPlist:@{
                @"extensionID" : [info[@"CFBundleIdentifier"] isKindOfClass:[NSString class]] ? info[@"CFBundleIdentifier"] : item,
                @"appID" : app[@"id"], @"appName" : app[@"name"], @"appPath" : app[@"path"], @"extensionPath" : extPath,
                @"executablePath" : [extPath stringByAppendingPathComponent:exe], @"dataPath" : app[@"data"] ?: @"", @"urlSchemes" : schemes
            }];
            if (e) found[e.extensionID] = e;
        }
    }
    return found;
}

static void WGSave(NSDictionary<NSString *, WGExtension *> *all) {
    NSMutableArray *list = [NSMutableArray array];
    for (WGExtension *e in all.allValues) [list addObject:e.plist];
    [list writeToFile:WGListPath() atomically:YES];
}

@implementation WGExtensions

+ (NSDictionary<NSString *, WGExtension *> *)all {
    if (gAll) return gAll;
    NSMutableDictionary *saved = [NSMutableDictionary dictionary];
    for (NSDictionary *d in [NSArray arrayWithContentsOfFile:WGListPath()] ?: @[]) {
        WGExtension *e = [WGExtension extensionWithPlist:d];
        if (e) saved[e.extensionID] = e;
    }
    // An update of Escapist moves its data container: a saved list with paths that are gone
    // (the hosts could not reach the extensions, build ce2f75e7f495) is made again right away.
    BOOL current = saved.count > 0;
    for (WGExtension *e in saved.allValues) {
        if (![[NSFileManager defaultManager] fileExistsAtPath:e.extensionPath]) current = NO;
    }
    if (current || ([[NSFileManager defaultManager] fileExistsAtPath:WGListPath()] && saved.count == 0)) {
        WGSetAll(saved);
    } else {
        // The first launch with the tweak: found right away.
        WGSetAll(WGScanApps(WGInstalledApps()));
        WGSave(gAll);
    }
    // And looked at again once the home screen is up.
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ [self refresh:nil]; });
    });
    return gAll;
}

+ (WGExtension *)extensionWithID:(NSString *)extensionID {
    return [extensionID isKindOfClass:[NSString class]] ? [self all][extensionID] : nil;
}

+ (void)refresh:(void (^)(void))completion {
    static NSUInteger generation;
    NSUInteger request = ++generation;
    NSArray *apps = WGInstalledApps();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSDictionary *found = WGScanApps(apps);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (request != generation) { if (completion) completion(); return; }
            BOOL changed = ![[NSSet setWithArray:found.allKeys] isEqualToSet:[NSSet setWithArray:gAll.allKeys ?: @[]]];
            // Same extensions: keep the objects (hosts are keyed by them), take new paths.
            NSMutableDictionary *merged = [NSMutableDictionary dictionary];
            for (NSString *key in found) {
                WGExtension *old = gAll[key], *now = found[key];
                if (old && [old.plist isEqualToDictionary:now.plist]) merged[key] = old;
                else {
                    merged[key] = now;
                    changed = YES;
                }
            }
            WGSetAll(merged);
            if (changed) {
                WGSave(merged);
                WGLog(@"Widget extensions: %@", [[merged.allValues valueForKey:@"appName"] componentsJoinedByString:@", "]);
            }
            if (completion) completion();
        });
    });
}

+ (WGExtension *)extensionForURL:(NSURL *)url {
    NSString *scheme = url.scheme.lowercaseString;
    if (!scheme.length) return nil;
    [self all];
    return gByScheme[scheme];
}

@end
