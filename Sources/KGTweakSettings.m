#import "KGTweakSettings.h"
#import "KGIPAInstaller.h"

NSString *const KGTweakSettingsBundleIdentifier = @"com.creaturecoding.tweaksettings";

static NSString *KGTSHostBundle(void) {
    // This runs before a guest can replace NSBundle.mainBundle.
    return NSBundle.mainBundle.bundlePath;
}

static NSString *KGTSPayloadSignature(NSString *path) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *root = [fm attributesOfItemAtPath:path error:nil];
    if (!root) return nil;
    unsigned long long files = 0, total = 0, newest = 0;
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:path];
    for (NSString *relative in enumerator) {
        NSDictionary *attributes = [fm attributesOfItemAtPath:
            [path stringByAppendingPathComponent:relative] error:nil];
        if (!attributes) continue;
        files++;
        total += [attributes[NSFileSize] unsignedLongLongValue];
        newest = MAX(newest, (unsigned long long)[attributes[NSFileModificationDate] timeIntervalSince1970]);
    }
    return [NSString stringWithFormat:@"%@|%llu|%llu|%llu", path, files, total, newest];
}

static void KGTSCopyDirectory(NSString *source, NSString *destination) {
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm removeItemAtPath:destination error:nil];
    NSError *error = nil;
    if (![fm copyItemAtPath:source toPath:destination error:&error])
        NSLog(@"[tweaksettings] copy failed %@ -> %@: %@", source, destination, error.localizedDescription);
}

static void KGTSSyncBundles(NSString *appPath, NSString *bindfs) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *destinationRoot = [appPath stringByAppendingPathComponent:@"PreferenceBundles"];
    [fm createDirectoryAtPath:destinationRoot withIntermediateDirectories:YES attributes:nil error:nil];

    NSMutableSet<NSString *> *wanted = [NSMutableSet set];
    NSArray<NSString *> *roots = @[
        [bindfs stringByAppendingPathComponent:@"var/jb/Library/PreferenceBundles"],
        [bindfs stringByAppendingPathComponent:@"Library/PreferenceBundles"],
    ];
    for (NSString *root in roots) {
        for (NSString *entry in [fm contentsOfDirectoryAtPath:root error:nil]) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"bundle"]) continue;
            NSString *source = [root stringByAppendingPathComponent:entry];
            NSString *destination = [destinationRoot stringByAppendingPathComponent:entry];
            [wanted addObject:entry];

            NSDictionary *sourceAttrs = [fm attributesOfItemAtPath:source error:nil];
            NSDictionary *destinationAttrs = [fm attributesOfItemAtPath:destination error:nil];
            BOOL current = sourceAttrs && destinationAttrs &&
                [sourceAttrs[NSFileSize] isEqualToNumber:destinationAttrs[NSFileSize]] &&
                [sourceAttrs[NSFileModificationDate] compare:destinationAttrs[NSFileModificationDate]] != NSOrderedDescending;
            if (!current) KGTSCopyDirectory(source, destination);

            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [destination stringByAppendingPathComponent:@"Info.plist"]];
            NSString *executable = info[@"CFBundleExecutable"];
            if (![executable isKindOfClass:NSString.class] || !executable.length) continue;
            NSString *binary = [destination stringByAppendingPathComponent:executable];
            if (![fm fileExistsAtPath:binary]) continue;
            NSError *error = nil;
            if (![KGIPAInstaller prepareTweakAtPath:binary error:&error])
                NSLog(@"[tweaksettings] signing failed for %@: %@", binary, error.localizedDescription);
        }
    }

    // Remove staged copies of packages that are no longer installed.
    for (NSString *entry in [fm contentsOfDirectoryAtPath:destinationRoot error:nil]) {
        if (![entry.pathExtension.lowercaseString isEqualToString:@"bundle"]) continue;
        if ([wanted containsObject:entry]) continue;
        [fm removeItemAtPath:[destinationRoot stringByAppendingPathComponent:entry] error:nil];
    }
}

void KGTweakSettingsStage(void) {
    NSString *hostBundle = KGTSHostBundle();
    NSString *source = [hostBundle stringByAppendingPathComponent:@"TweakSettingsPayload"];
    NSString *guestSource = [hostBundle stringByAppendingPathComponent:@"TweakSettingsGuestPayload"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:[source stringByAppendingPathComponent:@"TweakSettings"]] ||
        ![fm fileExistsAtPath:[guestSource stringByAppendingPathComponent:@"TweakSettings"]]) {
        NSLog(@"[tweaksettings] payload missing at %@ / %@", source, guestSource);
        return;
    }

    NSString *documents = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    NSString *bindfs = [documents stringByAppendingPathComponent:@"bindfs"];
    NSString *applications = [documents stringByAppendingPathComponent:@"Applications"];
    [fm removeItemAtPath:[bindfs stringByAppendingPathComponent:@"var/jb/Applications/TweakSettings.app"] error:nil];
    [fm removeItemAtPath:[bindfs stringByAppendingPathComponent:@"var/jb/Applications/TweakSettingsGuest.app"] error:nil];

    // SpringBoard's icon model rejects the TweakSettings app's own executable
    // metadata on iOS 27. Use the known-good Settings guest bundle as the icon
    // carrier, while the actual TweakSettings guest lives outside the catalog.
    NSString *stubPath = [applications stringByAppendingPathComponent:@"TweakSettings.app"];
    NSString *stubSource = [hostBundle stringByAppendingPathComponent:@"KAGURASettings.app"];
    if ([fm fileExistsAtPath:[stubSource stringByAppendingPathComponent:@"KAGURASettings"]]) {
        KGTSCopyDirectory(stubSource, stubPath);
        NSMutableDictionary *info = [[NSDictionary dictionaryWithContentsOfFile:
            [stubPath stringByAppendingPathComponent:@"Info.plist"]] mutableCopy];
        info[@"CFBundleIdentifier"] = KGTweakSettingsBundleIdentifier;
        info[@"CFBundleDisplayName"] = @"Tweak Settings";
        info[@"CFBundleName"] = @"TweakSettings";
        info[@"CFBundleExecutable"] = @"KAGURASettings";
        [info writeToFile:[stubPath stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
        NSDictionary *sourceInfo = [NSDictionary dictionaryWithContentsOfFile:
            [source stringByAppendingPathComponent:@"Info.plist"]];
        if (sourceInfo[@"CFBundleIcons"]) info[@"CFBundleIcons"] = sourceInfo[@"CFBundleIcons"];
        if (sourceInfo[@"CFBundleIcons~ipad"]) info[@"CFBundleIcons~ipad"] = sourceInfo[@"CFBundleIcons~ipad"];
        [info writeToFile:[stubPath stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
        // copyItemAtPath does not overwrite: the stub already carries KAGURASettings'
        // assets from the copy above, so remove each destination first or the
        // TweakSettings artwork never lands and the icon stays the host app's.
        [fm removeItemAtPath:[stubPath stringByAppendingPathComponent:@"Assets.car"] error:nil];
        [fm copyItemAtPath:[source stringByAppendingPathComponent:@"Assets.car"]
                     toPath:[stubPath stringByAppendingPathComponent:@"Assets.car"] error:nil];
        for (NSString *icon in @[@"AppIcon60x60@3x.png", @"AppIcon60x60@2x.png",
                                 @"AppIcon76x76@2x~ipad.png", @"AppIcon29x29@3x.png",
                                 @"AppIcon40x40@3x.png"]) {
            NSString *from = [source stringByAppendingPathComponent:icon];
            if (![fm fileExistsAtPath:from]) continue;
            NSString *to = [stubPath stringByAppendingPathComponent:icon];
            [fm removeItemAtPath:to error:nil];
            [fm copyItemAtPath:from toPath:to error:nil];
        }
        // Remove carrier icons the payload does not provide (e.g. a stale @3x
        // cog from KAGURASettings) or the icon seam keeps serving host artwork.
        NSMutableSet *payloadIcons = [NSMutableSet set];
        for (NSString *obj in [fm contentsOfDirectoryAtPath:source error:nil])
            if ([obj hasPrefix:@"AppIcon"]) [payloadIcons addObject:obj];
        for (NSString *entry in [fm contentsOfDirectoryAtPath:stubPath error:nil]) {
            if (![entry hasPrefix:@"AppIcon"] || ![entry.pathExtension.lowercaseString isEqualToString:@"png"]) continue;
            if ([payloadIcons containsObject:entry]) continue;
            [fm removeItemAtPath:[stubPath stringByAppendingPathComponent:entry] error:nil];
            NSLog(@"[tweaksettings] removed stale carrier icon %@", entry);
        }
    }

    NSString *guestPath = [applications stringByAppendingPathComponent:@"TweakSettingsGuest.app"];
    NSString *stampPath = [applications stringByAppendingPathComponent:@".TweakSettingsGuest.payload-stamp"];
    NSString *signature = KGTSPayloadSignature(guestSource);
    NSString *oldSignature = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    BOOL ready = [fm fileExistsAtPath:[guestPath stringByAppendingPathComponent:@"TweakSettings"]];
    if (!ready || ![signature isEqualToString:oldSignature]) {
        KGTSCopyDirectory(guestSource, guestPath);
        [signature writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSLog(@"[tweaksettings] staged guest %@", guestPath);
    }
    KGTSSyncBundles(guestPath, bindfs);
}

void KGTweakSettingsPlaceOnHome(NSString *statePath) {
    if (!statePath.length) return;
    NSMutableDictionary *state = [[NSDictionary dictionaryWithContentsOfFile:statePath] mutableCopy];
    if (!state) return;

    NSArray *lists = state[@"iconLists"];
    NSMutableArray *newLists = [NSMutableArray array];
    BOOL placed = NO;
    for (id list in lists) {
        if (![list isKindOfClass:NSArray.class]) continue;
        NSMutableArray *kept = [NSMutableArray array];
        for (id item in list) {
            if ([item isKindOfClass:NSString.class] &&
                [item isEqualToString:KGTweakSettingsBundleIdentifier]) continue;
            if ([item isKindOfClass:NSDictionary.class] &&
                [item[@"displayIdentifier"] isEqualToString:KGTweakSettingsBundleIdentifier]) continue;
            [kept addObject:item];
        }
        if (!placed) {
            id entry = [kept.firstObject isKindOfClass:NSDictionary.class]
                ? @{@"iconType": @"app", @"displayIdentifier": KGTweakSettingsBundleIdentifier}
                : KGTweakSettingsBundleIdentifier;
            [kept insertObject:entry atIndex:0];
            placed = YES;
        }
        [newLists addObject:kept];
    }
    if (!placed) {
        [newLists addObject:@[KGTweakSettingsBundleIdentifier]];
    }
    state[@"iconLists"] = newLists;
    [state writeToFile:statePath atomically:YES];
    NSLog(@"[tweaksettings] placed on the first home page in %@", statePath);
}
