#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>

static void KGTSLog(const char *format, ...) {
    va_list args; va_start(args, format);
    char line[1024];
    int n = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (n < 0) return;
    const char *tmp = getenv("TMPDIR"); if (!tmp) return;
    char path[512]; snprintf(path, sizeof(path), "%s/kagura-tweaksettings.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, line, (size_t)n); write(fd, "\n", 1); close(fd);
}

#import "../../Sources/Tweaks/KGTweakSettings.h"
#import "KGIPAInstaller.h"
#import "KGInstalledTweaks.h"
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import "LCMachOUtils.h"

static NSString *const KGTSSettingsBundleIdentifier = @"com.creaturecoding.tweaksettings";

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

#pragma mark - dpkg metadata

// A dpkg field can wrap onto continuation lines starting with a space; joining
// with a single space keeps the comma/pipe name separators intact.
static NSArray<NSString *> *KGTParseDependsNames(NSString *value) {
    NSMutableArray *names = [NSMutableArray array];
    for (NSString *piece in [value componentsSeparatedByString:@","]) {
        for (NSString *alternative in [piece componentsSeparatedByString:@"|"]) {
            NSString *name = [alternative stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceCharacterSet];
            NSRange parenthesis = [name rangeOfString:@"("];
            if (parenthesis.location != NSNotFound && parenthesis.location > 0) {
                name = [[name substringToIndex:parenthesis.location]
                    stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            }
            if (name.length && [name rangeOfCharacterFromSet:
                    NSCharacterSet.whitespaceCharacterSet].location == NSNotFound)
                [names addObject:name];
        }
    }
    return names.copy;
}

NSDictionary<NSString *, NSArray<NSString *> *> *KGTweakSettingsParseStatus(NSString *statusPath) {
    NSString *status = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil];
    if (!status.length) return @{};
    NSMutableDictionary<NSString *, NSArray<NSString *> *> *result = [NSMutableDictionary dictionary];
    NSString *packageName = nil;
    NSMutableString *depends = nil;
    for (NSString *line in [status componentsSeparatedByString:@"\n"]) {
        if (!line.length) {
            if (packageName.length) result[packageName] =
                depends ? KGTParseDependsNames(depends) : @[];
            packageName = nil;
            depends = nil;
            continue;
        }
        if ([line hasPrefix:@" "] || [line hasPrefix:@"\t"]) {
            // Wrapped continuation of the previous field (long Depends lines).
            if (depends.length) {
                [depends appendFormat:@" %@", [line stringByTrimmingCharactersInSet:
                    NSCharacterSet.whitespaceCharacterSet]];
            }
            continue;
        }
        NSRange separator = [line rangeOfString:@": "];
        if (separator.location == NSNotFound) continue;
        NSString *key = [line substringToIndex:separator.location];
        NSString *value = [line substringFromIndex:NSMaxRange(separator)];
        if ([key isEqualToString:@"Package"]) packageName = value;
        else if ([key isEqualToString:@"Depends"]) depends = value.mutableCopy;
    }
    if (packageName.length) result[packageName] = depends ? KGTParseDependsNames(depends) : @[];
    return result;
}

static NSString *KGTNormalizedListEntry(NSString *entry) {
    NSString *normalized = [entry stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([normalized hasPrefix:@"./"]) normalized = [normalized substringFromIndex:2];
    if ([normalized hasPrefix:@"/"]) normalized = [normalized substringFromIndex:1];
    if ([normalized hasPrefix:@"var/jb/"]) normalized = [normalized substringFromIndex:@"var/jb/".length];
    return normalized;
}

static NSArray<NSString *> *KGTInfoEntries(NSString *infoDirectory, NSString *package) {
    NSString *list = [NSString stringWithContentsOfFile:
        [infoDirectory stringByAppendingPathComponent:
            [NSString stringWithFormat:@"%@.list", package]]
        encoding:NSUTF8StringEncoding error:nil];
    if (!list.length) return @[];
    NSMutableArray *entries = [NSMutableArray array];
    for (NSString *line in [list componentsSeparatedByString:@"\n"]) {
        NSString *entry = KGTNormalizedListEntry(line);
        if (entry.length) [entries addObject:entry];
    }
    return entries.copy;
}

NSArray<NSString *> *KGTweakSettingsBundleOwnerPackages(NSString *infoDirectory, NSString *bundleName) {
    if (!infoDirectory.length || !bundleName.length) return @[];
    NSString *owned = [NSString stringWithFormat:@"Library/PreferenceBundles/%@.bundle", bundleName];
    NSMutableArray *owners = [NSMutableArray array];
    for (NSString *entry in [NSFileManager.defaultManager contentsOfDirectoryAtPath:infoDirectory error:nil]) {
        if (![entry.pathExtension isEqualToString:@"list"]) continue;
        NSString *content = [NSString stringWithContentsOfFile:
            [infoDirectory stringByAppendingPathComponent:entry]
            encoding:NSUTF8StringEncoding error:nil];
        if (!content.length) continue;
        for (NSString *line in [content componentsSeparatedByString:@"\n"]) {
            if ([KGTNormalizedListEntry(line) isEqualToString:owned]) {
                [owners addObject:[entry stringByDeletingPathExtension]];
                break;
            }
        }
    }
    return owners.copy;
}

NSArray<NSString *> *KGTweakSettingsPackageClosure(
    NSDictionary<NSString *, NSArray<NSString *> *> *status, NSString *ownerPackage) {
    NSMutableArray *order = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray *pending = ownerPackage.length ? [NSMutableArray arrayWithObject:ownerPackage] : [NSMutableArray array];
    while (pending.count) {
        NSString *package = pending.firstObject;
        [pending removeObjectsInArray:@[package]];
        if (!package.length || [seen containsObject:package]) continue;
        [seen addObject:package];
        [order addObject:package];
        for (NSString *dependency in status[package] ?: @[]) {
            if (![seen containsObject:dependency]) [pending addObject:dependency];
        }
    }
    return order.copy;
}

NSArray<NSString *> *KGTweakSettingsPackageBootstrapDylibs(NSString *infoDirectory, NSString *package) {
    NSMutableArray *dylibs = [NSMutableArray array];
    for (NSString *entry in KGTInfoEntries(infoDirectory, package)) {
        if ([entry hasPrefix:@"usr/lib/"] && [entry.pathExtension isEqualToString:@"dylib"])
            [dylibs addObject:entry];
    }
    return dylibs.copy;
}

NSArray<NSString *> *KGTweakSettingsSupportLibraries(NSString *dpkgDirectory,
    NSArray<NSString *> *bundleNames) {
    if (!dpkgDirectory.length || !bundleNames.count) return @[];
    NSString *infoDirectory = [dpkgDirectory stringByAppendingPathComponent:@"info"];
    NSDictionary *status = KGTweakSettingsParseStatus(
        [dpkgDirectory stringByAppendingPathComponent:@"status"]);
    if (!status.count) return @[];
    NSMutableArray *libraries = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    for (NSString *bundleName in bundleNames) {
        for (NSString *owner in KGTweakSettingsBundleOwnerPackages(infoDirectory, bundleName)) {
            for (NSString *package in KGTweakSettingsPackageClosure(status, owner)) {
                for (NSString *library in KGTweakSettingsPackageBootstrapDylibs(infoDirectory, package)) {
                    if ([seen containsObject:library]) continue;
                    [seen addObject:library];
                    [libraries addObject:library];
                }
            }
        }
    }
    return libraries.copy;
}

#pragma mark - guest app content

// Copy a package-tree file into the guest app, following symlinks so nothing in
// the guest tree points back into the app-data bindfs (whose executables the
// guest sandbox may not mmap()).
static BOOL KGTSStageFileCopy(NSString *source, NSString *destination) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *real = source.stringByResolvingSymlinksInPath;
    NSDictionary *sourceAttrs = [fm attributesOfItemAtPath:real error:nil];
    NSDictionary *destinationAttrs = [fm attributesOfItemAtPath:destination error:nil];
    if (sourceAttrs && destinationAttrs &&
        [sourceAttrs[NSFileSize] isEqualToNumber:destinationAttrs[NSFileSize]] &&
        [sourceAttrs[NSFileModificationDate] compare:destinationAttrs[NSFileModificationDate]] != NSOrderedDescending)
        return NO;
    [fm removeItemAtPath:destination error:nil];
    NSError *error = nil;
    if (![fm copyItemAtPath:real toPath:destination error:&error]) {
        NSLog(@"[tweaksettings] support copy failed %@ -> %@: %@", real, destination, error.localizedDescription);
        return NO;
    }
    return YES;
}

static BOOL KGTSIsSystemProvided(NSString *path) {
    return _dyld_shared_cache_contains_path(path.fileSystemRepresentation);
}

// File a rewritten @loader_path/ dependency refers to. Sibling names keep the
// package file's basename while that fits the load command, otherwise the
// extension is dropped (the libprefs convention), so both spellings resolve.
static NSString *KGTSiblingSource(NSString *bootstrap, NSString *wantedName) {
    NSArray *candidates = @[
        [bootstrap stringByAppendingPathComponent:
            [@"usr/lib" stringByAppendingPathComponent:wantedName]],
        [bootstrap stringByAppendingPathComponent:
            [@"usr/lib" stringByAppendingPathComponent:
                [wantedName stringByAppendingPathExtension:@"dylib"] ?: wantedName]],
    ];
    if ([wantedName isEqualToString:@".KGCydiaSubstrate"])
        candidates = [candidates arrayByAddingObject:
            [bootstrap stringByAppendingPathComponent:@"usr/lib/.KGCydiaSubstrate"]];
    for (NSString *candidate in candidates) {
        BOOL directory = NO;
        if ([NSFileManager.defaultManager fileExistsAtPath:candidate.stringByResolvingSymlinksInPath
                                                 isDirectory:&directory] && !directory)
            return candidate;
    }
    return nil;
}

static BOOL KGTPrepareGuestBinaryRec(NSString *binary, NSString *bootstrap, NSString *root,
    NSString *sourceDirectory, NSMutableSet<NSString *> *visited, NSError **error);

// Stage the sibling adapter files a binary's rewritten dependencies ask for.
// Always freshness-checked, so a partially staged app completes on the next run.
// A copied sibling must also be thinned and signed: an unsigned dylib cannot be
// dlopen()ed inside the guest, and a preference bundle whose dependency is only
// copied fails to load even though the bundle's own binary is signed.
static void KGTSStageSiblingFilesWithVisited(NSString *binary, NSString *bootstrap,
    NSString *root, NSMutableSet<NSString *> *visited) {
    NSString *directory = binary.stringByDeletingLastPathComponent;
    for (NSString *name in KGMachOLoadInfo(binary)[@"dylibs"]) {
        if (![name hasPrefix:@"@loader_path/"] || [name isEqualToString:@"@loader_path"]) continue;
        NSString *wantedName = [name substringFromIndex:@"@loader_path/".length];
        if (!wantedName.length || [wantedName containsString:@"/"]) continue;
        NSString *source = KGTSiblingSource(bootstrap, wantedName);
        if (!source) {
            NSLog(@"[tweaksettings] no package file for rewritten dependency %@ in %@",
                name, binary.lastPathComponent);
            continue;
        }
        NSString *staged = [directory stringByAppendingPathComponent:wantedName];
        KGTSStageFileCopy(source, staged);
        NSError *error = nil;
        if (!KGTPrepareGuestBinaryRec(staged, bootstrap, root, directory, visited, &error))
            NSLog(@"[tweaksettings] preparing sibling %@ failed: %@", wantedName,
                error.localizedDescription ?: @"unknown");
    }
}

static void KGTSStageSiblingFiles(NSString *binary, NSString *bootstrap, NSString *root) {
    NSMutableSet<NSString *> *visited = [NSMutableSet setWithObject:
        binary.stringByResolvingSymlinksInPath];
    KGTSStageSiblingFilesWithVisited(binary, bootstrap, root, visited);
}

// Make a copied preference-bundle or support binary loadable inside a guest app
// bundle: dependencies that resolve into the package tree are rewritten to
// files staged next to the binary, and the binary is thinned and signed. Safe
// to run again on an already prepared binary.
static BOOL KGTPrepareGuestBinaryRec(NSString *binary, NSString *bootstrap, NSString *root,
    NSString *sourceDirectory, NSMutableSet<NSString *> *visited, NSError **error) {
    NSString *key = binary.stringByResolvingSymlinksInPath;
    if ([visited containsObject:key]) return YES;
    [visited addObject:key];
    // Thinning first makes the load commands readable to KGMachOLoadInfo: the
    // installed copies are often fat, and the dependency rewrite needs the thin
    // arm64 slice. The final prepare below re-signs after the rewrite.
    if (![KGIPAInstaller prepareTweakAtPath:binary error:error]) return NO;
    NSDictionary *info = KGMachOLoadInfo(binary);
    NSMutableDictionary *replacements = [NSMutableDictionary dictionary];
    for (NSString *name in info[@"dylibs"]) {
        NSString *source = KGResolveBootstrapLibrary(name, info[@"rpaths"], sourceDirectory,
            bootstrap, root, ^BOOL(NSString *path) { return KGTSIsSystemProvided(path); });
        KGTSLog("[tsdep] %s -> %s rpaths=%s", name.UTF8String, source ? source.UTF8String : "-",
             [[info[@"rpaths"] componentsJoinedByString:@","] UTF8String]);
        if (!source) continue;
        NSString *basename = source.lastPathComponent;
        NSString *shortName = [basename.pathExtension.lowercaseString isEqualToString:@"dylib"]
            ? basename.stringByDeletingPathExtension : basename;
        NSString *replacement = [@"@loader_path/" stringByAppendingString:basename];
        NSString *stagedName = basename;
        if (strlen(replacement.UTF8String) + 1 > [name length] + 1) {
            replacement = [@"@loader_path/" stringByAppendingString:shortName];
            stagedName = shortName;
        }
        if (strlen(replacement.UTF8String) + 1 > [name length] + 1) {
            // The original load-command has a small fixed string. Use a short
            // deterministic alias and stage the library under that name.
            uint32_t hash = 2166136261u;
            for (NSUInteger i = 0; i < basename.length; i++)
                hash = (hash ^ (uint8_t)[basename characterAtIndex:i]) * 16777619u;
            char alias[16];
            snprintf(alias, sizeof(alias), "lc%06x", hash & 0xffffffu);
            replacement = [@"@loader_path/" stringByAppendingString:@(alias)];
            stagedName = @(alias);
        }
        if (strlen(replacement.UTF8String) + 1 > [name length] + 1) {
            NSLog(@"[tweaksettings] dependency %@ of %@ does not fit a guest path", name,
                binary.lastPathComponent);
            continue;
        }
        replacements[name] = replacement;
        if (![stagedName isEqualToString:basename]) {
            KGTSStageFileCopy(source,
                [binary.stringByDeletingLastPathComponent stringByAppendingPathComponent:stagedName]);
        }
    }
    if (replacements.count &&
        ![KGIPAInstaller rewriteTweakDependenciesAtPath:binary replacements:replacements error:error])
        return NO;
    if (![KGIPAInstaller prepareTweakAtPath:binary error:error]) return NO;
    KGTSStageSiblingFilesWithVisited(binary, bootstrap, root, visited);
    return YES;
}

static BOOL KGTPrepareGuestBinary(NSString *binary, NSString *bootstrap, NSString *root,
    NSString *sourceDirectory, NSError **error) {
    NSMutableSet<NSString *> *visited = [NSMutableSet set];
    return KGTPrepareGuestBinaryRec(binary, bootstrap, root, sourceDirectory, visited, error);
}

// Mirror the installed preference bundles and the runtime libraries dpkg gives
// as their dependencies into a staged settings guest app. The guest sandbox
// rejects mmap() of package files in the app-data bindfs tree, but permits code
// inside its own app bundle; the guest runtime's class hook resolves ObjC
// classes from the staged Support directory, so base libraries such as
// SnowBoardBase load only when a bundle actually needs them.
static void KGTSSyncGuestContent(NSString *appPath, NSString *bindfsRoot) {
    if (!appPath.length || !bindfsRoot.length) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *bootstrap = [bindfsRoot stringByAppendingPathComponent:@"var/jb"];
    NSMutableArray<NSString *> *bundleNames = [NSMutableArray array];
    NSString *destinationRoot = [appPath stringByAppendingPathComponent:@"PreferenceBundles"];
    [fm createDirectoryAtPath:destinationRoot withIntermediateDirectories:YES attributes:nil error:nil];

    NSMutableArray<NSString *> *roots = [NSMutableArray array];
    for (NSString *relative in @[@"Library/PreferenceBundles", @"var/jb/Library/PreferenceBundles"]) {
        NSString *root = [bindfsRoot stringByAppendingPathComponent:relative];
        if ([fm fileExistsAtPath:root]) [roots addObject:root];
    }
    for (NSString *sourceRoot in roots) {
        for (NSString *entry in [fm contentsOfDirectoryAtPath:sourceRoot error:nil]) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"bundle"]) continue;
            NSString *source = [sourceRoot stringByAppendingPathComponent:entry];
            NSString *destination = [destinationRoot stringByAppendingPathComponent:entry];
            [bundleNames addObject:entry.stringByDeletingPathExtension];

            NSDictionary *sourceAttrs = [fm attributesOfItemAtPath:source error:nil];
            NSDictionary *destinationAttrs = [fm attributesOfItemAtPath:destination error:nil];
            BOOL current = sourceAttrs && destinationAttrs &&
                [sourceAttrs[NSFileSize] isEqualToNumber:destinationAttrs[NSFileSize]] &&
                [sourceAttrs[NSFileModificationDate] compare:destinationAttrs[NSFileModificationDate]] != NSOrderedDescending;
            KGTSLog("[tsync] bundle=%s current=%d", entry.UTF8String, (int)current);
            if (!current) KGTSCopyDirectory(source, destination);

            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [destination stringByAppendingPathComponent:@"Info.plist"]];
            NSString *executable = info[@"CFBundleExecutable"];
            NSString *binary = [destination stringByAppendingPathComponent:executable];
            if (![executable isKindOfClass:NSString.class] || !executable.length ||
                ![fm fileExistsAtPath:binary])
                continue;
            NSError *error = nil;
            if (current) {
                // The copy is unchanged, but a previous run may have stopped
                // before its dependencies were rewritten/staged. Preparation is
                // idempotent, so run it again (a dependency can be added by a
                // package installed after the bundle was first staged).
                if (!KGTPrepareGuestBinary(binary, bootstrap, bindfsRoot, destination, &error))
                    NSLog(@"[tweaksettings] preparing %@ failed: %@", binary,
                        error.localizedDescription ?: @"unknown");
                continue;
            }
            if (!KGTPrepareGuestBinary(binary, bootstrap, bindfsRoot, destination, &error))
                NSLog(@"[tweaksettings] preparing %@ failed: %@", binary,
                    error.localizedDescription ?: @"unknown");
        }
    }

    // PreferenceBundles is fully managed: remove staged copies of packages that
    // are no longer installed.
    for (NSString *entry in [fm contentsOfDirectoryAtPath:destinationRoot error:nil]) {
        if ([bundleNames containsObject:entry.stringByDeletingPathExtension]) continue;
        [fm removeItemAtPath:[destinationRoot stringByAppendingPathComponent:entry] error:nil];
    }

    // Runtime libraries (dpkg Depends closure of each bundle's owner package).
    // The guest runtime resolves classes from <app>/Support lazily, so these are
    // loaded only when a preference bundle references them.
    NSString *supportRoot = [appPath stringByAppendingPathComponent:@"Support"];
    [fm createDirectoryAtPath:supportRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSMutableSet<NSString *> *stagedNames = [NSMutableSet set];
    NSArray *libraries = KGTweakSettingsSupportLibraries(
        [bootstrap stringByAppendingPathComponent:@"var/lib/dpkg"], bundleNames);
    for (NSString *library in libraries) {
        NSString *source = [bootstrap stringByAppendingPathComponent:library];
        NSString *destination = [supportRoot stringByAppendingPathComponent:source.lastPathComponent];
        // Re-signing an unchanged file would churn the payload signature, so
        // full preparation runs only when the copy is actually fresh.
        BOOL copied = KGTSStageFileCopy(source, destination);
        if (![fm fileExistsAtPath:destination]) continue;
        [stagedNames addObject:source.lastPathComponent];
        if (!copied) {
            KGTSStageSiblingFiles(destination, bootstrap, bindfsRoot);
        } else {
            NSError *error = nil;
            if (!KGTPrepareGuestBinary(destination, bootstrap, bindfsRoot, supportRoot, &error))
                NSLog(@"[tweaksettings] preparing support %@ failed: %@", source.lastPathComponent,
                    error.localizedDescription ?: @"unknown");
        }
        // Siblings staged next to the support library itself count as managed too.
        for (NSString *name in KGMachOLoadInfo(destination)[@"dylibs"]) {
            if (![name hasPrefix:@"@loader_path/"] || [name isEqualToString:@"@loader_path"]) continue;
            NSString *wantedName = [name substringFromIndex:@"@loader_path/".length];
            if (wantedName.length && ![wantedName containsString:@"/"])
                [stagedNames addObject:wantedName];
        }
    }
    for (NSString *entry in [fm contentsOfDirectoryAtPath:supportRoot error:nil]) {
        if ([stagedNames containsObject:entry]) continue;
        [fm removeItemAtPath:[supportRoot stringByAppendingPathComponent:entry] error:nil];
    }
}

void KGTweakSettingsSyncGuestContent(NSString *appPath, NSString *bindfsRoot) {
    @try {
        KGTSSyncGuestContent(appPath, bindfsRoot);
    } @catch (NSException *exception) {
        NSLog(@"[tweaksettings] guest content sync failed: %@", exception.reason ?: @"unknown");
    }
}

void KGTweakSettingsStage(void) {
    KGTSLog("[tweaksettings-ext] stage request");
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
        info[@"CFBundleIdentifier"] = KGTSSettingsBundleIdentifier;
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
        // The shipped payload is MH_EXECUTE; the guest runs inside LiveProcess,
        // which can only dlopen a dylib. Convert the staged copy (never the
        // bundled resource) and re-sign it before it is published.
        NSString *guestExecutable = [guestPath stringByAppendingPathComponent:@"TweakSettings"];
        struct mach_header_64 header = {0};
        NSData *head = [NSData dataWithContentsOfFile:guestExecutable options:NSDataReadingMappedIfSafe error:nil];
        if (head.length >= sizeof(header)) [head getBytes:&header length:sizeof(header)];
        if (header.magic == MH_MAGIC_64 && header.filetype == MH_EXECUTE) {
            NSString *patchError = LCParseMachO(guestExecutable.fileSystemRepresentation, false,
                ^(const char *path, struct mach_header_64 *mh, int fd, void *filePtr) {
                    LCPatchExecSlice(path, mh, false);
                });
            if (patchError) {
                NSLog(@"[tweaksettings] exec conversion failed: %@", patchError);
            } else {
                NSError *signError = nil;
                if (![KGIPAInstaller prepareTweakAtPath:guestExecutable error:&signError])
                    NSLog(@"[tweaksettings] guest signing failed: %@", signError.localizedDescription);
            }
        }
        [signature writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSLog(@"[tweaksettings] staged guest %@", guestPath);
    }
    KGTweakSettingsSyncGuestContent(guestPath, bindfs);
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
                [item isEqualToString:KGTSSettingsBundleIdentifier]) continue;
            if ([item isKindOfClass:NSDictionary.class] &&
                [item[@"displayIdentifier"] isEqualToString:KGTSSettingsBundleIdentifier]) continue;
            [kept addObject:item];
        }
        if (!placed) {
            id entry = [kept.firstObject isKindOfClass:NSDictionary.class]
                ? @{@"iconType": @"app", @"displayIdentifier": KGTSSettingsBundleIdentifier}
                : KGTSSettingsBundleIdentifier;
            [kept insertObject:entry atIndex:0];
            placed = YES;
        }
        [newLists addObject:kept];
    }
    if (!placed) {
        [newLists addObject:@[KGTSSettingsBundleIdentifier]];
    }
    state[@"iconLists"] = newLists;
    [state writeToFile:statePath atomically:YES];
    NSLog(@"[tweaksettings] placed on the first home page in %@", statePath);
}
