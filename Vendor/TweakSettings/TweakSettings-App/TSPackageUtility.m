//
// Created by Dana Buehre on 6/20/21.
//

#import <UIKit/UIKit.h>
#import <Preferences/PSSpecifier.h>
#import <Preferences/PSListController.h>
#import <CoreSpotlight/CoreSpotlight.h>
#import <CoreServices/CoreServices.h>
#import <dlfcn.h>

#import "TSPackageUtility.h"
#import "libprefs.h"
#import "rootless.h"
#import <objc/runtime.h>
#import <objc/message.h>


#pragma mark - LIBPREFS Shim

BOOL PREFERENCE_FILTER_PASSES_ENVIRONMENT_CHECKS(NSDictionary *filter) {
    BOOL valid = YES;
    NSArray *coreFoundationVersion;

    if (filter && (coreFoundationVersion = filter[@"CoreFoundationVersion"])) {
        if (coreFoundationVersion.count > 0) valid = valid && (kCFCoreFoundationVersionNumber >= [coreFoundationVersion[0] floatValue]); // lower
        if (coreFoundationVersion.count > 1) valid = valid && (kCFCoreFoundationVersionNumber < [coreFoundationVersion[1] floatValue]); // upper
    }

    return valid;
}

static NSString *TSBindfsRoot(void) {
    const char *root = getenv("KAGURA_BINDFS_ROOT");
    if (root && root[0]) return @(root);
    const char *dpkg = getenv("KAGURA_DPKG_DIR");
    if (dpkg && dpkg[0]) {
        NSString *path = @(dpkg);
        NSRange range = [path rangeOfString:@"/var/jb/var/lib/dpkg"];
        if (range.location != NSNotFound) return [path substringToIndex:range.location];
    }
    return nil;
}

static NSString *TSStagedBundlePath(NSString *bundleName);

static void TSLoadSnowBoardSupport(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *supportDirectory = [[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"SnowBoardSupport"] copy];
        dlopen([[supportDirectory stringByAppendingPathComponent:@"TSImageGuard.dylib"] fileSystemRepresentation],
               RTLD_NOW | RTLD_GLOBAL);
        NSString *support = [supportDirectory stringByAppendingPathComponent:@"SnowboardBase.dylib"];
        void *handle = dlopen(support.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) return;
        Class cls = NSClassFromString(@"SnowBoardLocalisation");
        Method method = class_getClassMethod(cls, sel_registerName("localisedString:"));
        if (method) {
            IMP imp = imp_implementationWithBlock(^id(id self, NSString *key) {
                NSBundle *bundle = [NSBundle bundleWithPath:TSStagedBundlePath(@"SnowboardPrefs")];
                return [bundle localizedStringForKey:key value:key table:nil];
            });
            method_setImplementation(method, imp);
        }
    });
}

static NSString *TSStagedBundlePath(NSString *bundleName) {
    if (!bundleName.length) return nil;
    NSString *root = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"PreferenceBundles"];
    NSString *path = [root stringByAppendingPathComponent:[bundleName stringByAppendingString:@".bundle"]];
    return [NSFileManager.defaultManager fileExistsAtPath:path] ? path : nil;
}

static NSArray<NSString *> *TSPreferenceLoaderDirectories(void) {
    NSMutableArray *directories = [NSMutableArray array];
    NSString *root = TSBindfsRoot();
    if (root.length) {
        [directories addObject:[root stringByAppendingPathComponent:@"var/jb/Library/PreferenceLoader/Preferences"]];
        [directories addObject:[root stringByAppendingPathComponent:@"Library/PreferenceLoader/Preferences"]];
    } else {
        [directories addObject:ROOT_PATH_NS(@"/Library/PreferenceLoader/Preferences")];
    }
    return directories;
}

NSArray *SPECIFIERS_FROM_ENTRY(NSDictionary *entry, NSString *sourceBundlePath, NSString *title, PSListController *listController) {

    NSString *bundleName = entry[@"bundle"];
    if ([bundleName.lowercaseString containsString:@"snow"]) TSLoadSnowBoardSupport();
    NSString *bundlePath = entry[@"bundlePath"];
    NSDictionary *specifierPlist = @{ @"items" : @[entry] };
    BOOL isBundle = bundleName != nil;

    if (isBundle) {
        NSFileManager *fileManger = NSFileManager.defaultManager;
        NSString *staged = TSStagedBundlePath(bundleName);
        if (staged.length) bundlePath = staged;
        if (![fileManger fileExistsAtPath:bundlePath]) {
            NSString *bindfs = TSBindfsRoot();
            if (bindfs.length) {
                bundlePath = [bindfs stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"var/jb/Library/PreferenceBundles/%@.bundle", bundleName]];
                if (![fileManger fileExistsAtPath:bundlePath])
                    bundlePath = [bindfs stringByAppendingPathComponent:
                        [NSString stringWithFormat:@"Library/PreferenceBundles/%@.bundle", bundleName]];
            } else {
                bundlePath = [NSString stringWithFormat:ROOT_PATH_NS(@"/Library/PreferenceBundles/%@.bundle"), bundleName];
                if (![fileManger fileExistsAtPath:bundlePath])
                    bundlePath = [NSString stringWithFormat:ROOT_PATH_NS(@"/System/Library/PreferenceBundles/%@.bundle"), bundleName];
            }
        }
        if (![fileManger fileExistsAtPath:bundlePath]) return nil;
    }

    NSBundle *prefBundle = [NSBundle bundleWithPath:(isBundle ? bundlePath : sourceBundlePath)];
    NSMutableArray *bundleControllers = [listController valueForKey:@"_bundleControllers"];

    void *handle = dlopen("/System/Library/PrivateFrameworks/Preferences.framework/Preferences", RTLD_LAZY);
    NSArray *(*_SpecifiersFromPlist)(NSDictionary *,PSSpecifier *,id ,NSString *,NSBundle *,NSString **,NSString **,PSListController *,NSMutableArray **) = dlsym(handle, "SpecifiersFromPlist");
    NSArray *specs = _SpecifiersFromPlist(specifierPlist, nil, listController, title, prefBundle, NULL, NULL, listController, &bundleControllers);

    if (!specs.count) return nil;

    if (isBundle) {
        if ([entry[PSBundleIsControllerKey] boolValue]) {
            for (PSSpecifier *specifier in specs) {
                [specifier setProperty:bundlePath forKey:PSLazilyLoadedBundleKey];
                [specifier setProperty:[NSBundle bundleWithPath:sourceBundlePath] forKey:@"pl_bundle"];
                if (!specifier.name) specifier.name = title;
            }
        }
    } else {
        Class customClass = NSClassFromString(@"PLCustomListController");
        Class localizedClass = NSClassFromString(@"PLLocalizedListController");
        BOOL isLocalizedBundle = ![sourceBundlePath.lastPathComponent isEqualToString:@"Preferences"];

        if ((isLocalizedBundle && localizedClass) || customClass) {

            PSSpecifier *specifier = specs.firstObject;
            [specifier setValue:(isLocalizedBundle ? localizedClass : customClass) forKey:@"detailControllerClass"];
            [specifier setProperty:prefBundle forKey:@"pl_bundle"];

            if (![specifier.properties[PSTitleKey] isEqualToString:title]) {
                [specifier setProperty:title forKey:@"pl_alt_plist_name"];
                if (!specifier.name) specifier.name = title;
            }
        }
    }

    return specs;
}


@implementation TSPackageUtility {

}

#pragma mark - Member Methods

+ (NSArray<PSSpecifier *> *)loadTweakSpecifiersInController:(PSListController *)controller {
    NSMutableArray *preferenceSpecifiers = [NSMutableArray new];
    NSMutableArray<NSString *> *plistPaths = [NSMutableArray array];
    for (NSString *directory in TSPreferenceLoaderDirectories()) {
        NSError *tsListError = nil;
        NSArray *items = [NSFileManager.defaultManager subpathsOfDirectoryAtPath:directory error:&tsListError];
        for (NSString *item in items) {
            if (![item.pathExtension isEqualToString:@"plist"]) continue;
            NSString *path = [directory stringByAppendingPathComponent:item];
            if (![plistPaths containsObject:path]) [plistPaths addObject:path];
        }
    }
    NSMutableArray *searchableItems = [NSMutableArray new];

    for (NSString *plistPath in plistPaths)
    {
        NSString *item = plistPath.lastPathComponent;
        NSDictionary *plist = DICTIONARY_WITH_PLIST(plistPath);

        if (!plist[@"entry"]) continue;
        if (!PREFERENCE_FILTER_PASSES_ENVIRONMENT_CHECKS(plist[@"filter"] ?: plist[@"pl_filter"])) continue;
        if (!PREFERENCE_FILTER_PASSES_ENVIRONMENT_CHECKS(plist[@"entry"][@"pl_filter"])) continue;

        NSString *bundlePath = [plistPath stringByDeletingLastPathComponent];
        NSString *title = [item.lastPathComponent stringByDeletingPathExtension];
        BOOL customInstall = access(ROOT_PATH("/var/lib/dpkg/info/com.artikus.preferenceloader.list"), F_OK) == 0
                || access(ROOT_PATH("/var/lib/dpkg/info/com.creaturecoding.preferred.list"), F_OK) == 0;

        NSArray *itemSpecifiers = !customInstall
                ? SPECIFIERS_FROM_ENTRY(plist[@"entry"], bundlePath, title, controller)
                : [controller specifiersFromEntry:plist[@"entry"] sourcePreferenceLoaderBundlePath:bundlePath title:title];

        if (itemSpecifiers && itemSpecifiers.count) {

            for (PSSpecifier *specifier in itemSpecifiers)
            {
                if (![specifier propertyForKey:PSIconImageKey]) {

                    [specifier setProperty:[UIImage imageNamed:@"tweak"] forKey:PSIconImageKey];
                }

                CSSearchableItemAttributeSet *attributeSet = [[CSSearchableItemAttributeSet alloc] init];
                attributeSet.title = specifier.name;
                attributeSet.contentDescription = [NSString stringWithFormat:@"Tweak Settings \u2192 %@", specifier.name];
                attributeSet.thumbnailData = UIImagePNGRepresentation([specifier propertyForKey:PSIconImageKey]);
                attributeSet.keywords = @[@"tweaks", @"packages", @"jailbreak", specifier.name];

                NSString *uniqueIdentifier = [NSString stringWithFormat:@"%@", specifier.identifier];
                CSSearchableItem *searchItem = [[CSSearchableItem alloc] initWithUniqueIdentifier:uniqueIdentifier domainIdentifier:@"com.creaturecoding.tweaksettings" attributeSet:attributeSet];
                [searchableItems addObject:searchItem];
            }

            [preferenceSpecifiers addObjectsFromArray:itemSpecifiers];
        }
    }

    if (preferenceSpecifiers.count) {

        [preferenceSpecifiers sortUsingDescriptors:@[
                [NSSortDescriptor sortDescriptorWithKey:@"name" ascending:YES selector:@selector(localizedCaseInsensitiveCompare:)]]
        ];
    }

    [CSSearchableIndex.defaultSearchableIndex deleteAllSearchableItemsWithCompletionHandler:^(NSError *error) {
        [CSSearchableIndex.defaultSearchableIndex indexSearchableItems:searchableItems completionHandler:nil];
    }];

    return preferenceSpecifiers;
}

+ (PSViewController *)controllerForSpecifier:(PSSpecifier *)specifier inController:(PSListController *)parentController {

    if ([parentController respondsToSelector:@selector(controllerForSpecifier:)]) {

        return [parentController performSelector:@selector(controllerForSpecifier:) withObject:specifier];
    }

    [specifier performControllerLoadAction];

    Class detailClass = [specifier respondsToSelector:@selector(detailControllerClass)]
            ? [specifier detailControllerClass]
            : [specifier valueForKey:@"detailControllerClass"]
                    ? : NSClassFromString(@"PLCustomListController")
                    ? : PSListController.class;

    if ([detailClass isSubclassOfClass:PSViewController.class]) {

        id controller = [detailClass alloc];
        controller = ([controller respondsToSelector:@selector(initForContentSize:)])
                ? [controller initForContentSize:UIScreen.mainScreen.bounds.size]
                : [controller init];

        if (controller && [controller isKindOfClass:PSViewController.class]) {

            [controller setRootController:parentController.rootController];
            [controller setParentController:parentController];
            [controller setSpecifier:specifier];
        }

        return controller;
    }

    return nil;
}

@end