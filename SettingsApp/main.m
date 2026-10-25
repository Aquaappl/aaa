#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <PhotosUI/PhotosUI.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import "KGSettingsStyle.h"
#import "KGImageGuard.h"

static NSString *const KGAppearance = @"KAGURASettings.appearance";
static NSString *const KGReduceMotion = @"KAGURASettings.reduceMotion";

static NSDictionary *KGConfiguration(void) {
    NSString *path = NSProcessInfo.processInfo.environment[@"KAGURA_SETTINGS_CONFIG"];
    NSData *data = path.length ? [NSData dataWithContentsOfFile:path] : nil;
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    return [json isKindOfClass:NSDictionary.class] ? json : @{};
}

static NSString *KGConfigString(NSDictionary *config, NSString *key) {
    id value = config[key];
    return [value isKindOfClass:NSString.class] ? value : @"";
}

static NSString *KGPathInHost(NSDictionary *config, NSString *relative) {
    NSString *home = KGConfigString(config, @"hostHome");
    if (!home.length || !relative.length) return nil;
    return [home stringByAppendingPathComponent:relative];
}

static void KGAlert(UIViewController *presenter, NSString *title, NSString *message) {
    if (!presenter) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                             preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

static BOOL KGOpenHostCommand(UIViewController *presenter, NSString *command) {
    NSURL *url = [NSURL URLWithString:[@"kagura://settings/" stringByAppendingString:command]];
    if (!url) return NO;
    [UIApplication.sharedApplication openURL:url options:@{} completionHandler:^(BOOL success) {
        if (!success) dispatch_async(dispatch_get_main_queue(), ^{
            KGAlert(presenter, @"KAGURA", @"The host could not handle this request.");
        });
    }];
    return YES;
}

static NSString *KGAppDisplayName(NSString *appPath, NSDictionary *info) {
    id name = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
    if ([name isKindOfClass:NSString.class] && [name length]) return name;
    return appPath.lastPathComponent.stringByDeletingPathExtension;
}

static NSArray<NSDictionary *> *KGScanApplications(NSDictionary *config) {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSArray *roots = @[
        KGConfigString(config, @"applicationsPath"),
        KGConfigString(config, @"bindfsApplicationsPath"),
        [[KGConfigString(config, @"bindfsPath") stringByAppendingPathComponent:@"Applications"] copy] ?: @"",
    ];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *root in roots) {
        if (!root.length) continue;
        NSArray *entries = [[fm contentsOfDirectoryAtPath:root error:nil] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *entry in entries) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"app"]) continue;
            NSString *path = [root stringByAppendingPathComponent:entry];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [path stringByAppendingPathComponent:@"Info.plist"]];
            NSString *bundle = info[@"CFBundleIdentifier"];
            if (![bundle isKindOfClass:NSString.class] || !bundle.length || [seen containsObject:bundle]) continue;
            [seen addObject:bundle];
            [result addObject:@{
                @"name": KGAppDisplayName(path, info),
                @"bundle": bundle,
                @"version": info[@"CFBundleShortVersionString"] ?: @"-",
                @"path": path,
            }];
        }
    }
    return [result sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
}

@interface KGTextViewController : UIViewController
@property(nonatomic, copy) NSString *text;
@end
@implementation KGTextViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UITextView *textView = [[UITextView alloc] initWithFrame:self.view.bounds];
    textView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    textView.editable = NO;
    textView.alwaysBounceVertical = YES;
    textView.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    textView.text = self.text ?: @"";
    [self.view addSubview:textView];
}
@end

static BOOL KGLoadPreferencesFramework(void) {
    static void *handle = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        handle = dlopen("/System/Library/PrivateFrameworks/Preferences.framework/Preferences", RTLD_NOW | RTLD_GLOBAL);
    });
    return handle != NULL;
}

// SnowBoardBase is loaded into Settings on a normal jailbroken device. The
// bundle's theme selector asks it for localised strings, so load the same base
// library here. Its localisation singleton hard-codes the rootful bundle path;
// point that lookup at the staged app-bundle copy instead.
static NSString *gSnowBoardBundlePath = nil;
static void KGLoadSnowBoardSupport(NSString *bundlePath) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        KGInstallImageContextGuard();
        gSnowBoardBundlePath = [bundlePath copy];
        NSString *support = [[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"PreferenceBundles"]
            stringByAppendingPathComponent:@"SnowBoardSupport/SnowboardBase.dylib"];
        void *handle = dlopen(support.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        if (!handle) {
            NSLog(@"[prefs] SnowBoardBase load failed: %s", dlerror());
            return;
        }
        Class localisation = NSClassFromString(@"SnowBoardLocalisation");
        Method method = class_getClassMethod(localisation, sel_registerName("localisedString:"));
        if (method) {
            IMP implementation = imp_implementationWithBlock(^id(id cls, NSString *key) {
                return [[NSBundle bundleWithPath:gSnowBoardBundlePath] localizedStringForKey:key value:key table:nil];
            });
            method_setImplementation(method, implementation);
        }
        Method fullMethod = class_getClassMethod(localisation, sel_registerName("localizedStringForKey:value:table:"));
        if (fullMethod) {
            IMP implementation = imp_implementationWithBlock(^id(id cls, NSString *key, NSString *value, NSString *table) {
                return [[NSBundle bundleWithPath:gSnowBoardBundlePath] localizedStringForKey:key value:value ?: key table:table];
            });
            method_setImplementation(fullMethod, implementation);
        }
    });
}

static NSString *KGStagedPreferenceBundle(NSString *installedPath) {
    NSBundle *installed = [NSBundle bundleWithPath:installedPath];
    NSString *identifier = installed.bundleIdentifier;
    NSString *name = installedPath.lastPathComponent;
    NSString *root = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"PreferenceBundles"];
    for (NSString *entry in [NSFileManager.defaultManager contentsOfDirectoryAtPath:root error:nil]) {
        if (![entry.pathExtension.lowercaseString isEqualToString:@"bundle"]) continue;
        NSString *candidatePath = [root stringByAppendingPathComponent:entry];
        NSBundle *candidate = [NSBundle bundleWithPath:candidatePath];
        if ((identifier.length && [candidate.bundleIdentifier isEqualToString:identifier]) ||
            (!identifier.length && [entry isEqualToString:name]))
            return candidatePath;
    }
    return nil;
}

static UIViewController *KGPreferenceBundleController(NSString *path) {
    NSString *stagedPath = KGStagedPreferenceBundle(path);
    if (stagedPath.length) path = stagedPath;
    if ([path containsString:@"SnowboardPrefs.bundle"]) KGLoadSnowBoardSupport(path);
    if (!KGLoadPreferencesFramework()) return nil;
    NSBundle *bundle = [NSBundle bundleWithPath:path];
    if (!bundle) return nil;
    NSError *error = nil;
    if (![bundle loadAndReturnError:&error]) {
        NSLog(@"[prefs] bundle load failed: %@", error.localizedDescription ?: @"unknown");
        return nil;
    }
    Class principal = bundle.principalClass;
    if (!principal) return nil;
    id controller = nil;
    @try {
        if ([principal instancesRespondToSelector:@selector(initWithNibName:bundle:)])
            controller = [[principal alloc] initWithNibName:nil bundle:bundle];
        else
            controller = [[principal alloc] init];
        if ([controller respondsToSelector:sel_registerName("setBundle:")])
            ((void(*)(id,SEL,id))objc_msgSend)(controller, sel_registerName("setBundle:"), bundle);
        // SnowBoard's principal controller is shared by its Root and
        // IconOptions plists. PSListController needs the root plist name and
        // bundle explicitly here; otherwise the staged controller can open the
        // IconOptions page directly.
        if ([controller respondsToSelector:sel_registerName("setName:")])
            ((void(*)(id,SEL,id))objc_msgSend)(controller, sel_registerName("setName:"), @"Root");
        SEL loadSelector = sel_registerName("loadSpecifiersFromPlistName:target:bundle:");
        if ([controller respondsToSelector:loadSelector]) {
            id specs = ((id(*)(id,SEL,id,id,id))objc_msgSend)(controller, loadSelector, @"Root", controller, bundle);
            if (specs && [controller respondsToSelector:sel_registerName("setSpecifiers:")])
                ((void(*)(id,SEL,id))objc_msgSend)(controller, sel_registerName("setSpecifiers:"), specs);
        }
        if ([controller respondsToSelector:sel_registerName("reloadSpecifiers")])
            ((void(*)(id,SEL))objc_msgSend)(controller, sel_registerName("reloadSpecifiers"));
    } @catch (NSException *exception) {
        NSLog(@"[prefs] controller init failed: %@", exception.reason);
        return nil;
    }
    return [controller isKindOfClass:UIViewController.class] ? controller : nil;
}

@interface KGPreferenceLoaderController : UITableViewController
@property(nonatomic, copy) NSDictionary *config;
@property(nonatomic, copy) NSArray<NSDictionary *> *items;
@end
@implementation KGPreferenceLoaderController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Preference Loader";
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 56;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reload)];
    [self reload];
}
- (void)reload {
    NSMutableArray *items = [NSMutableArray array];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray *directories = [NSMutableArray array];
    NSString *bindfs = KGConfigString(self.config, @"bindfsPath");
    if (bindfs.length) {
        // Rootless packages live under var/jb; rootful packages live directly
        // under Library. SnowBoard is a rootless package and was previously
        // invisible because only the rootful paths were scanned.
        [directories addObject:[bindfs stringByAppendingPathComponent:@"var/jb/Library/PreferenceBundles"]];
        [directories addObject:[bindfs stringByAppendingPathComponent:@"Library/PreferenceBundles"]];
    }
    NSString *hostHome = KGConfigString(self.config, @"hostHome");
    if (hostHome.length) [directories addObject:[hostHome stringByAppendingPathComponent:@"Documents/Tweaks"]];
    NSMutableArray *uniqueDirectories = [NSMutableArray array];
    NSMutableSet *seenDirectories = [NSMutableSet set];
    for (NSString *directory in directories) {
        NSString *normalized = directory.stringByStandardizingPath;
        if (!normalized.length || [seenDirectories containsObject:normalized]) continue;
        [seenDirectories addObject:normalized];
        [uniqueDirectories addObject:normalized];
    }
    directories = uniqueDirectories;
    for (NSString *directory in directories) {
        NSArray *entries = [[fm contentsOfDirectoryAtPath:directory error:nil] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *entry in entries) {
            NSString *extension = entry.pathExtension.lowercaseString;
            if (![extension isEqualToString:@"bundle"] && ![extension isEqualToString:@"plist"]) continue;
            NSString *path = [directory stringByAppendingPathComponent:entry];
            NSString *name = entry.stringByDeletingPathExtension;
            NSString *subtitle = path;
            if ([extension isEqualToString:@"bundle"]) {
                NSBundle *bundle = [NSBundle bundleWithPath:path];
                NSString *display = bundle.localizedInfoDictionary[@"CFBundleDisplayName"];
                if (![display isKindOfClass:NSString.class] || !display.length) display = bundle.infoDictionary[@"CFBundleDisplayName"];
                if ([display isKindOfClass:NSString.class] && display.length) name = display;
                NSString *identifier = bundle.bundleIdentifier;
                if (identifier.length) subtitle = identifier;
            }
            [items addObject:@{@"name": name, @"subtitle": subtitle ?: @"", @"path": path, @"type": extension}];
        }
    }
    self.items = items;
    [self.tableView reloadData];
}
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return self.items.count ?: 1; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (!self.items.count) {
        cell.textLabel.text = @"No preference bundles found";
        cell.detailTextLabel.text = @"Place bundles under /var/jb/Library/PreferenceBundles or /Library/PreferenceBundles.";
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    NSDictionary *item = self.items[indexPath.row];
    cell.textLabel.text = item[@"name"];
    cell.detailTextLabel.text = item[@"subtitle"];
    cell.detailTextLabel.numberOfLines = 1;
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    cell.imageView.image = [UIImage systemImageNamed:[item[@"type"] isEqual:@"bundle"] ? @"shippingbox" : @"doc.text"];
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (!self.items.count) return;
    NSDictionary *item = self.items[indexPath.row];
    NSString *path = item[@"path"];
    if ([item[@"type"] isEqual:@"bundle"]) {
        UIViewController *preferenceController = KGPreferenceBundleController(path);
        if (preferenceController) {
            preferenceController.title = item[@"name"];
            [self.navigationController pushViewController:preferenceController animated:YES];
            return;
        }
    }
    NSMutableString *text = [NSMutableString stringWithFormat:@"%@\n\n%@\n\n", item[@"name"], path];
    if ([item[@"type"] isEqual:@"bundle"]) {
        NSBundle *bundle = [NSBundle bundleWithPath:path];
        [text appendFormat:@"Bundle identifier: %@\nVersion: %@\nPrincipal class: %@\n\n",
            bundle.bundleIdentifier ?: @"-",
            bundle.infoDictionary[@"CFBundleShortVersionString"] ?: @"-",
            bundle.infoDictionary[@"NSPrincipalClass"] ?: @"-"];
        NSArray *contents = [NSFileManager.defaultManager contentsOfDirectoryAtPath:path error:nil];
        [text appendFormat:@"Contents:\n%@", [contents componentsJoinedByString:@"\n"]];
    } else {
        id plist = [NSDictionary dictionaryWithContentsOfFile:path] ?: [NSArray arrayWithContentsOfFile:path];
        [text appendString:plist ? [plist description] : @"Could not read plist."];
    }
    KGTextViewController *detail = [KGTextViewController new];
    detail.title = item[@"name"];
    detail.text = text;
    [self.navigationController pushViewController:detail animated:YES];
}
@end

@interface KGAppsController : UITableViewController
@property(nonatomic, copy) NSDictionary *config;
@property(nonatomic, copy) NSArray<NSDictionary *> *apps;
@end
@implementation KGAppsController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"App List";
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 58;
    self.apps = KGScanApplications(self.config);
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(reload)];
}
- (void)reload { self.apps = KGScanApplications(self.config); [self.tableView reloadData]; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return self.apps.count ?: 1; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (!self.apps.count) {
        cell.textLabel.text = @"No apps found";
        cell.detailTextLabel.text = @"The host did not expose an application directory.";
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    NSDictionary *app = self.apps[indexPath.row];
    cell.textLabel.text = app[@"name"];
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@", app[@"bundle"], app[@"version"]];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    cell.imageView.image = [UIImage systemImageNamed:@"app"];
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (!self.apps.count) return;
    NSDictionary *app = self.apps[indexPath.row];
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:app[@"name"]
        message:[NSString stringWithFormat:@"Bundle: %@\nVersion: %@\n\n%@", app[@"bundle"], app[@"version"], app[@"path"]]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}
@end

@interface KGWallpaperController : UIViewController <PHPickerViewControllerDelegate>
@property(nonatomic, copy) NSDictionary *config;
@property(nonatomic, strong) UIImageView *preview;
@end
@implementation KGWallpaperController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Wallpaper";
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.preview = [[UIImageView alloc] init];
    self.preview.contentMode = UIViewContentModeScaleAspectFill;
    self.preview.clipsToBounds = YES;
    self.preview.layer.cornerRadius = 16;
    self.preview.translatesAutoresizingMaskIntoConstraints = NO;
    NSString *path = KGConfigString(self.config, @"wallpaperPath");
    self.preview.image = path.length ? [UIImage imageWithContentsOfFile:path] : nil;
    [self.view addSubview:self.preview];
    UIButton *choose = [UIButton buttonWithType:UIButtonTypeSystem];
    [choose setTitle:@"Choose Image" forState:UIControlStateNormal];
    choose.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    choose.translatesAutoresizingMaskIntoConstraints = NO;
    [choose addTarget:self action:@selector(chooseImage) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:choose];
    UIButton *reset = [UIButton buttonWithType:UIButtonTypeSystem];
    [reset setTitle:@"Remove Custom Wallpaper" forState:UIControlStateNormal];
    reset.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    reset.translatesAutoresizingMaskIntoConstraints = NO;
    [reset addTarget:self action:@selector(resetWallpaper) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:reset];
    [NSLayoutConstraint activateConstraints:@[
        [self.preview.leadingAnchor constraintEqualToAnchor:self.view.layoutMarginsGuide.leadingAnchor],
        [self.preview.trailingAnchor constraintEqualToAnchor:self.view.layoutMarginsGuide.trailingAnchor],
        [self.preview.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:20],
        [self.preview.heightAnchor constraintEqualToAnchor:self.preview.widthAnchor multiplier:1.7],
        [choose.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [choose.topAnchor constraintEqualToAnchor:self.preview.bottomAnchor constant:24],
        [reset.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [reset.topAnchor constraintEqualToAnchor:choose.bottomAnchor constant:16],
    ]];
}
- (void)resetWallpaper {
    self.preview.image = nil;
    KGOpenHostCommand(self, @"wallpaper-reset");
    KGAlert(self, @"Wallpaper", @"Custom wallpaper removed.");
}
- (void)chooseImage {
    PHPickerConfiguration *configuration = [[PHPickerConfiguration alloc] init];
    configuration.filter = [PHPickerFilter imagesFilter];
    configuration.selectionLimit = 1;
    PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:configuration];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *result = results.firstObject;
    if (!result) return;
    NSItemProvider *provider = result.itemProvider;
    [provider loadObjectOfClass:UIImage.class completionHandler:^(id object, NSError *loadError) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (loadError || ![object isKindOfClass:UIImage.class]) {
                KGAlert(self, @"Wallpaper", loadError.localizedDescription ?: @"Could not read the selected photo.");
                return;
            }
            [self applyWallpaperImage:(UIImage *)object];
        });
    }];
}
- (void)applyWallpaperImage:(UIImage *)image {
    NSString *destination = KGConfigString(self.config, @"wallpaperPath");
    NSData *data = image ? UIImageJPEGRepresentation(image, 0.92) : nil;
    NSError *error = nil;
    if (!data || !destination.length) error = [NSError errorWithDomain:@"KAGURA" code:1 userInfo:@{NSLocalizedDescriptionKey: @"Could not prepare the wallpaper."}];
    if (!error) {
        [[NSFileManager defaultManager] createDirectoryAtPath:destination.stringByDeletingLastPathComponent
                                  withIntermediateDirectories:YES attributes:nil error:&error];
        if (!error) [data writeToFile:destination atomically:YES];
    }
    if (error) { KGAlert(self, @"Wallpaper", error.localizedDescription); return; }
    self.preview.image = image;
    KGOpenHostCommand(self, @"wallpaper");
    KGAlert(self, @"Wallpaper", @"Wallpaper updated. It will be visible on the KAGURA home screen.");
}
@end

@interface KGIPAInstallController : UITableViewController <UIDocumentPickerDelegate>
@property(nonatomic, copy) NSDictionary *config;
@end
@implementation KGIPAInstallController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Install IPA";
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 68;
}
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return 2; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (indexPath.row == 0) {
        cell.textLabel.text = @"Choose an IPA";
        cell.detailTextLabel.text = @"The IPA is copied to the KAGURA inbox and signed by the host.";
        cell.imageView.image = [UIImage systemImageNamed:@"square.and.arrow.down"];
    } else {
        cell.textLabel.text = @"Installer notes";
        cell.detailTextLabel.text = @"Restart KAGURA after installation to refresh the home icon catalog.";
        cell.imageView.image = [UIImage systemImageNamed:@"info.circle"];
    }
    cell.selectionStyle = indexPath.row == 0 ? UITableViewCellSelectionStyleDefault : UITableViewCellSelectionStyleNone;
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.row != 0) return;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData]];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    if (![url.pathExtension.lowercaseString isEqualToString:@"ipa"]) {
        KGAlert(self, @"Install IPA", @"Please choose a .ipa file."); return;
    }
    NSString *inbox = KGConfigString(self.config, @"inboxPath");
    if (!inbox.length) { KGAlert(self, @"Install IPA", @"The KAGURA inbox is unavailable."); return; }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *error = nil;
    [fm createDirectoryAtPath:inbox withIntermediateDirectories:YES attributes:nil error:&error];
    NSString *destination = [inbox stringByAppendingPathComponent:
        [NSUUID.UUID.UUIDString stringByAppendingPathExtension:@"ipa"]];
    BOOL access = [url startAccessingSecurityScopedResource];
    if (!error) [fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:destination] error:&error];
    if (access) [url stopAccessingSecurityScopedResource];
    if (error) { KGAlert(self, @"Install IPA", error.localizedDescription); return; }
    NSString *encoded = [destination stringByAddingPercentEncodingWithAllowedCharacters:
        NSCharacterSet.URLQueryAllowedCharacterSet];
    KGOpenHostCommand(self, [NSString stringWithFormat:@"install-local?path=%@", encoded]);
    KGAlert(self, @"Install IPA", @"Installation was handed to KAGURA. Restart KAGURA after it completes.");
}
@end

@interface KGDataTransferController : UITableViewController <UIDocumentPickerDelegate>
@property(nonatomic, copy) NSDictionary *config;
@end
@implementation KGDataTransferController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Data Transfer";
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 64;
}
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return 3; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    if (indexPath.row == 0) {
        cell.textLabel.text = @"Export KAGURA data";
        cell.detailTextLabel.text = @"Share home state, settings, and app catalog.";
        cell.imageView.image = [UIImage systemImageNamed:@"square.and.arrow.up"];
    } else if (indexPath.row == 1) {
        cell.textLabel.text = @"Import files";
        cell.detailTextLabel.text = @"Copy files into the KAGURA import directory.";
        cell.imageView.image = [UIImage systemImageNamed:@"square.and.arrow.down"];
    } else {
        cell.textLabel.text = @"Data paths";
        cell.detailTextLabel.text = @"Host data remains inside the KAGURA container.";
        cell.imageView.image = [UIImage systemImageNamed:@"externaldrive"];
    }
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.row == 0) [self exportData];
    else if (indexPath.row == 1) {
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeData]];
        picker.allowsMultipleSelection = YES;
        picker.delegate = self;
        [self presentViewController:picker animated:YES completion:nil];
    } else {
        NSString *home = KGConfigString(self.config, @"hostHome");
        KGAlert(self, @"Data Paths", home.length ? home : @"Host home path is unavailable.");
    }
}
- (void)exportData {
    NSString *homeState = KGConfigString(self.config, @"homeStatePath");
    NSString *temp = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"KAGURA-Export-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *error = nil;
    [fm createDirectoryAtPath:temp withIntermediateDirectories:YES attributes:nil error:&error];
    NSMutableArray *urls = [NSMutableArray array];
    if (!error && homeState.length && [fm fileExistsAtPath:homeState]) {
        NSString *copy = [temp stringByAppendingPathComponent:@"IconState.plist"];
        if ([fm copyItemAtPath:homeState toPath:copy error:&error]) [urls addObject:[NSURL fileURLWithPath:copy]];
    }
    if (!error) {
        NSDictionary *exported = @{@"settings": self.config ?: @{}, @"apps": KGScanApplications(self.config)};
        NSData *json = [NSJSONSerialization dataWithJSONObject:exported options:NSJSONWritingPrettyPrinted error:&error];
        NSString *path = [temp stringByAppendingPathComponent:@"KAGURA-Data.json"];
        if (json && [json writeToFile:path atomically:YES]) [urls addObject:[NSURL fileURLWithPath:path]];
    }
    if (error || !urls.count) { KGAlert(self, @"Export", error.localizedDescription ?: @"No data was available."); return; }
    UIActivityViewController *activity = [[UIActivityViewController alloc] initWithActivityItems:urls applicationActivities:nil];
    activity.popoverPresentationController.sourceView = self.view;
    activity.popoverPresentationController.sourceRect = self.view.bounds;
    [self presentViewController:activity animated:YES completion:nil];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSString *home = KGConfigString(self.config, @"hostHome");
    if (!home.length) { KGAlert(self, @"Import", @"Host home path is unavailable."); return; }
    NSString *directory = [home stringByAppendingPathComponent:@"Documents/Library/KAGURAImport"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *error = nil;
    [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error];
    NSInteger copied = 0;
    for (NSURL *url in urls) {
        BOOL access = [url startAccessingSecurityScopedResource];
        if (!error) {
            NSString *destination = [directory stringByAppendingPathComponent:url.lastPathComponent];
            if ([fm copyItemAtURL:url toURL:[NSURL fileURLWithPath:destination] error:&error]) copied++;
        }
        if (access) [url stopAccessingSecurityScopedResource];
    }
    if (error) KGAlert(self, @"Import", error.localizedDescription);
    else KGAlert(self, @"Import", [NSString stringWithFormat:@"Copied %ld file(s).", (long)copied]);
}
@end

@interface KGSettingsController : UITableViewController <UIDocumentPickerDelegate>
@property(nonatomic, copy) NSDictionary *config;
@property(nonatomic) BOOL pickingIPA;
@end

@implementation KGSettingsController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Settings";
    KGStyleSettingsTable(self);
    [self reloadConfiguration];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh:) name:UIApplicationDidBecomeActiveNotification object:nil];
}
- (void)dealloc { [[NSNotificationCenter defaultCenter] removeObserver:self]; }
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    static BOOL opened = NO;
    if (opened || ![self.config[@"autoPrefs"] boolValue]) return;
    opened = YES;
    KGPreferenceLoaderController *prefs = [KGPreferenceLoaderController new];
    prefs.config = self.config;
    [self.navigationController pushViewController:prefs animated:NO];
    if ([self.config[@"autoSnowboard"] boolValue]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            for (NSDictionary *item in prefs.items) {
                if (![item[@"path"] containsString:@"SnowboardPrefs.bundle"]) continue;
                UIViewController *controller = KGPreferenceBundleController(item[@"path"]);
                if (controller) {
                    controller.title = item[@"name"];
                    [prefs.navigationController pushViewController:controller animated:NO];
                    if ([self.config[@"autoTheme"] boolValue]) {
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            if ([controller respondsToSelector:sel_registerName("showThemeSelector")])
                                ((void(*)(id,SEL))objc_msgSend)(controller, sel_registerName("showThemeSelector"));
                        });
                    }
                }
                break;
            }
        });
    }
}
- (void)refresh:(NSNotification *)notification { [self reloadConfiguration]; [self.tableView reloadData]; }
- (void)reloadConfiguration {
    self.config = KGConfiguration();
    [self applyAppearance];
}
- (NSString *)diagnostic:(NSString *)key {
    id value = self.config[key];
    return [value isKindOfClass:NSString.class] && [value length] ? value : @"Not supplied by host";
}
- (BOOL)reduceMotion { return UIAccessibilityIsReduceMotionEnabled() || [NSUserDefaults.standardUserDefaults boolForKey:KGReduceMotion]; }
- (void)applyAppearance {
    NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:KGAppearance];
    UIUserInterfaceStyle style = [value isEqual:@"light"] ? UIUserInterfaceStyleLight : [value isEqual:@"dark"] ? UIUserInterfaceStyleDark : UIUserInterfaceStyleUnspecified;
    self.navigationController.overrideUserInterfaceStyle = style;
}
- (NSArray<NSArray<NSString *> *> *)featureTitles {
    return @[
        @[@"Preference Loader", @"Wallpaper", @"App List", @"Install IPA", @"Data Transfer", @"Bootloader Mode", @"Respring", @"Tweak Safe Mode"],
        @[@"Firmware", @"Signing identity", @"IPA installation", @"SSH"],
        @[@"Settings version", @"Host version", @"Device", @"iOS"],
    ];
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 5; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return section == 0 ? 2 : section == 1 ? 8 : section == 2 ? 4 : section == 3 ? 4 : 1;
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return @[@"Appearance", @"KAGURA", @"Environment", @"About", @"Scope"][section];
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return @"Preferences apply to this Settings guest only. Reduce motion also respects the iOS accessibility setting.";
    if (section == 1) return @"Host features run inside KAGURA. Some actions return to the home screen.";
    if (section == 2) return @"Status is read-only and supplied by the host.";
    if (section == 4) return @"Settings runs as a LiveProcess guest. It does not grant kernel privileges or change system-wide iOS settings.";
    return nil;
}
- (NSURL *)routeForRow:(NSInteger)row {
    id routes = self.config[@"routes"];
    if (![routes isKindOfClass:NSDictionary.class]) return nil;
    id value = routes[@[@"firmware", @"signing", @"ipa", @"ssh"][row]];
    if (![value isKindOfClass:NSString.class]) return nil;
    NSURL *url = [NSURL URLWithString:value];
    return [url.scheme.lowercaseString isEqual:@"kagura"] ? url : nil;
}
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    [cell.contentView.heightAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
    cell.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    cell.textLabel.adjustsFontForContentSizeCategory = YES;
    cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    cell.textLabel.numberOfLines = 0;
    cell.detailTextLabel.numberOfLines = 1;
    cell.detailTextLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    NSInteger row = indexPath.row;
    if (indexPath.section == 0 && row == 0) {
        cell.textLabel.text = @"Appearance";
        NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:KGAppearance];
        cell.detailTextLabel.text = [value isEqual:@"light"] ? @"Light" : [value isEqual:@"dark"] ? @"Dark" : @"System";
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        cell.imageView.image = KGStockSettingsIcon(@"circle.lefthalf.filled", UIColor.systemBlueColor);
    } else if (indexPath.section == 0) {
        cell.textLabel.text = @"Reduce motion";
        UISwitch *control = [UISwitch new];
        control.on = [NSUserDefaults.standardUserDefaults boolForKey:KGReduceMotion];
        control.accessibilityLabel = @"Reduce motion in Settings";
        [control addTarget:self action:@selector(motionChanged:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = control;
        cell.imageView.image = KGStockSettingsIcon(@"figure.walk", UIColor.systemGreenColor);
    } else if (indexPath.section == 1) {
        NSArray *titles = [self featureTitles][0];
        NSArray *details = @[@"Browse tweak preference bundles and plists", @"Change the KAGURA home wallpaper",
                             @"Show installed guest applications", @"Sign and install a local IPA",
                             @"Export or import KAGURA data", @"Open the KAGURA bootloader menu",
                             @"Reload the in-app SpringBoard home", @"Re-enable tweaks disabled after a crash"];
        NSArray *icons = @[@"slider.horizontal.3", @"photo", @"square.grid.2x2", @"square.and.arrow.down",
                           @"arrow.up.arrow.down", @"power", @"arrow.clockwise", @"checkmark.shield"];
        NSArray *colors = @[UIColor.systemBlueColor, UIColor.systemTealColor, UIColor.systemIndigoColor,
                            UIColor.systemGreenColor, UIColor.systemOrangeColor, UIColor.systemGrayColor,
                            UIColor.systemRedColor, UIColor.systemGreenColor];
        cell.textLabel.text = titles[row];
        cell.detailTextLabel.text = details[row];
        cell.imageView.image = KGStockSettingsIcon(icons[row], colors[row]);
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    } else if (indexPath.section == 2) {
        cell.textLabel.text = @[@"Firmware", @"Signing identity", @"IPA installation", @"SSH"][row];
        cell.detailTextLabel.text = [self diagnostic:@[@"firmware", @"signing", @"ipa", @"ssh"][row]];
        NSArray *icons = @[@"internaldrive", @"signature", @"app.badge", @"terminal"];
        NSArray *colors = @[UIColor.systemGrayColor, UIColor.systemBlueColor, UIColor.systemGreenColor, UIColor.systemOrangeColor];
        cell.imageView.image = KGStockSettingsIcon(icons[row], colors[row]);
        if ([self routeForRow:row]) { cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator; cell.selectionStyle = UITableViewCellSelectionStyleDefault; }
    } else if (indexPath.section == 3) {
        cell.textLabel.text = @[@"Settings version", @"Host version", @"Device", @"iOS"][row];
        cell.detailTextLabel.text = row == 0 ? [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] : row == 1 ? [self diagnostic:@"hostVersion"] : row == 2 ? UIDevice.currentDevice.model : UIDevice.currentDevice.systemVersion;
    } else {
        cell.textLabel.text = @"LiveProcess guest";
        cell.detailTextLabel.text = @"This app does not change iOS settings, grant kernel privileges, sign apps, install firmware, or run SSH. Those operations belong to the KAGURA host.";
    }
    return cell;
}
- (void)motionChanged:(UISwitch *)control { [NSUserDefaults.standardUserDefaults setBool:control.on forKey:KGReduceMotion]; }
- (void)openHostCommand:(NSString *)command {
    KGOpenHostCommand(self, command);
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:![self reduceMotion]];
    if (indexPath.section == 0 && indexPath.row == 0) {
        UIAlertController *picker = [UIAlertController alertControllerWithTitle:@"Appearance" message:@"Applies to Settings only." preferredStyle:UIAlertControllerStyleAlert];
        NSArray *values = @[@"system", @"light", @"dark"];
        for (NSUInteger i = 0; i < values.count; i++) {
            NSString *value = values[i];
            [picker addAction:[UIAlertAction actionWithTitle:@[@"System", @"Light", @"Dark"][i] style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
                [NSUserDefaults.standardUserDefaults setObject:value forKey:KGAppearance];
                [self applyAppearance];
                [self.tableView reloadData];
            }]];
        }
        [picker addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [self presentViewController:picker animated:![self reduceMotion] completion:nil];
    } else if (indexPath.section == 1) {
        if (indexPath.row == 0) {
            KGPreferenceLoaderController *prefs = [KGPreferenceLoaderController new];
            prefs.config = self.config;
            [self.navigationController pushViewController:prefs animated:![self reduceMotion]];
        } else if (indexPath.row == 1) {
            KGWallpaperController *wallpaper = [KGWallpaperController new];
            wallpaper.config = self.config;
            [self.navigationController pushViewController:wallpaper animated:![self reduceMotion]];
        } else if (indexPath.row == 2) {
            KGAppsController *apps = [KGAppsController new];
            apps.config = self.config;
            [self.navigationController pushViewController:apps animated:![self reduceMotion]];
        } else if (indexPath.row == 3) {
            KGIPAInstallController *installer = [KGIPAInstallController new];
            installer.config = self.config;
            [self.navigationController pushViewController:installer animated:![self reduceMotion]];
        } else if (indexPath.row == 4) {
            KGDataTransferController *transfer = [KGDataTransferController new];
            transfer.config = self.config;
            [self.navigationController pushViewController:transfer animated:![self reduceMotion]];
        } else if (indexPath.row == 5) {
            [self openHostCommand:@"bootloader"];
        } else if (indexPath.row == 6) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Respring" message:@"Reload the in-app SpringBoard home? This does not reboot iOS." preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Reload" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
                [self openHostCommand:@"respring"];
            }]];
            [self presentViewController:alert animated:![self reduceMotion] completion:nil];
        } else {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Tweak Safe Mode"
                message:@"Re-enable tweaks that KAGURA disabled after a startup crash. Respring after resetting."
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
                [self openHostCommand:@"tweaks-reset"];
            }]];
            [self presentViewController:alert animated:![self reduceMotion] completion:nil];
        }
    } else if (indexPath.section == 2) {
        NSURL *url = [self routeForRow:indexPath.row];
        if (!url) return;
        [UIApplication.sharedApplication openURL:url options:@{} completionHandler:^(BOOL success) {
            if (success) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                KGAlert(self, @"Host screen unavailable", @"KAGURA could not open this screen. Return to the host to manage this feature.");
            });
        }];
    }
}
@end

@interface KGSettingsAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation KGSettingsAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    KGSettingsController *settings = [[KGSettingsController alloc] initWithStyle:UITableViewStyleInsetGrouped];
    self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:settings];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(KGSettingsAppDelegate.class)); }
}
