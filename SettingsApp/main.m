#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <PhotosUI/PhotosUI.h>
#import <dlfcn.h>
#include <sys/time.h>

// The settings guest can surface diagnostics through the extension log when the
// loader exports it; a plain NSLog would only reach os_log.
static void KGLogGuest(const char *format, ...) {
    char message[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    void (*logf)(const char *, ...) = (void (*)(const char *, ...))dlsym(RTLD_DEFAULT, "KGGuestLogf");
    if (logf) logf("%s", message);
    else NSLog(@"[prefs] %s", message);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    NSData *data = [[NSString stringWithFormat:@"[prefs %ld.%03d] %s\n",
        (long)tv.tv_sec, (int)(tv.tv_usec / 1000), message] dataUsingEncoding:NSUTF8StringEncoding];
    // NSTemporaryDirectory lives outside the bindfs tree on this guest, so also
    // write where the host can collect it.
    for (NSString *path in @[ [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-prefs.log"],
                              @"/var/mobile/Documents/kagura-prefs.log" ]) {
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!handle) [data writeToFile:path atomically:NO];
        else { @try { [handle seekToEndOfFile]; [handle writeData:data]; } @catch (__unused NSException *e) {} [handle closeFile]; }
    }
}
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

static NSString *KGConfiguredHostScheme(void) {
    const char *configured = getenv("KAGURA_SETTINGS_CONFIG");
    NSString *path = configured && configured[0] ? @(configured) :
        [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/KAGURASettingsConfig.json"];
    NSDictionary *config = [NSDictionary dictionaryWithContentsOfFile:path];
    NSString *scheme = config[@"hostUrlScheme"];
    return [scheme isKindOfClass:NSString.class] && scheme.length ? scheme : @"kagura";
}

static BOOL KGOpenHostCommand(UIViewController *presenter, NSString *command) {
    NSURL *url = [NSURL URLWithString:[[KGConfiguredHostScheme() stringByAppendingString:@"://settings/"]
        stringByAppendingString:command]];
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
    static BOOL available = NO;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // iOS 27 keeps the legacy preferences classes in the dyld cache but no
        // longer ships a Preferences.framework file, so dlopen fails even though
        // PSListController and friends are usable. Prefer the classes.
        if (NSClassFromString(@"PSListController")) {
            available = YES;
            KGLogGuest("prefs: PSListController already present");
            return;
        }
        void *handle = dlopen("/System/Library/PrivateFrameworks/Preferences.framework/Preferences", RTLD_NOW | RTLD_GLOBAL);
        available = handle != NULL;
        KGLogGuest("prefs: framework load=%p err=%s", handle, handle ? "-" : (dlerror() ?: "?"));
    });
    return available;
}

// Preference bundles are staged next to this app by the host (the guest sandbox
// rejects mmap() of package files in the app-data bindfs tree), and the guest
// runtime resolves their base-library classes from the staged Support directory.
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
    KGLogGuest("prefs: enter %s staged=%s", path.UTF8String,
                stagedPath.length ? "yes" : "no");
    if (!KGLoadPreferencesFramework()) {
        KGLogGuest("prefs: preferences framework unavailable");
        return nil;
    }
    NSBundle *bundle = [NSBundle bundleWithPath:path];
    if (!bundle) {
        KGLogGuest("prefs: no bundle at %s", path.UTF8String);
        return nil;
    }
    NSError *error = nil;
    if (![bundle loadAndReturnError:&error]) {
        NSString *executable = bundle.executablePath;
        KGLogGuest("prefs: bundle load failed %s: %s", path.UTF8String,
                    (error.localizedDescription ?: @"unknown").UTF8String);
        KGLogGuest("prefs: error=%s", (error.debugDescription ?: @"?").UTF8String);
        KGLogGuest("prefs: executable=%s exists=%d", (executable ?: @"-").UTF8String,
                    executable ? [NSFileManager.defaultManager fileExistsAtPath:executable] : 0);
        void *direct = executable.length ? dlopen(executable.UTF8String, RTLD_NOW | RTLD_LOCAL) : NULL;
        KGLogGuest("prefs: direct dlopen=%p err=%s", direct, direct ? "-" : (dlerror() ?: "?"));
        NSLog(@"[prefs] bundle load failed: %@", error.debugDescription ?: @"unknown");
        return nil;
    }
    Class principal = bundle.principalClass;
    KGLogGuest("prefs: loaded principal=%s", principal ? class_getName(principal) : "(nil)");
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
        KGLogGuest("prefs: controller init failed %s", (exception.reason ?: @"?").UTF8String);
        NSLog(@"[prefs] controller init failed: %@", exception.reason);
        return nil;
    }
    BOOL ok = [controller isKindOfClass:UIViewController.class];
    KGLogGuest("prefs: controller=%p isVC=%d", controller, ok);
    return ok ? controller : nil;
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

@interface KGWallpaperCropController : UIViewController <UIScrollViewDelegate>
@property(nonatomic, strong) UIImage *image;
@property(nonatomic, copy) void (^completion)(UIImage *cropped);
@property(nonatomic, strong) UIScrollView *scrollView;
@property(nonatomic, strong) UIImageView *imageView;
@property(nonatomic, strong) UIView *frameView;
@property(nonatomic, assign) BOOL contentPrepared;
@end
@implementation KGWallpaperCropController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Adjust Wallpaper";
    self.view.backgroundColor = UIColor.blackColor;
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCancel
        target:self action:@selector(cancel)];
    UIBarButtonItem *use = [[UIBarButtonItem alloc] initWithTitle:@"Use Photo"
        style:UIBarButtonItemStyleDone target:self action:@selector(use)];
    use.tintColor = UIColor.systemYellowColor;
    self.navigationItem.rightBarButtonItem = use;

    self.frameView = [[UIView alloc] init];
    self.frameView.backgroundColor = UIColor.blackColor;
    self.frameView.clipsToBounds = YES;
    [self.view addSubview:self.frameView];

    self.scrollView = [[UIScrollView alloc] init];
    self.scrollView.delegate = self;
    self.scrollView.minimumZoomScale = 1.0;
    self.scrollView.maximumZoomScale = 5.0;
    self.scrollView.showsHorizontalScrollIndicator = NO;
    self.scrollView.showsVerticalScrollIndicator = NO;
    self.scrollView.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
    self.scrollView.clipsToBounds = YES;
    [self.frameView addSubview:self.scrollView];

    self.imageView = [[UIImageView alloc] initWithImage:self.image];
    self.imageView.contentMode = UIViewContentModeScaleToFill;
    [self.scrollView addSubview:self.imageView];

    UILabel *hint = [[UILabel alloc] init];
    hint.text = @"Pinch to zoom, drag to reposition";
    hint.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    hint.textColor = UIColor.secondaryLabelColor;
    hint.textAlignment = NSTextAlignmentCenter;
    hint.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:hint];
    [NSLayoutConstraint activateConstraints:@[
        [hint.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [hint.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [hint.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-16],
    ]];
}
- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (!self.image.size.width || !self.image.size.height) return;
    UIEdgeInsets safe = self.view.safeAreaInsets;
    CGFloat availableWidth = self.view.bounds.size.width - 32;
    CGFloat availableHeight = self.view.bounds.size.height - safe.top - safe.bottom - 96;
    CGSize screen = UIScreen.mainScreen.bounds.size;
    // Show the crop in the shape of the home screen so the preview matches the
    // result instead of guessing at a generic aspect ratio.
    CGFloat aspect = screen.width > 0 ? screen.height / screen.width : 1.7;
    CGFloat width = availableWidth;
    CGFloat height = width * aspect;
    if (height > availableHeight) { height = availableHeight; width = height / aspect; }
    CGFloat top = safe.top + 12 + MAX(0, (availableHeight - height) / 2);
    self.frameView.frame = CGRectMake((self.view.bounds.size.width - width) / 2, top, width, height);
    self.scrollView.frame = self.frameView.bounds;
    if (self.contentPrepared) {
        // Keep the zoom and position when the layout is recomputed.
        return;
    }
    [self prepareContent];
}
- (void)prepareContent {
    CGSize target = self.scrollView.bounds.size;
    if (target.width < 1 || target.height < 1) return;
    CGSize image = self.image.size;
    CGFloat fill = MAX(target.width / image.width, target.height / image.height);
    CGSize size = CGSizeMake(image.width * fill, image.height * fill);
    self.imageView.frame = CGRectMake(0, 0, size.width, size.height);
    self.scrollView.contentSize = size;
    self.scrollView.zoomScale = 1.0;
    // Start centered so the middle of the photo is visible, not its top-left.
    self.scrollView.contentOffset = CGPointMake((size.width - target.width) / 2.0,
                                                (size.height - target.height) / 2.0);
    self.contentPrepared = YES;
}
- (UIView *)viewForZoomingInScrollView:(UIScrollView *)scrollView {
    return self.imageView;
}
- (void)cancel {
    [self dismissViewControllerAnimated:YES completion:nil];
}
- (void)use {
    UIImage *cropped = [self croppedImage];
    void (^completion)(UIImage *) = self.completion;
    [self dismissViewControllerAnimated:YES completion:^{
        if (completion) completion(cropped);
    }];
}
- (UIImage *)croppedImage {
    if (!self.image || self.imageView.bounds.size.width < 1) return self.image;
    // Convert what the frame currently shows into image coordinates. The scroll
    // view's transform is part of the conversion, so pinch and pan both count.
    CGRect visible = [self.scrollView convertRect:self.scrollView.bounds toView:self.imageView];
    CGFloat ratio = self.image.size.width / self.imageView.bounds.size.width;
    CGRect pixels = CGRectMake(visible.origin.x * ratio, visible.origin.y * ratio,
                               visible.size.width * ratio, visible.size.height * ratio);
    CGRect bounds = CGRectMake(0, 0, self.image.size.width, self.image.size.height);
    pixels = CGRectIntersection(pixels, bounds);
    if (CGRectIsEmpty(pixels) || pixels.size.width < 1 || pixels.size.height < 1) return self.image;
    // Cap the long side so a 48MP photo does not become a 20MB wallpaper.
    CGFloat maxSide = MAX(pixels.size.width, pixels.size.height);
    CGFloat outputScale = MIN(1.0, 3000.0 / MAX(maxSide, 1.0));
    CGSize output = CGSizeMake(round(pixels.size.width * outputScale),
                               round(pixels.size.height * outputScale));
    UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
    format.scale = 1.0;
    format.opaque = YES;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:output format:format];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        CGContextRef cg = context.CGContext;
        CGContextSetFillColorWithColor(cg, UIColor.blackColor.CGColor);
        CGContextFillRect(cg, CGRectMake(0, 0, output.width, output.height));
        [self.image drawInRect:CGRectMake(-pixels.origin.x * outputScale, -pixels.origin.y * outputScale,
                                          self.image.size.width * outputScale,
                                          self.image.size.height * outputScale)];
    }];
}
@end

@interface KGWallpaperController : UIViewController <PHPickerViewControllerDelegate>
@property(nonatomic, copy) NSDictionary *config;
@property(nonatomic, strong) UIImageView *preview;
@property(nonatomic, strong) UIButton *adjust;
@property(nonatomic) BOOL choosingVideo;
@end
@implementation KGWallpaperController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Wallpaper";
    self.view.backgroundColor = UIColor.systemBackgroundColor;

    // The preview keeps the shape of the home screen, which is taller than the
    // space left by the nav bar and the buttons. Put the page in a scroll view so
    // the actions stay reachable on every screen size.
    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    [self.view addSubview:scroll];
    UIView *content = [[UIView alloc] init];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:content];

    self.preview = [[UIImageView alloc] init];
    self.preview.contentMode = UIViewContentModeScaleAspectFill;
    self.preview.clipsToBounds = YES;
    self.preview.layer.cornerRadius = 16;
    self.preview.layer.borderWidth = 1.0 / UIScreen.mainScreen.scale;
    self.preview.layer.borderColor = UIColor.separatorColor.CGColor;
    self.preview.translatesAutoresizingMaskIntoConstraints = NO;
    NSString *path = KGConfigString(self.config, @"wallpaperPath");
    self.preview.image = path.length ? [UIImage imageWithContentsOfFile:path] : nil;
    [content addSubview:self.preview];
    UIButton *choose = [UIButton buttonWithType:UIButtonTypeSystem];
    [choose setTitle:@"Choose Image" forState:UIControlStateNormal];
    choose.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    choose.translatesAutoresizingMaskIntoConstraints = NO;
    [choose addTarget:self action:@selector(chooseImage) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:choose];
    UIButton *chooseVideo = [UIButton buttonWithType:UIButtonTypeSystem];
    [chooseVideo setTitle:@"Choose Video (Live Wallpaper)" forState:UIControlStateNormal];
    chooseVideo.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    chooseVideo.translatesAutoresizingMaskIntoConstraints = NO;
    [chooseVideo addTarget:self action:@selector(chooseVideo) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:chooseVideo];
    self.adjust = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.adjust setTitle:@"Adjust Position" forState:UIControlStateNormal];
    self.adjust.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    self.adjust.translatesAutoresizingMaskIntoConstraints = NO;
    self.adjust.enabled = self.preview.image != nil;
    [self.adjust addTarget:self action:@selector(adjustWallpaper) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:self.adjust];
    UIButton *reset = [UIButton buttonWithType:UIButtonTypeSystem];
    [reset setTitle:@"Remove Custom Wallpaper" forState:UIControlStateNormal];
    reset.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    reset.translatesAutoresizingMaskIntoConstraints = NO;
    [reset addTarget:self action:@selector(resetWallpaper) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:reset];
    CGSize screen = UIScreen.mainScreen.bounds.size;
    CGFloat aspect = screen.width > 0 ? screen.height / screen.width : 1.7;
    NSLayoutConstraint *preferredWidth =
        [self.preview.widthAnchor constraintEqualToAnchor:content.widthAnchor constant:-32];
    preferredWidth.priority = 750;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor],
        [content.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor],
        [content.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor],

        [self.preview.topAnchor constraintEqualToAnchor:content.topAnchor constant:20],
        [self.preview.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [self.preview.heightAnchor constraintEqualToAnchor:self.preview.widthAnchor multiplier:aspect],
        [self.preview.widthAnchor constraintLessThanOrEqualToAnchor:content.widthAnchor constant:-32],
        // Keep the buttons visible without a scroll on a normal phone, and let
        // this cap win over the preferred width when the screen is short.
        [self.preview.heightAnchor constraintLessThanOrEqualToAnchor:self.view.heightAnchor multiplier:0.55],
        preferredWidth,

        [choose.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [choose.topAnchor constraintEqualToAnchor:self.preview.bottomAnchor constant:20],
        [chooseVideo.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [chooseVideo.topAnchor constraintEqualToAnchor:choose.bottomAnchor constant:8],
        [self.adjust.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [self.adjust.topAnchor constraintEqualToAnchor:chooseVideo.bottomAnchor constant:12],
        [reset.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [reset.topAnchor constraintEqualToAnchor:self.adjust.bottomAnchor constant:12],
        [reset.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-24],
    ]];
}
- (void)adjustWallpaper {
    NSString *path = KGConfigString(self.config, @"wallpaperPath");
    UIImage *image = path.length ? [UIImage imageWithContentsOfFile:path] : nil;
    if (!image) { KGAlert(self, @"Wallpaper", @"There is no custom wallpaper to adjust."); return; }
    [self presentCropForImage:image];
}
- (void)resetWallpaper {
    self.preview.image = nil;
    self.adjust.enabled = NO;
    KGOpenHostCommand(self, @"wallpaper-reset");
    KGAlert(self, @"Wallpaper", @"Custom wallpaper removed.");
}
- (void)chooseImage {
    self.choosingVideo = NO;
    PHPickerConfiguration *configuration = [[PHPickerConfiguration alloc] init];
    configuration.filter = [PHPickerFilter imagesFilter];
    configuration.selectionLimit = 1;
    PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:configuration];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)chooseVideo {
    self.choosingVideo = YES;
    PHPickerConfiguration *configuration = [[PHPickerConfiguration alloc] init];
    configuration.filter = [PHPickerFilter videosFilter];
    configuration.selectionLimit = 1;
    PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:configuration];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *result = results.firstObject;
    if (!result) return;
    if (self.choosingVideo) { [self applyVideoResult:result]; return; }
    NSItemProvider *provider = result.itemProvider;
    [provider loadObjectOfClass:UIImage.class completionHandler:^(id object, NSError *loadError) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (loadError || ![object isKindOfClass:UIImage.class]) {
                KGAlert(self, @"Wallpaper", loadError.localizedDescription ?: @"Could not read the selected photo.");
                return;
            }
            [self presentCropForImage:(UIImage *)object];
        });
    }];
}
- (void)applyVideoResult:(PHPickerResult *)result {
    NSItemProvider *provider = result.itemProvider;
    NSString *type = UTTypeMovie.identifier;
    if (![provider hasItemConformingToTypeIdentifier:type]) {
        KGAlert(self, @"Live Wallpaper", @"The selected item is not a video.");
        return;
    }
    // The provider's URL is only valid inside this callback: copy it before the
    // callback returns. The guest cannot write the host container directly, so
    // stage it in the shared import tree and let the host move it into place.
    [provider loadFileRepresentationForTypeIdentifier:type completionHandler:^(NSURL *url, NSError *error) {
        if (!url || error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                KGAlert(self, @"Live Wallpaper", error.localizedDescription ?: @"Could not read the selected video.");
            });
            return;
        }
        NSFileManager *fm = NSFileManager.defaultManager;
        NSMutableArray<NSString *> *candidates = [NSMutableArray array];
        id imports = self.config[@"liveWallpaperImportPaths"];
        if ([imports isKindOfClass:NSArray.class])
            for (id candidate in imports)
                if ([candidate isKindOfClass:NSString.class] && [candidate length]) [candidates addObject:candidate];
        NSString *destination = KGConfigString(self.config, @"liveWallpaperPath");
        if (destination.length) [candidates addObject:destination];
        NSString *staged = nil;
        NSError *writeError = nil;
        for (NSString *candidate in candidates) {
            [fm createDirectoryAtPath:candidate.stringByDeletingLastPathComponent
                withIntermediateDirectories:YES attributes:nil error:nil];
            [fm removeItemAtPath:candidate error:nil];
            if ([fm copyItemAtPath:url.path toPath:candidate error:&writeError]) {
                staged = candidate;
                break;
            }
        }
        if (!staged) {
            NSString *reason = writeError.localizedDescription ?: @"Could not save the selected video.";
            dispatch_async(dispatch_get_main_queue(), ^{
                KGAlert(self, @"Live Wallpaper", reason);
            });
            return;
        }
        NSString *encoded = [staged stringByAddingPercentEncodingWithAllowedCharacters:
            NSCharacterSet.URLQueryAllowedCharacterSet];
        dispatch_async(dispatch_get_main_queue(), ^{
            KGOpenHostCommand(self, [NSString stringWithFormat:@"live-wallpaper?source=%@", encoded ?: @""]);
            KGAlert(self, @"Live Wallpaper", @"Video wallpaper updated. It will be visible on the KAGURA home screen.");
        });
    }];
}
- (void)presentCropForImage:(UIImage *)image {
    if (!image.size.width || !image.size.height) {
        KGAlert(self, @"Wallpaper", @"Could not read the selected photo.");
        return;
    }
    KGWallpaperCropController *crop = [[KGWallpaperCropController alloc] init];
    crop.image = image;
    __weak typeof(self) weakSelf = self;
    crop.completion = ^(UIImage *cropped) {
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf applyWallpaperImage:cropped]; });
    };
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:crop];
    navigation.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:navigation animated:YES completion:nil];
}
- (void)applyWallpaperImage:(UIImage *)image {
    NSString *destination = KGConfigString(self.config, @"wallpaperPath");
    NSData *data = image ? UIImageJPEGRepresentation(image, 0.92) : nil;
    NSError *error = nil;
    if (!data || !destination.length) error = [NSError errorWithDomain:@"KAGURA" code:1 userInfo:@{NSLocalizedDescriptionKey: @"Could not prepare the wallpaper."}];
    // This app runs inside the host's extension, so the app container itself is
    // read-only here. Stage the JPEG in a tree the extension can write (the
    // package bootstrap, then Tweaks) and let the host move it into place.
    NSString *staged = nil;
    if (!error) {
        NSMutableArray<NSString *> *candidates = [NSMutableArray array];
        id imports = self.config[@"wallpaperImportPaths"];
        if ([imports isKindOfClass:NSArray.class])
            for (id candidate in imports)
                if ([candidate isKindOfClass:NSString.class] && [candidate length]) [candidates addObject:candidate];
        [candidates addObject:destination];
        for (NSString *candidate in candidates) {
            NSError *writeError = nil;
            [[NSFileManager defaultManager] createDirectoryAtPath:candidate.stringByDeletingLastPathComponent
                                      withIntermediateDirectories:YES attributes:nil error:nil];
            if ([data writeToFile:candidate options:NSDataWritingAtomic error:&writeError]) {
                staged = candidate;
                error = nil;
                break;
            }
            // Report a refused write instead of telling the user it worked. The
            // old code only checked the directory creation.
            error = writeError ?: [NSError errorWithDomain:@"KAGURA" code:2
                userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:
                    @"Could not save the wallpaper to %@.", candidate]}];
        }
    }
    if (!staged) {
        KGAlert(self, @"Wallpaper", error.localizedDescription ?: @"Could not save the wallpaper.");
        return;
    }
    self.preview.image = image;
    self.adjust.enabled = YES;
    if ([staged isEqualToString:destination]) {
        KGOpenHostCommand(self, @"wallpaper");
    } else {
        NSString *encoded = [staged stringByAddingPercentEncodingWithAllowedCharacters:
            NSCharacterSet.URLQueryAllowedCharacterSet];
        KGOpenHostCommand(self, [NSString stringWithFormat:@"wallpaper?source=%@", encoded ?: @""]);
    }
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
@property(nonatomic, copy) NSDictionary *betaStatus;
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
}
- (void)refresh:(NSNotification *)notification { [self reloadConfiguration]; [self.tableView reloadData]; }
- (void)reloadConfiguration {
    self.config = KGConfiguration();
    NSString *path = KGPathInHost(self.config, @"Documents/Library/KAGURA/Beta/status.json");
    NSData *data = path.length ? [NSData dataWithContentsOfFile:path] : nil;
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    self.betaStatus = [json isKindOfClass:NSDictionary.class] ? json : @{};
    [self applyAppearance];
}
- (BOOL)isClosedBeta {
    return [self.betaStatus[@"channel"] isEqualToString:@"closed-beta"];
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
        @[@"Preference Loader", @"Wallpaper", @"App List", @"Install IPA", @"Data Transfer", @"Bootloader Mode", @"Respring", @"Tweak Safe Mode", @"Auto-Repair Packages", @"Repair Package State"],
        @[@"Firmware", @"Signing identity", @"IPA installation", @"SSH"],
        @[@"Settings version", @"Host version", @"Device", @"iOS"],
    ];
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 6; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 3) return [self isClosedBeta] ? 6 : 1;
    return section == 0 ? 3 : section == 1 ? 10 : section == 2 ? 4 : section == 4 ? 4 : 1;
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 3 && ![self isClosedBeta]) return nil;
    return @[@"Appearance", @"KAGURA", @"Environment", @"Beta", @"About", @"Scope"][section];
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return @"Preferences apply to this Settings guest only. Reduce motion also respects the iOS accessibility setting.";
    if (section == 1) return @"Host features run inside KAGURA. Some actions return to the home screen.";
    if (section == 2) return @"Status is read-only and supplied by the host.";
    if (section == 3) return [self isClosedBeta]
        ? @"Diagnostics are required for closed-beta participation. Data is anonymous and never includes typed content, accounts, location, or advertising identifiers."
        : nil;
    if (section == 5) return @"Settings runs as a LiveProcess guest. It does not grant kernel privileges or change system-wide iOS settings.";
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
    } else if (indexPath.section == 0 && row == 2) {
        cell.textLabel.text = @"Language / 言語";
        NSString *local = [NSUserDefaults.standardUserDefaults stringForKey:@"KAGURASettings.language"];
        NSString *language = local.length ? local : self.betaStatus[@"language"];
        cell.detailTextLabel.text = [language isEqualToString:@"ja"] ? @"日本語" : @"English";
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        cell.imageView.image = KGStockSettingsIcon(@"globe", UIColor.systemBlueColor);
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
                             @"Reload the in-app SpringBoard home", @"Re-enable tweaks disabled after a crash",
                             @"Fix stale half-installed dpkg entries at startup",
                             @"Repair stale package state now (close Sileo first)"];
        NSArray *icons = @[@"slider.horizontal.3", @"photo", @"square.grid.2x2", @"square.and.arrow.down",
                           @"arrow.up.arrow.down", @"power", @"arrow.clockwise", @"checkmark.shield",
                           @"wrench.and.screwdriver", @"cross.case"];
        NSArray *colors = @[UIColor.systemBlueColor, UIColor.systemTealColor, UIColor.systemIndigoColor,
                            UIColor.systemGreenColor, UIColor.systemOrangeColor, UIColor.systemGrayColor,
                            UIColor.systemRedColor, UIColor.systemGreenColor,
                            UIColor.systemYellowColor, UIColor.systemRedColor];
        cell.textLabel.text = titles[row];
        cell.detailTextLabel.text = details[row];
        cell.imageView.image = KGStockSettingsIcon(icons[row], colors[row]);
        if (row == 8) {
            UISwitch *control = [UISwitch new];
            control.on = [NSUserDefaults.standardUserDefaults boolForKey:@"KAGURA_AUTO_REPAIR_DPKG"];
            control.accessibilityLabel = @"Automatically repair package state at startup";
            [control addTarget:self action:@selector(autoRepairChanged:) forControlEvents:UIControlEventValueChanged];
            cell.accessoryView = control;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
        } else {
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        }
    } else if (indexPath.section == 2) {
        cell.textLabel.text = @[@"Firmware", @"Signing identity", @"IPA installation", @"SSH"][row];
        cell.detailTextLabel.text = [self diagnostic:@[@"firmware", @"signing", @"ipa", @"ssh"][row]];
        NSArray *icons = @[@"internaldrive", @"signature", @"app.badge", @"terminal"];
        NSArray *colors = @[UIColor.systemGrayColor, UIColor.systemBlueColor, UIColor.systemGreenColor, UIColor.systemOrangeColor];
        cell.imageView.image = KGStockSettingsIcon(icons[row], colors[row]);
        if ([self routeForRow:row]) { cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator; cell.selectionStyle = UITableViewCellSelectionStyleDefault; }
    } else if (indexPath.section == 3) {
        if (![self isClosedBeta]) {
            cell.textLabel.text = @"Closed beta only";
            cell.detailTextLabel.text = @"This build has no beta diagnostics.";
            cell.imageView.image = KGStockSettingsIcon(@"lock", UIColor.systemGrayColor);
            return cell;
        }
        NSArray *titles = @[@"Beta status", @"Diagnostics", @"Send diagnostics now",
                            @"Delete local queue", @"Reset anonymous ID", @"Privacy"];
        cell.textLabel.text = titles[row];
        if (row == 0) {
            NSString *state = self.betaStatus[@"state"] ?: @"unknown";
            NSString *expires = self.betaStatus[@"expires"] ?: @"-";
            NSNumber *days = self.betaStatus[@"daysRemaining"] ?: @0;
            cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@ · %@ days", state, expires, days];
            cell.detailTextLabel.numberOfLines = 2;
            cell.imageView.image = KGStockSettingsIcon(@"clock.badge.exclamationmark", UIColor.systemOrangeColor);
        } else if (row == 1) {
            BOOL enabled = [self.betaStatus[@"telemetry"] boolValue];
            cell.detailTextLabel.text = enabled ? @"On (required for beta)" : @"Not accepted";
            cell.imageView.image = KGStockSettingsIcon(@"waveform.path.ecg", UIColor.systemGreenColor);
        } else if (row == 2) {
            cell.detailTextLabel.text = @"Upload queued events";
            cell.imageView.image = KGStockSettingsIcon(@"paperplane", UIColor.systemBlueColor);
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        } else if (row == 3) {
            cell.detailTextLabel.text = @"Keep the anonymous install ID";
            cell.imageView.image = KGStockSettingsIcon(@"trash", UIColor.systemRedColor);
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        } else if (row == 4) {
            cell.detailTextLabel.text = @"Generate a new anonymous install ID";
            cell.imageView.image = KGStockSettingsIcon(@"arrow.triangle.2.circlepath", UIColor.systemOrangeColor);
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        } else {
            cell.detailTextLabel.text = @"What the beta sends";
            cell.imageView.image = KGStockSettingsIcon(@"hand.raised", UIColor.systemGrayColor);
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        }
    } else if (indexPath.section == 4) {
        cell.textLabel.text = @[@"Settings version", @"Host version", @"Device", @"iOS"][row];
        cell.detailTextLabel.text = row == 0 ? [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] : row == 1 ? [self diagnostic:@"hostVersion"] : row == 2 ? UIDevice.currentDevice.model : UIDevice.currentDevice.systemVersion;
    } else {
        cell.textLabel.text = @"LiveProcess guest";
        cell.detailTextLabel.text = @"This app does not change iOS settings, grant kernel privileges, sign apps, install firmware, or run SSH. Those operations belong to the KAGURA host.";
    }
    return cell;
}
- (void)motionChanged:(UISwitch *)control { [NSUserDefaults.standardUserDefaults setBool:control.on forKey:KGReduceMotion]; }
- (void)autoRepairChanged:(UISwitch *)control {
    [NSUserDefaults.standardUserDefaults setBool:control.on forKey:@"KAGURA_AUTO_REPAIR_DPKG"];
    [self openHostCommand:[NSString stringWithFormat:@"auto-repair-dpkg?enabled=%d", control.on]];
}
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
    } else if (indexPath.section == 0 && indexPath.row == 2) {
        UIAlertController *picker = [UIAlertController alertControllerWithTitle:@"Language / 言語"
            message:@"Applies to the KAGURA bootloader and host UI."
            preferredStyle:UIAlertControllerStyleAlert];
        NSArray *values = @[@"en", @"ja"];
        NSArray *titles = @[@"English", @"日本語"];
        for (NSUInteger i = 0; i < values.count; i++) {
            NSString *value = values[i];
            [picker addAction:[UIAlertAction actionWithTitle:titles[i] style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
                [NSUserDefaults.standardUserDefaults setObject:value forKey:@"KAGURASettings.language"];
                [NSUserDefaults.standardUserDefaults synchronize];
                [self openHostCommand:[NSString stringWithFormat:@"language?value=%@", value]];
                [self.tableView reloadData];
                KGAlert(self, @"Language / 言語", @"The new language applies to the KAGURA bootloader and host UI.");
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
        } else if (indexPath.row == 7) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Tweak Safe Mode"
                message:@"Re-enable tweaks that KAGURA disabled after a startup crash. Respring after resetting."
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
                [self openHostCommand:@"tweaks-reset"];
            }]];
            [self presentViewController:alert animated:![self reduceMotion] completion:nil];
        } else if (indexPath.row == 8) {
            return;
        } else if (indexPath.row == 9) {
            [self openHostCommand:@"repair-dpkg"];
            KGAlert(self, @"Packages", @"Repair requested. Reopen Sileo and clear its queue if the entry is still shown.");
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
    } else if (indexPath.section == 3) {
        if (![self isClosedBeta]) return;
        if (indexPath.row == 2) {
            [self openHostCommand:@"beta-send-now"];
            KGAlert(self, @"Diagnostics", @"Upload requested. Events are sent in the background.");
        } else if (indexPath.row == 3) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Delete local queue?"
                message:@"Unsent diagnostics on this device will be deleted. Future events are still collected."
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                [self openHostCommand:@"beta-delete-local"];
            }]];
            [self presentViewController:alert animated:![self reduceMotion] completion:nil];
        } else if (indexPath.row == 4) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Reset anonymous ID?"
                message:@"Future diagnostics will use a new anonymous identifier."
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                [self openHostCommand:@"beta-reset-id"];
            }]];
            [self presentViewController:alert animated:![self reduceMotion] completion:nil];
        } else if (indexPath.row == 5) {
            KGAlert(self, @"Beta privacy",
                @"The closed beta sends app/device/iOS versions, firmware version, feature events, installed tweak identifiers, and crash summaries. It never sends your name, Apple ID, typed content, clipboard, location, or advertising identifiers.");
        }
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
