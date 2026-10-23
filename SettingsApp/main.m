#import <UIKit/UIKit.h>

static NSString *const KGAppearance = @"KAGURASettings.appearance";
static NSString *const KGReduceMotion = @"KAGURASettings.reduceMotion";

@interface KGSettingsController : UITableViewController
@property(nonatomic, copy) NSDictionary *config;
@end

@implementation KGSettingsController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Settings";
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 60;
    [self reloadConfiguration];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(refresh:) name:UIApplicationDidBecomeActiveNotification object:nil];
}
- (void)dealloc { [[NSNotificationCenter defaultCenter] removeObserver:self]; }
- (void)refresh:(NSNotification *)notification { [self reloadConfiguration]; [self.tableView reloadData]; }
- (void)reloadConfiguration {
    NSString *path = NSProcessInfo.processInfo.environment[@"KAGURA_SETTINGS_CONFIG"];
    NSData *data = path.length ? [NSData dataWithContentsOfFile:path] : nil;
    id json = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    self.config = [json isKindOfClass:NSDictionary.class] ? json : @{};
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
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 4; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return section == 0 ? 2 : section == 1 ? 4 : section == 2 ? 4 : 1; }
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section { return @[@"Appearance", @"Environment", @"About", @"Scope"][section]; }
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return @"Preferences apply to this Settings guest only. Reduce motion also respects the iOS accessibility setting.";
    if (section == 1) return @"Status is read-only and supplied by the host. Tap a row to open its host screen when integration is available.";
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
    [cell.contentView.heightAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
    cell.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    cell.textLabel.adjustsFontForContentSizeCategory = YES;
    cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    cell.textLabel.numberOfLines = 0;
    cell.detailTextLabel.numberOfLines = 0;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    NSInteger row = indexPath.row;
    if (indexPath.section == 0 && row == 0) {
        cell.textLabel.text = @"Appearance";
        NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:KGAppearance];
        cell.detailTextLabel.text = [value isEqual:@"light"] ? @"Light" : [value isEqual:@"dark"] ? @"Dark" : @"System";
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        cell.imageView.image = [UIImage systemImageNamed:@"circle.lefthalf.filled"];
    } else if (indexPath.section == 0) {
        cell.textLabel.text = @"Reduce motion";
        UISwitch *control = [UISwitch new];
        control.on = [NSUserDefaults.standardUserDefaults boolForKey:KGReduceMotion];
        control.accessibilityLabel = @"Reduce motion in Settings";
        [control addTarget:self action:@selector(motionChanged:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = control;
        cell.imageView.image = [UIImage systemImageNamed:@"figure.walk"];
    } else if (indexPath.section == 1) {
        cell.textLabel.text = @[@"Firmware", @"Signing identity", @"IPA installation", @"SSH"][row];
        cell.detailTextLabel.text = [self diagnostic:@[@"firmware", @"signing", @"ipa", @"ssh"][row]];
        cell.imageView.image = [UIImage systemImageNamed:@[@"internaldrive", @"signature", @"app.badge", @"terminal"][row]];
        if ([self routeForRow:row]) { cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator; cell.selectionStyle = UITableViewCellSelectionStyleDefault; }
    } else if (indexPath.section == 2) {
        cell.textLabel.text = @[@"Settings version", @"Host version", @"Device", @"iOS"][row];
        cell.detailTextLabel.text = row == 0 ? [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] : row == 1 ? [self diagnostic:@"hostVersion"] : row == 2 ? UIDevice.currentDevice.model : UIDevice.currentDevice.systemVersion;
    } else {
        cell.textLabel.text = @"LiveProcess guest";
        cell.detailTextLabel.text = @"This app does not change iOS settings, grant kernel privileges, sign apps, install firmware, or run SSH. Those operations belong to the KAGURA host.";
    }
    return cell;
}
- (void)motionChanged:(UISwitch *)control { [NSUserDefaults.standardUserDefaults setBool:control.on forKey:KGReduceMotion]; }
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
        NSURL *url = [self routeForRow:indexPath.row];
        if (!url) return;
        [UIApplication.sharedApplication openURL:url options:@{} completionHandler:^(BOOL success) {
            if (success) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Host screen unavailable" message:@"KAGURA could not open this screen. Return to the host to manage this feature." preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [self presentViewController:alert animated:![self reduceMotion] completion:nil];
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
