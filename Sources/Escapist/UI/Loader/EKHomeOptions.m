// Settings are held by the host. A guest receives only its own exclusions at check-in.
#include <notify.h>
#import "EKLoaderActions.h"
#import "../../Kernel/EKApps.h"
#import "../../Kernel/EKPaths.h"
#import "../../../Shared/EKProtocol.h"

static NSString *L(NSString *ja, NSString *en) {
    return [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"] ? ja : en;
}

@interface EKHomeOptions : UITableViewController
@property (copy) NSString *targetID;
@property (copy) NSArray<NSString *> *keys;
@property (copy) NSDictionary *names;
@end

@implementation EKHomeOptions
- (void)viewDidLoad {
    [super viewDidLoad];
    if (self.targetID) {
        NSString *dir = [EKPaths.jbroot stringByAppendingPathComponent:@"usr/lib/TweakInject"];
        NSMutableArray *files = [NSMutableArray array];
        if (dir) for (NSString *file in [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil])
            if ([file.pathExtension isEqual:@"dylib"]) [files addObject:file];
        self.keys = [files sortedArrayUsingSelector:@selector(localizedStandardCompare:)];
    } else {
        self.title = L(@"ホームとアプリ別設定", @"Home & per-app settings");
        self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self action:@selector(done)];
        NSMutableDictionary *names = [@{@EK_SPRINGBOARD_ID: @"SpringBoard"} mutableCopy];
        for (EKApp *app in EKApps.shared.apps)
            if (app.bundleID.length && ![app.bundleID isEqual:@EK_LOADER_BUNDLE_ID]) names[app.bundleID] = app.name ?: app.bundleID;
        self.names = names;
        self.keys = [names keysSortedByValueUsingSelector:@selector(localizedStandardCompare:)];
    }
}
- (void)done { [self dismissViewControllerAnimated:YES completion:nil]; }
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 2; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return section ? self.keys.count : self.targetID ? 1 : 2;
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (!section) return self.targetID ?: L(@"ホーム", @"Home");
    return self.targetID ? L(@"許可するtweak", @"Allowed tweaks") : L(@"アプリ別tweak管理", @"Per-app tweaks");
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (self.targetID) return section ? L(@"全体設定と各tweakの対象条件が優先されます。アプリを終了して再起動してください。ホームはRespringで反映します。", @"Global settings and tweak filters still apply. Quit and reopen the app, or respring for SpringBoard.") : nil;
    return section ? nil : L(@"画面下部から上にスワイプでホーム、途中で止めるとスイッチャー。ボタンを隠してもローダーでは表示します。ホームの余白はRespring後に反映されます。", @"Swipe up from the bottom for Home, pause for the switcher. The loader keeps its buttons. Respring to update dock spacing.");
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSString *key = ip.section ? self.keys[ip.row] : @"*";
    if (!self.targetID && ip.section) {
        cell.textLabel.text = self.names[key];
        cell.detailTextLabel.text = key;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        return cell;
    }
    UISwitch *toggle = [UISwitch new];
    cell.accessoryView = toggle;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    if (self.targetID) {
        NSArray *off = [d dictionaryForKey:@"EKExcludedTweaks"][self.targetID];
        cell.textLabel.text = ip.section ? key.stringByDeletingPathExtension : L(@"tweakを許可", @"Allow tweaks");
        toggle.on = ![off containsObject:key];
        toggle.enabled = !ip.section || ![off containsObject:@"*"];
    } else {
        cell.textLabel.text = ip.row ? L(@"壁紙をぼかす", @"Blur wallpaper") : L(@"ナビゲーションボタンを隠す", @"Hide navigation buttons");
        toggle.on = [d boolForKey:ip.row ? @"EKBlurWallpaper" : @"EKGestureOnly"];
    }
    [toggle addTarget:self action:@selector(change:) forControlEvents:UIControlEventValueChanged];
    return cell;
}
- (void)change:(UISwitch *)sender {
    NSIndexPath *ip = [self.tableView indexPathForRowAtPoint:[sender convertPoint:CGPointZero toView:self.tableView]];
    if (!ip) return;
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    if (!self.targetID) {
        [d setBool:sender.on forKey:ip.row ? @"EKBlurWallpaper" : @"EKGestureOnly"];
        [NSNotificationCenter.defaultCenter postNotificationName:@"EKHomeOptionsChanged" object:nil];
        notify_post(EK_NOTE_WALLPAPER);
        return;
    }
    NSMutableDictionary *rules = [[d dictionaryForKey:@"EKExcludedTweaks"] mutableCopy] ?: [NSMutableDictionary dictionary];
    NSMutableSet *off = [NSMutableSet setWithArray:rules[self.targetID] ?: @[]];
    NSString *key = ip.section ? self.keys[ip.row] : @"*";
    if (sender.on) [off removeObject:key]; else [off addObject:key];
    if (off.count) rules[self.targetID] = off.allObjects; else [rules removeObjectForKey:self.targetID];
    [d setObject:rules forKey:@"EKExcludedTweaks"];
    if (!ip.section) [self.tableView reloadData];
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (self.targetID || !ip.section) return;
    EKHomeOptions *child = [[EKHomeOptions alloc] initWithStyle:UITableViewStyleInsetGrouped];
    child.targetID = self.keys[ip.row];
    child.title = self.names[child.targetID];
    [self.navigationController pushViewController:child animated:YES];
}
@end

@implementation EKLoaderActions (HomeOptions)
- (void)homeOptionsFrom:(UIViewController *)vc {
    EKHomeOptions *root = [[EKHomeOptions alloc] initWithStyle:UITableViewStyleInsetGrouped];
    [vc presentViewController:[[UINavigationController alloc] initWithRootViewController:root] animated:YES completion:nil];
}
@end
