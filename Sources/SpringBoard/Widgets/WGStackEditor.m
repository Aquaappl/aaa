// Edit Stack (long-press menu of a stack): SpringBoardHome's own card (SBHStackConfigurationInteraction,
// as iOS's SpringBoard opens it from -[SBIconView presentStackConfigurationCard]). Its widgets are
// SBWidgetIcon views, drawn by the same hook as the home screen. In SwitzachWidgetProbe it opened with
// nothing on screen (before those hooks); if it does not come up, or SpringBoard went down while it
// was open, the sheet of our own below is used instead (reorder / remove).

#import "WGSpringBoard.h"

#pragma mark - Our sheet

@interface WGStackEditorViewController : UITableViewController
- (instancetype)initWithIcon:(id)icon;
@end

@implementation WGStackEditorViewController {
    __weak id _icon;
    NSMutableArray *_widgets;
}

- (instancetype)initWithIcon:(id)icon {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _icon = icon;
        _widgets = [WGIconWidgets(icon) mutableCopy];
        self.title = @"Edit Stack";
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCancel target:self
                                                                                          action:@selector(cancel)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self
                                                                                           action:@selector(done)];
    self.tableView.editing = YES;
    self.tableView.allowsSelectionDuringEditing = NO;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return _widgets.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    return @"Drag to change the order. The widget at the top shows first.";
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"w"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                                                                                         reuseIdentifier:@"w"];
    id widget = _widgets[indexPath.row];
    WGExtension *ext = [WGExtensions extensionWithID:WGCall(widget, @"extensionBundleIdentifier")];
    id name = WGCall(widget, @"displayName");
    cell.textLabel.text = ext.appName ?: @"Widget";
    cell.detailTextLabel.text = [name isKindOfClass:[NSString class]] ? name : WGCall(widget, @"kind");
    cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    return cell;
}

- (BOOL)tableView:(UITableView *)tableView canMoveRowAtIndexPath:(NSIndexPath *)indexPath {
    return YES;
}

- (void)tableView:(UITableView *)tableView moveRowAtIndexPath:(NSIndexPath *)from toIndexPath:(NSIndexPath *)to {
    id w = _widgets[from.row];
    [_widgets removeObjectAtIndex:from.row];
    [_widgets insertObject:w atIndex:to.row];
}

- (UITableViewCellEditingStyle)tableView:(UITableView *)tableView editingStyleForRowAtIndexPath:(NSIndexPath *)indexPath {
    return UITableViewCellEditingStyleDelete;
}

- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)style forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (style != UITableViewCellEditingStyleDelete) return;
    [_widgets removeObjectAtIndex:indexPath.row];
    [tableView deleteRowsAtIndexPaths:@[ indexPath ] withRowAnimation:UITableViewRowAnimationAutomatic];
    self.navigationItem.rightBarButtonItem.enabled = _widgets.count > 0;
}

- (void)cancel {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)done {
    id icon = _icon;
    NSArray *widgets = [_widgets copy];
    [self dismissViewControllerAnimated:YES completion:^{
        if (icon) WGApplyStackOrder(icon, widgets);
    }];
}

@end

void WGApplyStackOrder(id icon, NSArray *widgets) {
    NSArray *before = WGIconWidgets(icon);
    if (!widgets.count || [before isEqualToArray:widgets]) return;
    id active = WGCall(icon, @"activeWidget");
    void (^update)(void) = ^{
        for (id w in before) {
            if (![widgets containsObject:w]) WGSend1(icon, @"removeIconDataSource:", w);
        }
        // In the new order: each one taken out and put back at the end.
        for (id w in widgets) {
            WGSend1(icon, @"removeIconDataSource:", w);
            WGSend1(icon, @"addIconDataSource:", w);
        }
    };
    SEL coalesced = NSSelectorFromString(@"performCoalescedDataSourceUpdate:");
    @try {
        if ([icon respondsToSelector:coalesced]) ((void (*)(id, SEL, id))objc_msgSend)(icon, coalesced, update);
        else update();
        if (active && [widgets containsObject:active]) WGSend1(icon, @"setActiveWidget:", active);
        else WGSend1(icon, @"setActiveWidget:", widgets.firstObject);
    } @catch (NSException *e) {
        WGLogImportant(@"Edit Stack: could not apply (%@)", e.reason);
    }
    WGLog(@"Edit Stack: %lu → %lu widget(s)%@", (unsigned long)before.count, (unsigned long)WGIconWidgets(icon).count,
          [WGIconWidgets(icon) isEqualToArray:widgets] ? @"" : @" (not as asked)");
    WGSaveIconState();
}

static void WGPresentStackSheet(UIView *iconView, id icon) {
    UIViewController *top = iconView.window.rootViewController;
    while (top.presentedViewController) top = top.presentedViewController;
    if (!top) return;
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[[WGStackEditorViewController alloc] initWithIcon:icon]];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    UISheetPresentationController *sheet = nav.sheetPresentationController;
    sheet.detents = @[ UISheetPresentationControllerDetent.mediumDetent, UISheetPresentationControllerDetent.largeDetent ];
    sheet.prefersGrabberVisible = YES;
    [top presentViewController:nav animated:YES completion:nil];
}

static NSString *const WGNativeStackCardKey = @"WGNativeStackCardOpening"; // set while the card opens
static BOOL gNativeStackCardOff;
static NSUInteger gStackAttempt;

static void WGEndStackAttempt(void) {
    ++gStackAttempt;
    [NSUserDefaults.standardUserDefaults removeObjectForKey:WGNativeStackCardKey];
}

void WGEditStack(UIView *iconView, id icon) {
    WGLog(@"Edit Stack: %lu widget(s)", (unsigned long)WGIconWidgets(icon).count);
    SEL present = NSSelectorFromString(@"presentStackConfigurationCard");
    if (gNativeStackCardOff || ![iconView respondsToSelector:present]) {
        WGPresentStackSheet(iconView, icon);
        return;
    }
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSUInteger attempt = ++gStackAttempt;
    [d setBool:YES forKey:WGNativeStackCardKey];
    [d synchronize];
    @try {
        ((void (*)(id, SEL))objc_msgSend)(iconView, present);
    } @catch (NSException *e) {
        WGLogImportant(@"Edit Stack: SpringBoardHome's card failed (%@); our sheet", e.reason);
        [d removeObjectForKey:WGNativeStackCardKey];
        WGPresentStackSheet(iconView, icon);
        return;
    }
    __weak UIView *weakIconView = iconView;
    __weak id weakIcon = icon;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (attempt != gStackAttempt) return;
        UIView *v = weakIconView;
        id shown = v ? WGCall(v, @"currentStackConfigurationInteraction") : nil;
        WGLog(@"Edit Stack: SpringBoardHome's card %@", shown ? @"shown" : @"not shown; our sheet");
        if (!shown) {
            WGEndStackAttempt();
            if (v.window && weakIcon) WGPresentStackSheet(v, weakIcon);
        }
    });
    // Still up after 3 s: it works here (the flag only marks a card that took SpringBoard down).
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (attempt == gStackAttempt) WGEndStackAttempt();
    });
}

// The card hands the new order / removals to the stack icon itself; IconState is ours to save.
static IMP orig_stackCommit;
static void hook_stackCommit(id self, SEL _cmd, id controller, id configuration) {
    ((void (*)(id, SEL, id, id))orig_stackCommit)(self, _cmd, controller, configuration);
    WGLog(@"Edit Stack: SpringBoardHome's card committed");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ WGSaveIconState(); });
}
static IMP orig_stackEnd;
static void hook_stackEnd(id self, SEL _cmd, BOOL animated) {
    WGEndStackAttempt();
    ((void (*)(id, SEL, BOOL))orig_stackEnd)(self, _cmd, animated);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ WGSaveIconState(); });
}

void WGStackEditorInstall(void) {
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    if ([d boolForKey:WGNativeStackCardKey]) {
        gNativeStackCardOff = YES;
        [d removeObjectForKey:WGNativeStackCardKey];
        WGLogImportant(@"Edit Stack: SpringBoard went down while SpringBoardHome's card was opening; our sheet for this run");
    }
    WGHook(@"SBHStackConfigurationInteraction", @"stackConfigurationViewController:didCommitStackConfiguration:", (IMP)hook_stackCommit, &orig_stackCommit);
    WGHook(@"SBHStackConfigurationInteraction", @"_endConfigurationAnimated:", (IMP)hook_stackEnd, &orig_stackEnd);
}
