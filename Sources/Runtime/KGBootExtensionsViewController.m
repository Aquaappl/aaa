#import "KGBootExtensionsViewController.h"
#import "KGBootExtensionStore.h"
#import "KGBootTheme.h"
#import "KGLanguage.h"
#import "KGLocalizedText.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

static NSString *KGBootExtensionIcon(NSString *identifier) {
    if ([identifier isEqualToString:@"kagura-theme"]) return @"paintbrush";
    if ([identifier isEqualToString:@"kagura-ipa"]) return @"square.and.arrow.down";
    if ([identifier isEqualToString:@"kagura-package"]) return @"wrench.and.screwdriver";
    if ([identifier isEqualToString:@"kagura-url"]) return @"link";
    if ([identifier isEqualToString:@"kagura-tweaksettings"]) return @"slider.horizontal.3";
    if ([identifier isEqualToString:@"ellekit"] || [identifier isEqualToString:@"substrate"])
        return @"puzzlepiece.extension";
    return @"puzzlepiece.extension";
}

@interface KGBootExtensionsViewController () <UITableViewDataSource, UITableViewDelegate, UIDocumentPickerDelegate>
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, copy) NSArray<NSString *> *systemIDs;
@property (nonatomic, copy) NSArray<NSString *> *userIDs;
@property (nonatomic, copy) NSString *pendingOverrideID;
@property (nonatomic) BOOL installing;
@end

@implementation KGBootExtensionsViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = KGLocalizedText(@"Extensions", nil);
    self.view.backgroundColor = KGBootTheme.background;
    UIView *header = [UIView new];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    UIButton *back = [UIButton buttonWithType:UIButtonTypeSystem];
    [back setImage:[KGBootTheme iconNamed:@"chevron.left"] forState:UIControlStateNormal];
    back.tintColor = KGBootTheme.accentText;
    back.accessibilityLabel = KGLocalizedText(@"Back", nil);
    [back addAction:[UIAction actionWithHandler:^(__unused UIAction *action) {
        [self.navigationController dismissViewControllerAnimated:YES completion:nil];
    }] forControlEvents:UIControlEventTouchUpInside];
    UILabel *title = [UILabel new];
    title.text = KGLocalizedText(@"Extensions", nil);
    title.textColor = KGBootTheme.text;
    title.font = [KGBootTheme displayFont:24];
    title.adjustsFontForContentSizeCategory = YES;
    UIButton *add = [UIButton buttonWithType:UIButtonTypeSystem];
    [add setImage:[KGBootTheme iconNamed:@"plus"] forState:UIControlStateNormal];
    add.tintColor = KGBootTheme.accentText;
    add.accessibilityLabel = KGLocalizedText(@"Add extension", nil);
    [add addAction:[UIAction actionWithHandler:^(__unused UIAction *action) {
        [self addExtension:nil];
    }] forControlEvents:UIControlEventTouchUpInside];
    UIButton *edit = [UIButton buttonWithType:UIButtonTypeSystem];
    [edit setTitle:KGLocalizedText(@"Edit", nil) forState:UIControlStateNormal];
    [edit setTitleColor:KGBootTheme.accentText forState:UIControlStateNormal];
    edit.titleLabel.font = [KGBootTheme smallFont];
    edit.tag = 1;
    [edit addAction:[UIAction actionWithHandler:^(__unused UIAction *action) {
        BOOL editing = !self.isEditing;
        [self setEditing:editing animated:YES];
        [edit setTitle:(editing ? KGLocalizedText(@"Done", nil) : KGLocalizedText(@"Edit", nil))
              forState:UIControlStateNormal];
    }] forControlEvents:UIControlEventTouchUpInside];
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[back, title, [UIView new], add, edit]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 12;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [header addSubview:row];
    UIView *line = [KGBootTheme hairline];
    [header addSubview:line];
    [self.view addSubview:header];
    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    self.tableView.backgroundColor = KGBootTheme.background;
    self.tableView.separatorColor = KGBootTheme.separator;
    self.tableView.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    [self.view addSubview:self.tableView];
    [NSLayoutConstraint activateConstraints:@[
        [header.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [header.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [header.heightAnchor constraintEqualToConstant:56],
        [row.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:16],
        [row.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-16],
        [row.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [back.widthAnchor constraintGreaterThanOrEqualToConstant:32],
        [add.widthAnchor constraintGreaterThanOrEqualToConstant:32],
        [line.leadingAnchor constraintEqualToAnchor:header.leadingAnchor],
        [line.trailingAnchor constraintEqualToAnchor:header.trailingAnchor],
        [line.bottomAnchor constraintEqualToAnchor:header.bottomAnchor],
        [self.tableView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.tableView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.tableView.topAnchor constraintEqualToAnchor:header.bottomAnchor],
        [self.tableView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];
    [self reloadData];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.navigationController setNavigationBarHidden:YES animated:NO];
    UINavigationBarAppearance *appearance = [UINavigationBarAppearance new];
    [appearance configureWithOpaqueBackground];
    appearance.backgroundColor = KGBootTheme.background;
    appearance.shadowColor = KGBootTheme.separator;
    appearance.titleTextAttributes = @{NSForegroundColorAttributeName: KGBootTheme.text};
    appearance.largeTitleTextAttributes = @{NSForegroundColorAttributeName: KGBootTheme.text};
    self.navigationController.navigationBar.standardAppearance = appearance;
    self.navigationController.navigationBar.scrollEdgeAppearance = appearance;
    self.navigationController.navigationBar.tintColor = KGBootTheme.accentText;
    self.navigationController.navigationBar.barStyle = UIBarStyleBlack;
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (getenv("KAGURA_BOOT_CAPTURE")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{
                UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
                format.opaque = NO;
                UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc]
                    initWithSize:self.view.bounds.size format:format];
                UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                    [self.view.layer renderInContext:context.CGContext];
                }];
                NSData *png = UIImagePNGRepresentation(image);
                [png writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"extensions-ui.png"]
                      atomically:YES];
            });
    }
}

- (void)reloadData {
    NSArray<NSString *> *system = [KGBootExtensionStore systemIdentifiers];
    NSArray<NSString *> *allUsers = [KGBootExtensionStore userIdentifiers];
    NSArray<NSString *> *order = [KGBootExtensionStore order];
    NSMutableArray<NSString *> *users = [NSMutableArray array];
    for (NSString *identifier in order)
        if ([allUsers containsObject:identifier]) [users addObject:identifier];
    for (NSString *identifier in allUsers)
        if (![users containsObject:identifier]) [users addObject:identifier];
    self.systemIDs = system;
    self.userIDs = users;
    [self.tableView reloadData];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 3; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return self.systemIDs.count;
    if (section == 1) return MAX(self.userIDs.count, 1);
    return 1;
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return @[KGLocalizedText(@"System", nil),
             KGLocalizedText(@"User", nil),
             KGLocalizedText(@"Options", nil)][section];
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return KGLocalizedText(@"Bundled extensions cannot be deleted. Tap one to add or remove a user override.", nil);
    if (section == 1) return KGLocalizedText(@"Swipe to delete. Tap Edit to reorder user extensions. Restart KAGURA to apply.", nil);
    return KGLocalizedText(@"Safe mode skips every user extension without deleting files.", nil);
}

- (void)tableView:(UITableView *)tableView willDisplayHeaderView:(UIView *)view forSection:(NSInteger)section {
    if (![view isKindOfClass:UITableViewHeaderFooterView.class]) return;
    UITableViewHeaderFooterView *header = (UITableViewHeaderFooterView *)view;
    header.textLabel.attributedText = [KGBootTheme sectionTitle:header.textLabel.text];
    header.textLabel.numberOfLines = 0;
}
- (void)tableView:(UITableView *)tableView willDisplayFooterView:(UIView *)view forSection:(NSInteger)section {
    if (![view isKindOfClass:UITableViewHeaderFooterView.class]) return;
    UITableViewHeaderFooterView *footer = (UITableViewHeaderFooterView *)view;
    footer.textLabel.textColor = KGBootTheme.muted;
    footer.textLabel.font = [KGBootTheme subtitleFont];
    footer.textLabel.numberOfLines = 0;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *const cellID = @"extension";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellID];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cellID];
    cell.backgroundColor = [UIColor colorWithWhite:0.045 alpha:1];
    cell.textLabel.textColor = KGBootTheme.text;
    cell.textLabel.font = [KGBootTheme titleFont];
    cell.detailTextLabel.textColor = KGBootTheme.muted;
    cell.detailTextLabel.font = [KGBootTheme subtitleFont];
    cell.detailTextLabel.numberOfLines = 2;
    cell.accessoryView = nil;
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    cell.tintColor = KGBootTheme.accentText;
    if (indexPath.section == 0) {
        NSString *identifier = self.systemIDs[indexPath.row];
        NSDictionary *info = [KGBootExtensionStore inspectSystem:identifier];
        BOOL overridden = [self.userIDs containsObject:identifier];
        BOOL valid = [info[@"valid"] boolValue];
        cell.textLabel.text = identifier;
        cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@", info[@"version"] ?: @"-",
            overridden ? KGLocalizedText(@"Overridden by user copy", nil) : KGLocalizedText(@"System", nil)];
        cell.imageView.image = [KGBootTheme iconNamed:(valid ? KGBootExtensionIcon(identifier) : @"exclamationmark.triangle")];
        cell.imageView.tintColor = overridden || !valid ? KGBootTheme.accentText : KGBootTheme.muted;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    } else if (indexPath.section == 1) {
        if (self.userIDs.count == 0) {
            cell.textLabel.text = KGLocalizedText(@"No user extensions", nil);
            cell.detailTextLabel.text = KGLocalizedText(@"Add a .dylib with the + button.", nil);
            cell.imageView.image = [KGBootTheme iconNamed:@"puzzlepiece.extension"];
            cell.imageView.tintColor = KGBootTheme.muted;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            cell.accessoryType = UITableViewCellAccessoryNone;
            return cell;
        }
        NSString *identifier = self.userIDs[indexPath.row];
        NSDictionary *info = [KGBootExtensionStore inspectUser:identifier];
        BOOL valid = [info[@"valid"] boolValue];
        cell.textLabel.text = identifier;
        cell.detailTextLabel.text = valid
            ? [NSString stringWithFormat:@"%@ · %@ %@", info[@"version"] ?: @"-",
               KGLocalizedText(@"scope", nil), info[@"scope"] ?: @"host"]
            : [NSString stringWithFormat:@"%@: %@", KGLocalizedText(@"Invalid", nil), info[@"error"] ?: @"-"];
        cell.imageView.image = [KGBootTheme iconNamed:(valid ? KGBootExtensionIcon(identifier) : @"exclamationmark.triangle")];
        cell.imageView.tintColor = valid ? KGBootTheme.accentText : KGBootTheme.accentText;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        cell.textLabel.text = KGLocalizedText(@"Safe mode", nil);
        cell.detailTextLabel.text = KGLocalizedText(@"Skip every user extension on the next launch", nil);
        cell.imageView.image = [KGBootTheme iconNamed:@"shield.lefthalf.filled"];
        cell.imageView.tintColor = KGBootTheme.muted;
        UISwitch *safe = [UISwitch new];
        safe.on = [KGBootExtensionStore safeMode];
        safe.onTintColor = KGBootTheme.accent;
        [safe addTarget:self action:@selector(safeModeChanged:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = safe;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    }
    return cell;
}

- (BOOL)tableView:(UITableView *)tableView canEditRowAtIndexPath:(NSIndexPath *)indexPath {
    return indexPath.section == 1 && self.userIDs.count > 0;
}
- (BOOL)tableView:(UITableView *)tableView canMoveRowAtIndexPath:(NSIndexPath *)indexPath {
    return indexPath.section == 1 && self.userIDs.count > 1;
}
- (void)tableView:(UITableView *)tableView commitEditingStyle:(UITableViewCellEditingStyle)editingStyle
                                            forRowAtIndexPath:(NSIndexPath *)indexPath {
    if (editingStyle != UITableViewCellEditingStyleDelete || indexPath.section != 1) return;
    NSString *identifier = self.userIDs[indexPath.row];
    [KGBootExtensionStore deleteExtension:identifier];
    [self reloadData];
}
- (void)tableView:(UITableView *)tableView moveRowAtIndexPath:(NSIndexPath *)sourceIndexPath
                                              toIndexPath:(NSIndexPath *)destinationIndexPath {
    if (sourceIndexPath.section != 1 || destinationIndexPath.section != 1) return;
    NSMutableArray<NSString *> *users = [self.userIDs mutableCopy];
    NSString *identifier = users[sourceIndexPath.row];
    [users removeObjectAtIndex:sourceIndexPath.row];
    [users insertObject:identifier atIndex:MIN(destinationIndexPath.row, users.count)];
    self.userIDs = users;
    NSError *error = nil;
    if (![KGBootExtensionStore writeOrder:[KGBootExtensionStore orderWithUserIdentifiers:users] error:&error])
        [self showError:error.localizedDescription ?: KGLocalizedText(@"Could not save the load order.", nil)];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 0) {
        [self toggleOverrideFor:self.systemIDs[indexPath.row]];
    } else if (indexPath.section == 1 && self.userIDs.count) {
        NSString *identifier = self.userIDs[indexPath.row];
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:identifier
            message:[NSString stringWithFormat:@"%@\n%@", KGLocalizedText(@"User extension", nil),
                     [KGBootExtensionStore inspectUser:identifier][@"error"] ?: @""]
            preferredStyle:UIAlertControllerStyleActionSheet];
        __weak typeof(self) weakSelf = self;
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Delete", nil)
            style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                [KGBootExtensionStore deleteExtension:identifier];
                [weakSelf reloadData];
            }]];
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Cancel", nil)
            style:UIAlertActionStyleCancel handler:nil]];
        alert.popoverPresentationController.sourceView = self.view;
        alert.popoverPresentationController.sourceRect = [tableView rectForRowAtIndexPath:indexPath];
        [self presentViewController:alert animated:YES completion:nil];
    }
}

- (void)setEditing:(BOOL)editing animated:(BOOL)animated {
    [super setEditing:editing animated:animated];
    [self.tableView setEditing:editing animated:animated];
}

- (void)systemSwitchChanged:(UISwitch *)sender {
    NSString *identifier = self.systemIDs[sender.tag];
    if (sender.isOn) {
        if ([self.userIDs containsObject:identifier]) return;
        sender.on = NO;
        self.pendingOverrideID = identifier;
        [self pickDylibForOverride:identifier];
    } else {
        if (![self.userIDs containsObject:identifier]) return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:
            KGLocalizedText(@"Remove override?", nil)
            message:identifier preferredStyle:UIAlertControllerStyleAlert];
        __weak typeof(self) weakSelf = self;
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Cancel", nil)
            style:UIAlertActionStyleCancel handler:^(__unused UIAlertAction *action) { [weakSelf reloadData]; }]];
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Remove", nil)
            style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                [KGBootExtensionStore deleteExtension:identifier];
                [weakSelf reloadData];
            }]];
        [self presentViewController:alert animated:YES completion:nil];
    }
}
- (void)toggleOverrideFor:(NSString *)identifier {
    if ([self.userIDs containsObject:identifier]) {
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:
            KGLocalizedText(@"Remove override?", nil)
            message:identifier preferredStyle:UIAlertControllerStyleAlert];
        __weak typeof(self) weakSelf = self;
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Cancel", nil)
            style:UIAlertActionStyleCancel handler:nil]];
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Remove", nil)
            style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) {
                [KGBootExtensionStore deleteExtension:identifier];
                [weakSelf reloadData];
            }]];
        [self presentViewController:alert animated:YES completion:nil];
    } else {
        [self pickDylibForOverride:identifier];
    }
}
- (void)safeModeChanged:(UISwitch *)sender {
    [KGBootExtensionStore setSafeMode:sender.isOn];
    [self showNotice:KGLocalizedText(@"Safe mode", nil)
             message:(sender.isOn ? KGLocalizedText(@"User extensions will be skipped on the next launch.", nil)
                                  : KGLocalizedText(@"User extensions will load on the next launch.", nil))];
}

- (void)addExtension:(id)sender {
    self.pendingOverrideID = nil;
    [self pickDylibForOverride:nil];
}
- (void)pickDylibForOverride:(NSString *)overrideID {
    if (self.installing) return;
    self.pendingOverrideID = overrideID;
    UTType *type = [UTType typeWithFilenameExtension:@"dylib"] ?: UTTypeData;
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[type] asCopy:NO];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url || self.installing) return;
    NSString *overrideID = self.pendingOverrideID;
    self.pendingOverrideID = nil;
    self.installing = YES;
    self.navigationItem.prompt = KGLocalizedText(@"Adding extension…", nil);
    self.view.userInteractionEnabled = NO;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSError *error = nil;
        BOOL ok = [KGBootExtensionStore installDylibAtURL:url overrideID:overrideID error:&error];
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) self = weakSelf;
            if (!self) return;
            self.installing = NO;
            self.navigationItem.prompt = nil;
            self.view.userInteractionEnabled = YES;
            [self reloadData];
            if (!ok) [self showError:error.localizedDescription ?: KGLocalizedText(@"Could not add the extension.", nil)];
            else [self showNotice:KGLocalizedText(@"Extension added", nil)
                          message:KGLocalizedText(@"Restart KAGURA to apply.", nil)];
        });
    });
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    self.pendingOverrideID = nil;
    [self reloadData];
}
- (void)showError:(NSString *)message {
    [self showNotice:KGLocalizedText(@"Error", nil) message:message];
}
- (void)showNotice:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message
                                                             preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
