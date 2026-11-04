#import "KGHomeCatalogUI.h"

// Deliberately public UIKit only: private SBH controller names do not establish a
// safe initializer, lifecycle, or embedding contract. This is not system Spotlight.
static NSString *KGString(id value) {
    return [value isKindOfClass:NSString.class] ? value : @"";
}

static NSArray<NSDictionary *> *KGLocalApps(NSArray *input) {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    for (id value in input) {
        if (![value isKindOfClass:NSDictionary.class]) continue;
        NSString *identifier = KGString(value[@"id"]);
        NSString *path = [KGString(value[@"path"]) stringByStandardizingPath];
        // Never enumerate the device, and never expose Apple/device system apps.
        if (!identifier.length || [identifier.lowercaseString hasPrefix:@"com.apple."] ||
            !path.isAbsolutePath || ![path.pathExtension.lowercaseString isEqualToString:@"app"] ||
            [path hasPrefix:@"/System/"] || [path hasPrefix:@"/Applications/"] ||
            [seen containsObject:identifier]) continue;
        NSDictionary *info = [value[@"info"] isKindOfClass:NSDictionary.class] ? value[@"info"] : @{};
        NSBundle *bundle = [NSBundle bundleWithPath:path];
        NSString *name = KGString(bundle.localizedInfoDictionary[@"CFBundleDisplayName"]);
        if (!name.length) name = KGString(value[@"name"]);
        if (!name.length) name = KGString(info[@"CFBundleDisplayName"]);
        if (!name.length) name = KGString(info[@"CFBundleName"]);
        if (!name.length) name = identifier;
        [seen addObject:identifier];
        [result addObject:@{@"id": identifier, @"name": name, @"path": path, @"info": [info copy]}];
    }
    return [result sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSComparisonResult order = [a[@"name"] localizedStandardCompare:b[@"name"]];
        return order == NSOrderedSame ? [a[@"id"] compare:b[@"id"]] : order;
    }];
}

static UIImage *KGAppIcon(NSDictionary *record) {
    NSDictionary *info = record[@"info"];
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (NSString *key in @[@"CFBundleIcons~ipad", @"CFBundleIcons"]) {
        id icons = info[key];
        id primary = [icons isKindOfClass:NSDictionary.class] ? icons[@"CFBundlePrimaryIcon"] : nil;
        id files = [primary isKindOfClass:NSDictionary.class] ? primary[@"CFBundleIconFiles"] : nil;
        if ([files isKindOfClass:NSArray.class]) for (id name in files)
            if (KGString(name).length) [names addObject:name];
        NSString *asset = [primary isKindOfClass:NSDictionary.class] ? KGString(primary[@"CFBundleIconName"]) : @"";
        if (asset.length) [names addObject:asset];
    }
    id files = info[@"CFBundleIconFiles"];
    if ([files isKindOfClass:NSArray.class]) for (id name in files)
        if (KGString(name).length) [names addObject:name];
    if (KGString(info[@"CFBundleIconFile"]).length) [names addObject:info[@"CFBundleIconFile"]];
    NSString *root = record[@"path"];
    NSBundle *bundle = [NSBundle bundleWithPath:root];
    for (NSString *name in names.reverseObjectEnumerator) {
        // Metadata only: no guessed asset names, recursive scans, or private icon ABI.
        if (name.isAbsolutePath || [name.pathComponents containsObject:@".."] || name.length > 256) continue;
        UIImage *image = bundle ? [UIImage imageNamed:name inBundle:bundle compatibleWithTraitCollection:nil] : nil;
        if (image) return image;
        NSString *base = [root stringByAppendingPathComponent:name];
        NSArray *candidates = name.pathExtension.length ? @[base] :
            @[[base stringByAppendingString:@"@3x.png"], [base stringByAppendingString:@"@2x.png"],
              [base stringByAppendingString:@".png"]];
        for (NSString *candidate in candidates) {
            image = [UIImage imageWithContentsOfFile:candidate];
            if (image) return image;
        }
    }
    return [UIImage systemImageNamed:@"app"];
}

@interface KGHomeCatalogController : UITableViewController <UISearchResultsUpdating>
@property(nonatomic, copy) NSArray<NSDictionary *> *apps;
@property(nonatomic, copy) void (^launch)(NSString *);
@property(nonatomic) BOOL library;
@property(nonatomic, strong) UISearchController *catalogSearch;
@property(nonatomic, strong) UISegmentedControl *mode;
@property(nonatomic, copy) NSArray<NSString *> *sectionNames;
@property(nonatomic, copy) NSArray<NSArray *> *rows;
@property(nonatomic, copy) NSString *folder;
@property(nonatomic, strong) NSCache *icons;
@end

@implementation KGHomeCatalogController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = self.folder ?: (self.library ? @"KAGURA App Library" : @"KAGURA App Search");
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 72;
    self.tableView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    // iOS 27 places the navigation search field at the bottom; reserve room so
    // the last app row and the section footer are not hidden under it.
    UIEdgeInsets catalogInsets = self.tableView.contentInset;
    catalogInsets.bottom = 232;
    self.tableView.contentInset = catalogInsets;
    self.tableView.verticalScrollIndicatorInsets = catalogInsets;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemCancel target:self action:@selector(close)];
    self.catalogSearch = [[UISearchController alloc] initWithSearchResultsController:nil];
    self.catalogSearch.searchResultsUpdater = self;
    self.catalogSearch.obscuresBackgroundDuringPresentation = NO;
    self.catalogSearch.searchBar.placeholder = @"App name or bundle ID";
    self.catalogSearch.searchBar.accessibilityLabel = @"Search local KAGURA apps";
    self.navigationItem.searchController = self.catalogSearch;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.definesPresentationContext = YES;
    self.icons = [NSCache new];
    self.icons.countLimit = 80;
    if (self.library && !self.folder) {
        self.mode = [[UISegmentedControl alloc] initWithItems:@[@"All apps", @"Categories"]];
        self.mode.selectedSegmentIndex = 0;
        self.mode.accessibilityLabel = @"Library organization";
        [self.mode addTarget:self action:@selector(rebuild) forControlEvents:UIControlEventValueChanged];
        UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 320, 60)];
        [header addSubview:self.mode];
        self.mode.translatesAutoresizingMaskIntoConstraints = NO;
        [NSLayoutConstraint activateConstraints:@[
            [self.mode.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:16],
            [self.mode.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-16],
            [self.mode.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
            [self.mode.heightAnchor constraintGreaterThanOrEqualToConstant:44]]];
        self.tableView.tableHeaderView = header;
    }
    [self rebuild];
}
- (void)close {
    [[NSNotificationCenter defaultCenter] postNotificationName:@"KGHomeCatalogDidCloseNotification" object:self];
    [self.navigationController dismissViewControllerAnimated:!UIAccessibilityIsReduceMotionEnabled() completion:nil];
}
- (void)updateSearchResultsForSearchController:(UISearchController *)searchController {
    [self rebuild];
}
- (BOOL)showFolders {
    return self.library && !self.folder && self.mode.selectedSegmentIndex == 1 &&
        !self.catalogSearch.searchBar.text.length;
}
- (void)rebuild {
    NSString *query = [self.catalogSearch.searchBar.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSMutableArray *matching = [NSMutableArray array];
    for (NSDictionary *app in self.apps) {
        if (!query.length || [app[@"name"] localizedStandardContainsString:query] ||
            [app[@"id"] localizedStandardContainsString:query]) [matching addObject:app];
    }
    NSMutableDictionary<NSString *, NSMutableArray *> *groups = [NSMutableDictionary dictionary];
    BOOL folders = [self showFolders];
    UILocalizedIndexedCollation *collation = UILocalizedIndexedCollation.currentCollation;
    for (NSDictionary *app in matching) {
        NSString *key;
        if (folders) {
            // Show only publisher-provided category metadata, never inferred categories.
            key = KGString(app[@"info"][@"LSApplicationCategoryType"]);
            if (!key.length) key = @"Other";
        } else {
            NSInteger index = [collation sectionForObject:app[@"name"] collationStringSelector:@selector(description)];
            key = collation.sectionTitles[index];
        }
        if (!groups[key]) groups[key] = [NSMutableArray array];
        [groups[key] addObject:app];
    }
    NSMutableArray *titles = [NSMutableArray array];
    if (folders) [titles addObjectsFromArray:[groups.allKeys sortedArrayUsingSelector:@selector(localizedStandardCompare:)]];
    else for (NSString *title in collation.sectionTitles) if (groups[title]) [titles addObject:title];
    NSMutableArray *rows = [NSMutableArray array];
    if (folders && titles.count) {
        NSMutableArray *folderRows = [NSMutableArray array];
        for (NSString *title in titles) [folderRows addObject:@{@"category": title, @"apps": groups[title]}];
        [rows addObject:folderRows];
        self.sectionNames = @[@"Publisher categories"];
    } else {
        for (NSString *title in titles) [rows addObject:groups[title]];
        self.sectionNames = titles;
    }
    self.rows = rows;
    UILabel *empty = [UILabel new];
    empty.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    empty.adjustsFontForContentSizeCategory = YES;
    empty.numberOfLines = 0;
    empty.textAlignment = NSTextAlignmentCenter;
    empty.textColor = UIColor.labelColor;
    empty.text = self.apps.count ? @"No matching apps.\nTry another name or bundle ID." :
        @"No local apps available.\nInstall an app in KAGURA to see it here.";
    self.tableView.backgroundView = matching.count ? nil : empty;
    [self.tableView reloadData];
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return self.rows.count; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return self.rows[section].count; }
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section { return self.sectionNames[section]; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"CatalogApp"];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"CatalogApp"];
    NSDictionary *record = self.rows[indexPath.section][indexPath.row];
    BOOL folder = record[@"category"] != nil;
    cell.textLabel.text = folder ? record[@"category"] : record[@"name"];
    cell.detailTextLabel.text = folder ? [NSString stringWithFormat:@"%lu apps", (unsigned long)[record[@"apps"] count]] : record[@"id"];
    cell.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory = YES;
    cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    cell.textLabel.numberOfLines = 0;
    cell.detailTextLabel.numberOfLines = 0;
    cell.textLabel.textColor = UIColor.labelColor;
    cell.detailTextLabel.textColor = UIColor.labelColor;
    UIImage *icon = folder ? [UIImage systemImageNamed:@"folder"] : [self.icons objectForKey:record[@"id"]];
    if (!icon && !folder) { icon = KGAppIcon(record); if (icon) [self.icons setObject:icon forKey:record[@"id"]]; }
    // Bound arbitrary publisher artwork to a 44pt canvas, not its source dimensions.
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(44, 44)];
    cell.imageView.image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        CGFloat scale = MIN(44 / MAX(icon.size.width, 1), 44 / MAX(icon.size.height, 1));
        CGSize size = CGSizeMake(icon.size.width * scale, icon.size.height * scale);
        [icon drawInRect:CGRectMake((44-size.width)/2, (44-size.height)/2, size.width, size.height)];
    }];
    cell.imageView.isAccessibilityElement = NO;
    cell.accessoryType = folder ? UITableViewCellAccessoryDisclosureIndicator : UITableViewCellAccessoryNone;
    cell.accessibilityTraits = UIAccessibilityTraitButton;
    cell.accessibilityHint = folder ? @"Shows apps in this category" : @"Launches this app in KAGURA";
    return cell;
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:NO];
    NSDictionary *record = self.rows[indexPath.section][indexPath.row];
    if (record[@"category"]) {
        KGHomeCatalogController *child = [[KGHomeCatalogController alloc] initWithStyle:UITableViewStyleInsetGrouped];
        child.apps = record[@"apps"];
        child.folder = record[@"category"];
        child.launch = self.launch;
        [self.navigationController pushViewController:child animated:!UIAccessibilityIsReduceMotionEnabled()];
    } else {
        void (^launch)(NSString *) = self.launch;
        NSString *identifier = record[@"id"];
        [[NSNotificationCenter defaultCenter] postNotificationName:@"KGHomeCatalogDidCloseNotification" object:self];
        [self.navigationController dismissViewControllerAnimated:!UIAccessibilityIsReduceMotionEnabled() completion:^{
            if (launch) launch(identifier);
        }];
    }
}
@end

static UIViewController *KGCreateCatalog(NSArray<NSDictionary *> *apps, void (^launch)(NSString *), BOOL library) {
    KGHomeCatalogController *controller = [[KGHomeCatalogController alloc] initWithStyle:UITableViewStyleInsetGrouped];
    controller.apps = KGLocalApps(apps);
    controller.launch = launch;
    controller.library = library;
    return [[UINavigationController alloc] initWithRootViewController:controller];
}
UIViewController *KGCreateHomeSearchController(NSArray<NSDictionary *> *apps, void (^launch)(NSString *)) {
    return KGCreateCatalog(apps, launch, NO);
}
UIViewController *KGCreateHomeLibraryController(NSArray<NSDictionary *> *apps, void (^launch)(NSString *)) {
    return KGCreateCatalog(apps, launch, YES);
}
