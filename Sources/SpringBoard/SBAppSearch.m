// Only Escapist's application list participates. System Spotlight has a device-wide index.
#import "SpringBoard.h"

@interface EKAppSearch : UITableViewController <UISearchResultsUpdating>
@property (strong) UISearchController *search;
@property (copy) NSArray<SBApplication *> *matches;
@end

@implementation EKAppSearch
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"] ? @"アプリを検索" : @"Search Apps";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCancel target:self action:@selector(cancel)];
    self.search = [[UISearchController alloc] initWithSearchResultsController:nil];
    self.search.searchResultsUpdater = self;
    self.search.obscuresBackgroundDuringPresentation = NO;
    self.search.searchBar.placeholder = self.title;
    self.navigationItem.searchController = self.search;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.definesPresentationContext = YES;
    [self updateSearchResultsForSearchController:self.search];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    self.search.active = YES;
    dispatch_async(dispatch_get_main_queue(), ^{ [self.search.searchBar becomeFirstResponder]; });
}
- (void)cancel {
    self.search.active = NO;
    [self.navigationController dismissViewControllerAnimated:YES completion:nil];
}
- (void)updateSearchResultsForSearchController:(UISearchController *)controller {
    NSString *query = [controller.searchBar.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSMutableArray *rows = [NSMutableArray array];
    for (SBApplication *app in SBApplicationController.sharedInstance.allApplications) {
        if (!app.hidden && (!query.length || [app.displayName localizedStandardContainsString:query] ||
                            [app.bundleIdentifier localizedStandardContainsString:query])) [rows addObject:app];
    }
    self.matches = [rows sortedArrayUsingComparator:^NSComparisonResult(SBApplication *a, SBApplication *b) {
        return [a.displayName localizedStandardCompare:b.displayName];
    }];
    [self.tableView reloadData];
}
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section { return self.matches.count; }
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"app"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"app"];
    SBApplication *app = self.matches[ip.row];
    UIListContentConfiguration *c = cell.defaultContentConfiguration;
    c.text = app.displayName;
    c.secondaryText = app.bundleIdentifier;
    c.image = app.iconImage;
    c.imageProperties.maximumSize = CGSizeMake(40,40);
    c.imageProperties.cornerRadius = 9;
    cell.contentConfiguration = c;
    return cell;
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    SBApplication *app = self.matches[ip.row];
    self.search.active = NO;
    [self.navigationController dismissViewControllerAnimated:YES completion:^{
        [SBIconController.sharedInstance launchApplication:app];
    }];
}
@end

void EKShowAppSearch(UIViewController *home) {
    if (home.presentedViewController) return;
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[EKAppSearch new]];
    [home presentViewController:nav animated:YES completion:nil];
}
