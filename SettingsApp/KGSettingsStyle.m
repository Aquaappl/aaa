#import "KGSettingsStyle.h"

UIImage *KGStockSettingsIcon(NSString *systemName, UIColor *color) {
    CGSize size = CGSizeMake(29, 29);
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        UIBezierPath *tile = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(0, 0, size.width, size.height)
                                                           cornerRadius:7];
        [color setFill];
        [tile fill];
        UIImage *glyph = [UIImage systemImageNamed:systemName
                                withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:16
                                                                                                  weight:UIImageSymbolWeightSemibold]];
        glyph = [glyph imageWithTintColor:UIColor.whiteColor renderingMode:UIImageRenderingModeAlwaysOriginal];
        CGRect glyphRect = CGRectMake((size.width - glyph.size.width) / 2.0,
                                      (size.height - glyph.size.height) / 2.0,
                                      glyph.size.width, glyph.size.height);
        [glyph drawInRect:glyphRect];
    }];
}

void KGStyleSettingsTable(UITableViewController *controller) {
    UITableView *table = controller.tableView;
    table.backgroundColor = UIColor.systemGroupedBackgroundColor;
    table.separatorColor = UIColor.separatorColor;
    table.separatorInset = UIEdgeInsetsMake(0, 52, 0, 0);
    table.rowHeight = UITableViewAutomaticDimension;
    table.estimatedRowHeight = 50;
    controller.navigationController.navigationBar.prefersLargeTitles = YES;
    controller.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    controller.navigationController.navigationBar.tintColor = UIColor.systemBlueColor;
}
