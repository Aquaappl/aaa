#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// A Settings.app-style rounded icon tile (white glyph on a colored square).
UIImage *KGStockSettingsIcon(NSString *systemName, UIColor *color);

/// Apply the common grouped-table appearance used by the Settings guest.
void KGStyleSettingsTable(UITableViewController *controller);

NS_ASSUME_NONNULL_END
