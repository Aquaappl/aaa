#import <Foundation/Foundation.h>

/// Refresh a host-owned compatibility symlink after app relocation. Existing
/// regular files/directories are never removed or overwritten.
BOOL KGRefreshHostLink(NSString *link, NSString *target, NSError **error);
