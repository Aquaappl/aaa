#import <Foundation/Foundation.h>

/// Install lazy class dependency resolution for support dylibs already bundled
/// with this guest. Does not inspect or inject the host's tweak directories.
void KGGuestSupportLoaderStart(NSString *guestPath);
