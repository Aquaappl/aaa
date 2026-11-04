#import <Foundation/Foundation.h>

/// Refresh a host-owned compatibility symlink after app relocation. Existing
/// regular files/directories are never removed or overwritten.
BOOL KGRefreshHostLink(NSString *link, NSString *target, NSError **error);

/// Directory of the running host .app, derived from the process executable path
/// (not NSBundle, which guest bundle swaps can change). Nil if it is not inside a ".app".
NSString *KGHostAppBundlePathFromExecutable(NSString *executablePath);

/// Resolve the identifier of the LiveProcess extension embedded in the given host app
/// bundle by reading <app>/PlugIns/LiveProcess.appex/Info.plist. The extension's
/// identifier must be the host's own CFBundleIdentifier plus a "." suffix, so an
/// extension of another installed app (developer build vs. re-signed copy) is never
/// chosen. There is no fallback: failure returns nil and sets `error`.
NSString *KGResolveLiveProcessExtensionIdentifier(NSString *hostAppPath, NSString **hostIdentifier, NSError **error);
