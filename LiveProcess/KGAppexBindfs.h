//
//  KGAppexBindfs.h
//  KAGURA
//
//  App-extension-side bindfs. The host maps /var/jb and /Applications into its own
//  Documents/bindfs tree; the guest runs in LiveProcess.appex, whose sandbox does not
//  inherit those hooks. This installs the same mapping in the extension, pointing at
//  the host bindfs through a security-scoped bookmark.
//
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// root: host <container>/Documents/bindfs (resolved bookmark).
// home: extension container HOME (getenv("HOME")).
// dataUUID: simulated guest data container name (e.g. SileoData).
void KGAppexBindfsStart(NSString *root, NSString *home, NSString *dataUUID);

// hostHome: the host app's container (the one behind "lcHomePath"). Paths inside
// it are never remapped into the simulated guest container, so settings writes
// (wallpaper, home layout) land where the host reads them.
void KGAppexBindfsSetHostHome(NSString *hostHome);

// Diagnostics / explicit mapping for the extension-side exec path.
const char *KGAppexBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
const char *KGAppexBindfsRoot(void);
void KGAppexBindfsRebind(void);

NS_ASSUME_NONNULL_END
