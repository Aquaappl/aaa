// Escapist — "Move and Scale" for a new wallpaper: the picture fills the screen and is dragged and
// pinched into place, then the part on the screen becomes the wallpaper.
//
// iOS's own editor (the Photos poster editor in PhotosPosterUI) is not used: it runs only as a poster
// extension that PosterBoard hosts through a FrontBoard editing scene (PosterKit's PREditor is made
// from that scene), and it reads the photo through Photos' private entitlements; neither exists inside
// an app. This screen is Escapist's own (an exception to "no look-alikes" in CLAUDE.md §2, asked for
// by the user on 2026-12-08), kept as plain as iOS's old Move and Scale.
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKWallpaperEditorViewController : UIViewController
/// `done` gets the picture as the screen shows it (screen size × scale), or nil when cancelled.
- (instancetype)initWithImage:(UIImage *)image done:(void (^)(UIImage *_Nullable wallpaper))done;
@end

NS_ASSUME_NONNULL_END
