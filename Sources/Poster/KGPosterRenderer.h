#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Renders PosterBoard `.tendies` posters (LayeredAnimation wallpapers) into a
/// UIImage by rebuilding their CAML layer trees with ordinary CALayers.
///
/// A descriptor's `versions/N/contents/<name>.wallpaper/Wallpaper.plist` names
/// three `.ca` bundles (background / foreground / floating). Each bundle holds
/// `main.caml` — an XML serialization of a Core Animation layer tree — plus the
/// image assets its `<contents>` elements reference. v1 renders the static
/// composite (background + foreground); the floating layer is returned
/// separately because it belongs above the icon grid.
@interface KGPosterRenderer : NSObject

/// Render the first layered wallpaper found in a descriptor directory.
/// `canvas` is the target screen size (points); content aspect-fills it.
/// `outFloating` receives the rendered floating layer (nil when absent).
+ (nullable UIImage *)renderPosterInDescriptorAtURL:(NSURL *)descriptorURL
                                             canvas:(CGSize)canvas
                                             outFloating:(NSURL *_Nullable *_Nullable)outFloating
                                             error:(NSError **)error;

+ (nullable CALayer *)loadAnimationBundleNamed:(NSString *)name
                                             inContentsURL:(NSURL *)contentsURL;

/// Activate authored Locked -> Unlock transitions using Apple's state engine.
+ (void)activatePosterLayer:(CALayer *)layer;

/// Drive an authored state (e.g. Locked / Unlock) on a parsed poster layer.
+ (void)applyState:(NSString *)stateName toLayer:(CALayer *)layer;

@end

NS_ASSUME_NONNULL_END
