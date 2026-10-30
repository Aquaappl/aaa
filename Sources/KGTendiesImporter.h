#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Imports PosterBoard `.tendies` wallpapers (zip archives of poster descriptor
/// folders) into KAGURA's own poster store, where the in-process PosterKit
/// renderer can display them on the KAGURA home wallpaper. The system poster
/// store is never touched.
///
/// Format notes (community format): a .tendies is a zip whose top level holds
/// `descriptor(s)` / `ordered-descriptor(s)` (CollectionsPoster extension),
/// `video-descriptor(s)` (PhotosPosterProvider extension), or a `container`
/// directory holding `Library/Application Support/PRBPosterExtensionDataStore/
/// 61/Extensions/<ext>/descriptors`. Descriptor identifiers must be randomized
/// per import to avoid collisions in the store.
@interface KGTendiesImporter : NSObject

/// KAGURA-side poster store root (`Documents/Library/KAGURA/Posters/descriptors`).
/// Created on first access.
+ (NSURL *)posterStoreDirectory;

/// Import a .tendies file. `done` receives a human-readable summary on success
/// or an error message on failure (both on an arbitrary queue).
+ (void)importTendiesAtURL:(NSURL *)url
                completion:(void (^)(NSString *_Nullable summary, NSString *_Nullable error))done;

@end

NS_ASSUME_NONNULL_END
