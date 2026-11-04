#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN
/// Main-thread factories. Present the returned navigation controller modally.
/// Input is a snapshot of local installed records: id, name, path, app, container, info.
/// Selection dismisses the modal, then invokes launch with the bundle identifier.
FOUNDATION_EXPORT UIViewController *KGCreateHomeSearchController(NSArray<NSDictionary *> *apps,
                                                               void (^ _Nullable launch)(NSString *bundleID));
FOUNDATION_EXPORT UIViewController *KGCreateHomeLibraryController(NSArray<NSDictionary *> *apps,
                                                                void (^ _Nullable launch)(NSString *bundleID));
NS_ASSUME_NONNULL_END
