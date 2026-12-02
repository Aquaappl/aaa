#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// A tweak that only needs the home surface can install its gesture without the
// system home controller. KAGURA builds the home itself, so this is the
// supported attach point for launchers and effects that hook
// SBHomeScreenViewController.viewDidAppear:.
@interface KGHomeSurfaceAdapter : NSObject
+ (instancetype)sharedAdapter;
/// The live home view (SBRootFolderView), or nil before the home exists.
@property (nonatomic, readonly, nullable) UIView *homeView;
/// The live SBHIconManager, or nil before the home exists.
@property (nonatomic, readonly, nullable) id iconManager;
/// Adds the view to the home view and sizes it to the home bounds.
/// Returns NO when the home does not exist yet.
- (BOOL)attachToHomeView:(UIView *)view;
/// Removes every view registered with attachToHomeView:.
- (void)detachView:(UIView *)view;
@end

NS_ASSUME_NONNULL_END
