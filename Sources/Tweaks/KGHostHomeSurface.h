#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// Home surface a tweak can use without the system home controller. KAGURA
// builds the home itself, so a tweak that hooks SBHomeScreenViewController
// never sees it; these accessors expose the live objects instead. They are
// implemented by the host binary (main.m) and resolved at run time, so this
// header is safe to include from both the host and the tweak loader.
UIView * _Nullable KGHostHomeSurfaceView(void);
id _Nullable KGHostHomeSurfaceIconManager(void);

NS_ASSUME_NONNULL_END
