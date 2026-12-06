//
//  DONavigationController.h
//  Dopamine
//
//  Created by tomt000 on 04/01/2024.
//

#import <UIKit/UIKit.h>
#import "UIImage+Blur.h"
#import "DOMainViewController.h"
#import "Transition/DOModalTransitionScale.h"
#import "Transition/DOModalTransitionPush.h"

NS_ASSUME_NONNULL_BEGIN

@interface DONavigationController : UINavigationController <UINavigationControllerDelegate>

// Escapist: the frame a child gets inside a view with these bounds (the transitions set it; see the .m).
- (CGRect)ek_frameForViewController:(UIViewController *)vc inBounds:(CGRect)bounds;
@end

NS_ASSUME_NONNULL_END
