// Immutable geometry computed in a separate guest. All UI stays in EKSwitcherView.
#import <UIKit/UIKit.h>

@interface EKNativeDeck : NSObject
+ (void)requestSize:(CGSize)size count:(NSUInteger)count ready:(void (^)(EKNativeDeck *))ready;
- (BOOL)placeIndex:(NSUInteger)index count:(NSUInteger)count focus:(CGFloat)focus
            center:(CGFloat *)x scale:(CGFloat *)scale titleAlpha:(CGFloat *)alpha;
@end
