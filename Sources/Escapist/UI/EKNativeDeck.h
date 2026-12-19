// In-process SpringBoard presentation components. The inputs are Escapist's snapshots.
#import <UIKit/UIKit.h>

@interface EKNativeDeck : NSObject
+ (instancetype)beginWithBounds:(CGRect)bounds count:(NSUInteger)count;
- (UIScrollView *)scrollView:(CGRect)frame;
- (UIView *)pageWithContent:(UIView *)content;
- (BOOL)placeIndex:(NSUInteger)index count:(NSUInteger)count focus:(CGFloat)focus
            center:(CGFloat *)x scale:(CGFloat *)scale titleAlpha:(CGFloat *)alpha;
- (void)finish;
@end
