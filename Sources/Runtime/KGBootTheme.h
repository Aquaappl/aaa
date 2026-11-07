#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Bootloader visual language: black, off-white and one vermilion accent.
@interface KGBootTheme : NSObject

+ (UIColor *)background;
+ (UIColor *)text;
+ (UIColor *)muted;
+ (UIColor *)accent;
+ (UIColor *)accentText;
+ (UIColor *)separator;
+ (UIColor *)rowHighlight;

+ (UIFont *)displayFont:(CGFloat)size;
+ (UIFont *)sectionFont;
+ (UIFont *)titleFont;
+ (UIFont *)subtitleFont;
+ (UIFont *)statusValueFont;
+ (UIFont *)smallFont;

+ (NSAttributedString *)sectionTitle:(NSString *)text;
+ (NSAttributedString *)tracked:(NSString *)text font:(UIFont *)font color:(UIColor *)color tracking:(CGFloat)tracking;
+ (UIImage *)iconNamed:(NSString *)name;
+ (UIView *)hairline;

@end

NS_ASSUME_NONNULL_END
