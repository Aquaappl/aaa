#import "KGBootTheme.h"

@implementation KGBootTheme

+ (UIColor *)background { return UIColor.blackColor; }
+ (UIColor *)text { return [UIColor colorWithRed:0.949 green:0.929 blue:0.894 alpha:1.0]; }
+ (UIColor *)muted { return [UIColor colorWithWhite:0.604 alpha:1.0]; }
+ (UIColor *)accent { return [UIColor colorWithRed:0.886 green:0.282 blue:0.184 alpha:1.0]; }
+ (UIColor *)accentText { return [UIColor colorWithRed:1.0 green:0.420 blue:0.290 alpha:1.0]; }
+ (UIColor *)separator { return [UIColor colorWithWhite:0.16 alpha:1.0]; }
+ (UIColor *)rowHighlight { return [UIColor colorWithWhite:0.08 alpha:1.0]; }

+ (UIFont *)displayFont:(CGFloat)size {
    UIFont *font = [UIFont fontWithName:@"MontserratAlternates-Light" size:size];
    if (!font) font = [UIFont systemFontOfSize:size weight:UIFontWeightLight];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleLargeTitle] scaledFontForFont:font];
}
+ (UIFont *)sectionFont {
    UIFont *font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleCaption1] scaledFontForFont:font];
}
+ (UIFont *)titleFont {
    UIFont *font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleBody] scaledFontForFont:font];
}
+ (UIFont *)subtitleFont {
    UIFont *font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleFootnote] scaledFontForFont:font];
}
+ (UIFont *)statusValueFont {
    UIFont *font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleSubheadline] scaledFontForFont:font];
}
+ (UIFont *)smallFont {
    UIFont *font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];
    return [[UIFontMetrics metricsForTextStyle:UIFontTextStyleCaption1] scaledFontForFont:font];
}

+ (NSAttributedString *)tracked:(NSString *)text font:(UIFont *)font color:(UIColor *)color tracking:(CGFloat)tracking {
    NSMutableParagraphStyle *paragraph = [NSMutableParagraphStyle new];
    paragraph.lineBreakMode = NSLineBreakByWordWrapping;
    return [[NSAttributedString alloc] initWithString:text ?: @"" attributes:@{
        NSFontAttributeName: font,
        NSForegroundColorAttributeName: color,
        NSKernAttributeName: @(tracking),
        NSParagraphStyleAttributeName: paragraph,
    }];
}
+ (NSAttributedString *)sectionTitle:(NSString *)text {
    return [self tracked:[text uppercaseString] font:[self sectionFont] color:[self accentText] tracking:1.6];
}
+ (UIImage *)iconNamed:(NSString *)name {
    UIImageConfiguration *configuration = [UIImageSymbolConfiguration configurationWithPointSize:19
        weight:UIImageSymbolWeightRegular];
    return [[UIImage systemImageNamed:name withConfiguration:configuration]
        imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate];
}
+ (UIView *)hairline {
    UIView *view = [UIView new];
    view.backgroundColor = [self separator];
    view.translatesAutoresizingMaskIntoConstraints = NO;
    [view.heightAnchor constraintEqualToConstant:1.0 / UIScreen.mainScreen.scale].active = YES;
    return view;
}

@end
