#ifndef KAGURAThemeAPI_h
#define KAGURAThemeAPI_h

#import <UIKit/UIKit.h>

// Version 1: SnowBoard preference lookup, square-corner repair and icon masking.
// The extension is loaded before the tweak loader; the host calls these
// functions while configuring SBIconImageView. If the extension is absent the
// host leaves the artwork untouched.
typedef struct KAGURAThemeAPI {
    int version;
    CGFloat (*radiusRatio)(void);
    UIImage *(*squareFilledIcon)(UIImage *image);
    UIImage *(*maskIcon)(UIImage *image, CGFloat ratio);
} KAGURAThemeAPI;

// Exported by the kagura-theme extension.
const KAGURAThemeAPI *kagura_theme_api(void);

#endif
