#import "../../Sources/Runtime/KAGURAThemeAPI.h"
#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

// KAGURA theme policy, moved out of the host so it can be replaced without
// rebuilding the IPA. The host calls these functions from SBIconImageView.

static void KGThemeLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    const char *tmp = getenv("TMPDIR");
    if (!tmp) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/kagura-theme.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    NSString *line = [message stringByAppendingString:@"\n"];
    write(fd, line.UTF8String, line.length);
    close(fd);
}

static BOOL KGThemePrefBool(id value, BOOL *out) {
    if (![value isKindOfClass:NSNumber.class]) return NO;
    *out = [value boolValue];
    return YES;
}

static CGFloat KGThemeRatioFromPrefs(NSDictionary *prefs, const char *source) {
    if (![prefs isKindOfClass:NSDictionary.class]) return -1.0;
    NSDictionary *iconOptions = [prefs[@"IconOptions"] isKindOfClass:NSDictionary.class]
        ? prefs[@"IconOptions"] : prefs;
    BOOL enabled = YES;
    if (KGThemePrefBool(prefs[@"Enabled"] ?: iconOptions[@"Enabled"], &enabled) && !enabled)
        return -1.0;
    id themes = prefs[@"LoadedThemes"] ?: prefs[@"EnabledThemes"];
    BOOL hasTheme = [themes isKindOfClass:NSArray.class] && [themes count] > 0;
    BOOL customEnabled = NO;
    KGThemePrefBool(iconOptions[@"CustomCornerRadiusEnabled"] ?: prefs[@"CustomCornerRadiusEnabled"], &customEnabled);
    id customValue = iconOptions[@"CustomCornerRadius"] ?: prefs[@"CustomCornerRadius"];
    double custom = [customValue isKindOfClass:NSNumber.class] ? [customValue doubleValue] : 0.0;
    if (!hasTheme && !customEnabled) return -1.0;
    CGFloat ratio = customEnabled && custom > 0.0 ? (CGFloat)(custom / 60.0) : 0.225;
    KGThemeLog(@"[theme] radius source=%s customEnabled=%d value=%.2f ratio=%.3f",
               source, (int)customEnabled, custom, ratio);
    return ratio;
}

static NSDictionary *KGThemePrefsFromDisk(void) {
    NSString *home = NSHomeDirectory();
    NSArray<NSString *> *paths = @[
        [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/mobile/Library/Preferences/com.spark.snowboardprefs.plist"],
        [home stringByAppendingPathComponent:@"Documents/bindfs/var/mobile/Library/Preferences/com.spark.snowboardprefs.plist"],
        [home stringByAppendingPathComponent:@"Documents/bindfs/Library/Preferences/com.spark.snowboardprefs.plist"],
    ];
    NSDictionary *fallback = nil;
    for (NSString *path in paths) {
        NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:path];
        if (![prefs isKindOfClass:NSDictionary.class]) continue;
        if (prefs[@"CustomCornerRadius"] || prefs[@"CustomCornerRadiusEnabled"] ||
            [prefs[@"IconOptions"] isKindOfClass:NSDictionary.class])
            return prefs;
        if (!fallback) fallback = prefs;
    }
    return fallback;
}

static CGFloat KGThemeRadiusRatio(void) {
    static CGFloat ratio;
    static int computed;
    if (computed) return ratio;
    ratio = -1.0;
    @try {
        Class prefsClass = NSClassFromString(@"SnowBoardPreferencesManager");
        SEL getPref = sel_registerName("getPrefForKey:");
        if (prefsClass && [prefsClass respondsToSelector:getPref]) {
            id (^pref)(NSString *) = ^id(NSString *key) {
                @try { return ((id (*)(id, SEL, id))objc_msgSend)(prefsClass, getPref, key); }
                @catch (__unused NSException *e) { return nil; }
            };
            NSMutableDictionary *values = [NSMutableDictionary dictionary];
            id enabled = pref(@"Enabled"); if (enabled) values[@"Enabled"] = enabled;
            id themes = pref(@"LoadedThemes") ?: pref(@"EnabledThemes"); if (themes) values[@"LoadedThemes"] = themes;
            id customEnabled = pref(@"CustomCornerRadiusEnabled"); if (customEnabled) values[@"CustomCornerRadiusEnabled"] = customEnabled;
            id custom = pref(@"CustomCornerRadius"); if (custom) values[@"CustomCornerRadius"] = custom;
            ratio = KGThemeRatioFromPrefs(values, "prefs");
            if (ratio > 0.0) { computed = 1; return ratio; }
        }
        ratio = KGThemeRatioFromPrefs(KGThemePrefsFromDisk(), "disk");
        if (ratio > 0.0) computed = 1;
    } @catch (__unused NSException *e) {}
    return ratio;
}

static UIImage *KGThemeSquareFilledIcon(UIImage *image) {
    CGImageRef cg = image.CGImage;
    if (!cg) return image;
    size_t w = CGImageGetWidth(cg), h = CGImageGetHeight(cg);
    if (w < 4 || h < 4 || w > 4096 || h > 4096) return image;
    size_t rowBytes = w * 4;
    uint8_t *pixels = calloc(h, rowBytes);
    if (!pixels) return image;
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(pixels, w, h, 8, rowBytes, space,
        kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(space);
    if (!ctx) { free(pixels); return image; }
    CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)w, (CGFloat)h), cg);
    const size_t a = 3;
    uint8_t c00 = pixels[a], c10 = pixels[(w - 1) * 4 + a];
    uint8_t c01 = pixels[(h - 1) * rowBytes + a], c11 = pixels[(h - 1) * rowBytes + (w - 1) * 4 + a];
    if (c00 > 8 && c10 > 8 && c01 > 8 && c11 > 8) {
        CGContextRelease(ctx);
        free(pixels);
        return image;
    }
    uint8_t *rowFilled = calloc(h, 1);
    for (size_t y = 0; y < h; y++) {
        uint8_t *row = pixels + y * rowBytes;
        size_t left = w, right = 0;
        for (size_t x = 0; x < w; x++) {
            if (row[x * 4 + a] > 8) { if (left == w) left = x; right = x; }
        }
        if (left == w) continue;
        rowFilled[y] = 1;
        uint8_t *first = row + left * 4;
        uint8_t *last = row + right * 4;
        uint8_t firstColor[4] = { first[0], first[1], first[2], first[3] };
        uint8_t lastColor[4] = { last[0], last[1], last[2], last[3] };
        for (size_t x = 0; x < left; x++) {
            memcpy(row + x * 4, firstColor, 4);
            row[x * 4 + a] = 255;
        }
        for (size_t x = right + 1; x < w; x++) {
            memcpy(row + x * 4, lastColor, 4);
            row[x * 4 + a] = 255;
        }
    }
    size_t previous = SIZE_MAX;
    for (size_t y = 0; y < h; y++) {
        if (rowFilled[y]) { previous = y; continue; }
        if (previous != SIZE_MAX) memcpy(pixels + y * rowBytes, pixels + previous * rowBytes, rowBytes);
    }
    size_t next = SIZE_MAX;
    for (size_t y = h; y-- > 0; ) {
        if (rowFilled[y]) { next = y; continue; }
        if (next != SIZE_MAX) memcpy(pixels + y * rowBytes, pixels + next * rowBytes, rowBytes);
    }
    free(rowFilled);
    CGImageRef squared = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    free(pixels);
    if (!squared) return image;
    UIImage *result = [UIImage imageWithCGImage:squared scale:image.scale orientation:image.imageOrientation];
    CGImageRelease(squared);
    return result ?: image;
}

static UIImage *KGThemeMaskIcon(UIImage *image, CGFloat ratio) {
    if (ratio <= 0.0 || image.size.width < 2.0 || image.size.height < 2.0) return image;
    CGFloat w = image.size.width, h = image.size.height;
    CGFloat radius = MIN(ratio * w, h * 0.5);
    if (radius <= 0.5) return image;
    UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat defaultFormat];
    format.scale = image.scale;
    format.opaque = NO;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:image.size format:format];
    UIImage *masked = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(0, 0, w, h)
                                                           cornerRadius:radius];
        [path addClip];
        [image drawInRect:CGRectMake(0, 0, w, h)];
    }];
    return masked ?: image;
}

static const KAGURAThemeAPI gThemeAPI = {
    .version = 1,
    .radiusRatio = KGThemeRadiusRatio,
    .squareFilledIcon = KGThemeSquareFilledIcon,
    .maskIcon = KGThemeMaskIcon,
};

const KAGURAThemeAPI *kagura_theme_api(void) {
    return &gThemeAPI;
}
