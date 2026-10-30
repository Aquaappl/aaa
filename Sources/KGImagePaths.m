#import "KGImagePaths.h"
#import "KGSupportLibrary.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <limits.h>

static NSString *gImageGuestPath;
static KGImagePathMapper gImagePathMapper;
static _Thread_local BOOL gDecodingFileData;

static NSString *KGGuestImagePath(NSString *path) {
    if (!path.length) return path;
    NSString *staged = gImageGuestPath.length ? KGStagedPreferenceResourcePath(path, gImageGuestPath) : nil;
    if (staged && [NSFileManager.defaultManager fileExistsAtPath:staged]) return staged;
    char buffer[PATH_MAX];
    const char *mapped = gImagePathMapper ? gImagePathMapper(path.fileSystemRepresentation, buffer, sizeof(buffer), 0) : NULL;
    return mapped ? [NSString stringWithUTF8String:mapped] : path;
}

static UIImage *KGImageFromFileData(NSString *path) {
    if (!path.length || gDecodingFileData) return nil;
    gDecodingFileData = YES;
    @try {
        // File-based UIKit decoders may open through unhooked shared-cache APIs.
        // Foundation's virtual filesystem reader already understands the host
        // namespace; decode its real bytes, never substitute a placeholder.
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data.length) return nil;
        NSString *stem = path.lastPathComponent.stringByDeletingPathExtension;
        CGFloat scale = [stem hasSuffix:@"@3x"] ? 3 : [stem hasSuffix:@"@2x"] ? 2 : 1;
        return [UIImage imageWithData:data scale:scale];
    } @finally { gDecodingFileData = NO; }
}

@interface UIImage (KGGuestPaths)
- (instancetype)kg_guest_initWithContentsOfFile:(NSString *)path __attribute__((objc_method_family(init)));
+ (UIImage *)kg_guest_imageWithContentsOfFile:(NSString *)path;
@end
@implementation UIImage (KGGuestPaths)
- (instancetype)kg_guest_initWithContentsOfFile:(NSString *)path {
    NSString *resolved = KGGuestImagePath(path);
    self = [self kg_guest_initWithContentsOfFile:resolved];
    if (self) return self;
    return (id)KGImageFromFileData(resolved);
}
+ (UIImage *)kg_guest_imageWithContentsOfFile:(NSString *)path {
    NSString *resolved = KGGuestImagePath(path);
    UIImage *image = [self kg_guest_imageWithContentsOfFile:resolved];
    if (!image) image = KGImageFromFileData(resolved);
    if (getenv("KAGURA_SB_STATE") && [path hasPrefix:@"/var/jb/"]) {
        static int logged;
        if (logged++ < 12) NSLog(@"[image-path] %@ -> %@ decoded=%d", path, resolved, image != nil);
    }
    return image;
}
@end

void KGImagePathsStart(NSString *guestPath, KGImagePathMapper mapper) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gImageGuestPath = [guestPath copy];
        gImagePathMapper = mapper;
        Method original = class_getInstanceMethod(UIImage.class, @selector(initWithContentsOfFile:));
        Method replacement = class_getInstanceMethod(UIImage.class, @selector(kg_guest_initWithContentsOfFile:));
        if (original && replacement) method_exchangeImplementations(original, replacement);
        original = class_getClassMethod(UIImage.class, @selector(imageWithContentsOfFile:));
        replacement = class_getClassMethod(UIImage.class, @selector(kg_guest_imageWithContentsOfFile:));
        if (original && replacement) method_exchangeImplementations(original, replacement);
    });
}
