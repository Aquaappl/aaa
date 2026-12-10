// Escapist — Move and Scale for a new wallpaper (see the header).
#import "EKWallpaperEditorViewController.h"
#import "../Kernel/EKLog.h"

@interface EKWallpaperEditorViewController () <UIScrollViewDelegate>
@end

@implementation EKWallpaperEditorViewController {
    UIImage *_image;
    void (^_done)(UIImage *);
    UIScrollView *_scroll;
    UIImageView *_imageView;
    UILabel *_title;
    UIButton *_cancel;
    UIButton *_set;
    CGSize _laidOutFor;
}

/// A camera picture can be 48 MP; three screens' worth of pixels is plenty to zoom into and keeps
/// the memory of the screen small.
static UIImage *EKWallpaperWorkingImage(UIImage *image)
{
    CGSize screen = UIScreen.mainScreen.nativeBounds.size;
    CGFloat limit = MAX(screen.width, screen.height) * 3;
    CGFloat longest = MAX(image.size.width, image.size.height) * image.scale;
    if (longest <= limit || longest <= 0) return image;
    CGFloat k = limit / longest;
    CGSize size = CGSizeMake(MAX(1, floor(image.size.width * image.scale * k)), MAX(1, floor(image.size.height * image.scale * k)));
    UIGraphicsImageRendererFormat *f = [UIGraphicsImageRendererFormat preferredFormat];
    f.scale = 1;
    f.opaque = YES;
    return [[[UIGraphicsImageRenderer alloc] initWithSize:size format:f] imageWithActions:^(UIGraphicsImageRendererContext *c) {
        [image drawInRect:(CGRect){ CGPointZero, size }];
    }];
}

- (instancetype)initWithImage:(UIImage *)image done:(void (^)(UIImage *))done
{
    if ((self = [super initWithNibName:nil bundle:nil])) {
        _image = EKWallpaperWorkingImage(image);
        _done = [done copy];
        self.modalPresentationStyle = UIModalPresentationOverFullScreen;
        self.modalTransitionStyle = UIModalTransitionStyleCrossDissolve;
    }
    return self;
}

- (BOOL)prefersStatusBarHidden { return YES; }
- (BOOL)prefersHomeIndicatorAutoHidden { return YES; }

- (UIButton *)button:(NSString *)title bold:(BOOL)bold action:(SEL)action
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:17 weight:bold ? UIFontWeightSemibold : UIFontWeightRegular];
    b.tintColor = UIColor.whiteColor;
    b.layer.shadowColor = UIColor.blackColor.CGColor;
    b.layer.shadowOpacity = 0.5;
    b.layer.shadowRadius = 3;
    b.layer.shadowOffset = CGSizeZero;
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    _scroll = [UIScrollView new];
    _scroll.delegate = self;
    _scroll.showsVerticalScrollIndicator = NO;
    _scroll.showsHorizontalScrollIndicator = NO;
    _scroll.bouncesZoom = YES;
    _scroll.decelerationRate = UIScrollViewDecelerationRateFast;
    _scroll.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
    [self.view addSubview:_scroll];
    _imageView = [[UIImageView alloc] initWithImage:_image];
    [_scroll addSubview:_imageView];

    _title = [UILabel new];
    _title.text = @"Move and Scale";
    _title.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    _title.textColor = UIColor.whiteColor;
    _title.textAlignment = NSTextAlignmentCenter;
    _title.layer.shadowColor = UIColor.blackColor.CGColor;
    _title.layer.shadowOpacity = 0.5;
    _title.layer.shadowRadius = 3;
    _title.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:_title];
    _cancel = [self button:@"Cancel" bold:NO action:@selector(cancelTapped)];
    _set = [self button:@"Set" bold:YES action:@selector(setTapped)];
    [self.view addSubview:_cancel];
    [self.view addSubview:_set];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    UIEdgeInsets safe = self.view.safeAreaInsets;
    _title.frame = CGRectMake(0, MAX(safe.top, 20) + 8, b.size.width, 24);
    CGFloat y = b.size.height - MAX(safe.bottom, 16) - 44;
    _cancel.frame = CGRectMake(20, y, 100, 44);
    _set.frame = CGRectMake(b.size.width - 120, y, 100, 44);
    _cancel.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    _set.contentHorizontalAlignment = UIControlContentHorizontalAlignmentRight;
    if (CGSizeEqualToSize(_laidOutFor, b.size)) return;
    _laidOutFor = b.size;
    _scroll.frame = b;
    // the smallest zoom fills the screen (as the wallpaper does); up to 4× more
    CGSize img = _image.size;
    if (img.width < 1 || img.height < 1) return;
    CGFloat fill = MAX(b.size.width / img.width, b.size.height / img.height);
    _scroll.zoomScale = 1;
    _imageView.frame = (CGRect){ CGPointZero, img };
    _scroll.contentSize = img;
    _scroll.minimumZoomScale = fill;
    _scroll.maximumZoomScale = fill * 4;
    _scroll.zoomScale = fill;
    _scroll.contentOffset = CGPointMake((img.width * fill - b.size.width) / 2, (img.height * fill - b.size.height) / 2);
}

- (UIView *)viewForZoomingInScrollView:(UIScrollView *)scrollView { return _imageView; }

- (void)finish:(UIImage *)result
{
    if (!_done) return;
    void (^done)(UIImage *) = _done;
    _done = nil;
    [self.presentingViewController dismissViewControllerAnimated:YES completion:^{ if (done) done(result); }];
}

- (void)cancelTapped { [self finish:nil]; }

- (void)setTapped
{
    // what the screen shows, at the screen's pixels
    CGSize size = _scroll.bounds.size;
    CGFloat zoom = _scroll.zoomScale;
    CGPoint offset = _scroll.contentOffset;
    UIImage *image = _image;
    CGRect drawn = CGRectMake(-offset.x, -offset.y, image.size.width * zoom, image.size.height * zoom);
    UIGraphicsImageRendererFormat *f = [UIGraphicsImageRendererFormat preferredFormat];
    f.scale = UIScreen.mainScreen.scale;
    f.opaque = YES;
    UIImage *out = [[[UIGraphicsImageRenderer alloc] initWithSize:size format:f] imageWithActions:^(UIGraphicsImageRendererContext *c) {
        [UIColor.blackColor setFill];
        UIRectFill((CGRect){ CGPointZero, size });
        [image drawInRect:drawn];
    }];
    EKLog(@"wallpaper: moved and scaled (zoom %.2f of the fill, offset %.0f,%.0f)", zoom / MAX(_scroll.minimumZoomScale, 0.0001), offset.x, offset.y);
    [self finish:out];
}

@end
