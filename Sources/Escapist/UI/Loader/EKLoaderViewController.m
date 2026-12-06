// Escapist — the loader: a container for Dopamine's navigation controller (see the header).
#import "EKLoaderViewController.h"
#import "DONavigationController.h"
#import "DOMainViewController.h"

static __weak EKLoaderViewController *gCurrent;

@implementation EKLoaderViewController {
    DONavigationController *_nav;
}

+ (EKLoaderViewController *)current { return gCurrent; }

- (void)viewDidLoad
{
    [super viewDidLoad];
    gCurrent = self;
    self.view.backgroundColor = UIColor.blackColor;
    self.overrideUserInterfaceStyle = UIUserInterfaceStyleDark;
    [self install:[DONavigationController new]];
}

- (void)install:(DONavigationController *)nav
{
    if (_nav) {
        [_nav willMoveToParentViewController:nil];
        [_nav.view removeFromSuperview];
        [_nav removeFromParentViewController];
    }
    _nav = nav;
    [self addChildViewController:nav];
    nav.view.frame = self.view.bounds;
    nav.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:nav.view];
    [nav didMoveToParentViewController:self];
}

- (void)refresh
{
    if (!self.isViewLoaded) return;
    for (UIViewController *vc in _nav.viewControllers)
        if ([vc isKindOfClass:DOMainViewController.class]) [(DOMainViewController *)vc refreshJailbreakButton];
}

- (void)relaunch
{
    if (!self.isViewLoaded) return;
    UIView *old = _nav.view;
    [UIView animateWithDuration:0.3 animations:^{ old.alpha = 0; } completion:^(BOOL finished) {
        DONavigationController *nav = [DONavigationController new];
        [self install:nav];
        nav.view.alpha = 0;
        [UIView animateWithDuration:0.3 animations:^{ nav.view.alpha = 1; }];
    }];
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

@end
