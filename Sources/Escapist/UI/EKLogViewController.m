// Escapist — the Logs screen, in the loader's (Dopamine's) panel style: collects everything when opened, then one
// Share button for diagnostics.txt (no Copy: the file is what gets sent).
#import "EKLogViewController.h"
#import "EKDiagnostics.h"
#import "../Kernel/EKPaths.h"
#import "DOPSListController.h"
#import "DOPSListItemsController.h"
#import "DOActionMenuButton.h"
#import "DOGlobalAppearance.h"
#import "DOUIManager.h"

@implementation EKLogViewController {
    UITextView *_text;
    UIActivityIndicatorView *_spinner;
    DOActionMenuButton *_share;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    [DOPSListController setupViewControllerStyle:self];

    UIView *header = [DOPSListItemsController makeHeader:DOLocalizedString(@"Escapist_Button_Logs") withTarget:self];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:header];

    __weak typeof(self) weakSelf = self;
    UIAction *shareAction = [UIAction actionWithTitle:DOLocalizedString(@"Button_Share")
                                                image:[UIImage systemImageNamed:@"square.and.arrow.up" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]]
                                           identifier:@"share" handler:^(__kindof UIAction *action) { [weakSelf shareAll]; }];
    _share = [DOActionMenuButton buttonWithAction:shareAction chevron:NO];
    _share.translatesAutoresizingMaskIntoConstraints = NO;
    _share.enabled = NO;
    _share.alpha = 0.4;
    [self.view addSubview:_share];

    _text = [UITextView textViewUsingTextLayoutManager:NO];
    _text.translatesAutoresizingMaskIntoConstraints = NO;
    _text.editable = NO;
    _text.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    _text.textColor = [UIColor colorWithWhite:1 alpha:0.85];
    _text.backgroundColor = UIColor.clearColor;
    _text.alpha = 0;
    [self.view addSubview:_text];

    _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _spinner.color = UIColor.whiteColor;
    _spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [_spinner startAnimating];
    [self.view addSubview:_spinner];

    [NSLayoutConstraint activateConstraints:@[
        [header.topAnchor constraintEqualToAnchor:self.view.topAnchor constant:5],
        [header.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [header.heightAnchor constraintEqualToConstant:70],
        [_share.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_share.heightAnchor constraintEqualToConstant:30],
        [_share.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor constant:-24],
        [_text.topAnchor constraintEqualToAnchor:header.bottomAnchor constant:-12],
        [_text.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [_text.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
        [_text.bottomAnchor constraintEqualToAnchor:_share.topAnchor constant:-10],
        [_spinner.centerXAnchor constraintEqualToAnchor:_text.centerXAnchor],
        [_spinner.centerYAnchor constraintEqualToAnchor:_text.centerYAnchor],
    ]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *report = [EKDiagnostics collect];
        dispatch_async(dispatch_get_main_queue(), ^{
            typeof(self) s = weakSelf;
            if (!s) return;
            s->_text.text = report;
            [s->_spinner stopAnimating];
            s->_share.enabled = YES;
            [UIView animateWithDuration:0.25 animations:^{ s->_text.alpha = 1; s->_share.alpha = 1; }];
        });
    });
}

- (void)dismiss
{
    if (self.navigationController.viewControllers.firstObject != self) [self.navigationController popViewControllerAnimated:YES];
    else [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)shareAll
{
    NSURL *file = [NSURL fileURLWithPath:[EKPaths.logs stringByAppendingPathComponent:@"diagnostics.txt"]];
    UIActivityViewController *a = [[UIActivityViewController alloc] initWithActivityItems:@[ file ] applicationActivities:nil];
    a.popoverPresentationController.sourceView = _share;
    a.popoverPresentationController.sourceRect = _share.bounds;
    [self presentViewController:a animated:YES completion:nil];
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

@end
