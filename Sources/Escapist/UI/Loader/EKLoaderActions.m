// Escapist — what the loader does, apart from how it looks (see EKLoaderActions.h).
#import "EKLoaderActions.h"
#import "../EKShellViewController.h"
#import "../EKLogViewController.h"
#import "../../Kernel/EKSigner.h"
#import "../../Kernel/EKKernelInternal.h"
#import "../../Install/EKInstaller.h"
#import "../../Kernel/EKPaths.h"
#import "../../Kernel/EKLog.h"
#include "../../../Shared/EKRootlessIndex.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

typedef NS_ENUM(NSInteger, EKPickPurpose) { EKPickCertificate, EKPickPackage };

@interface EKLoaderActions () <UIDocumentPickerDelegate>
@end

@implementation EKLoaderActions {
    EKPickPurpose _pickPurpose;
    __weak UIViewController *_pickFrom;
    void (^_pickProgress)(NSString *);
    void (^_pickDone)(void);
}

+ (instancetype)shared
{
    static EKLoaderActions *a;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ a = [self new]; });
    return a;
}

+ (NSString *)certificateRequestURL
{
    // SideStore's certificate export (the same handshake LiveContainer uses)
    return @"sidestore://certificate?callback_template=escapist%3A%2F%2Fcertificate%3Fcert%3D%24%28BASE64_CERT%29%26password%3D%24%28PASSWORD%29";
}

- (BOOL)hasCertificate { return EKSigner.shared.hasCertificate; }
- (BOOL)isInstalled { return EKInstaller.isInstalled; }
- (NSString *)certificateSummary { return EKSigner.shared.certificateSummary; }
- (NSString *)bootstrapName { return EKInstaller.isInstalled ? (EKInstaller.installInfo[@"bootstrap"] ?: @"Bootstrap") : nil; }
- (NSString *)buildID { return [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev"; }
- (BOOL)tweaksEnabled { return ![NSUserDefaults.standardUserDefaults boolForKey:@"EKTweaksDisabled"]; }
- (void)setTweaksEnabled:(BOOL)on { [NSUserDefaults.standardUserDefaults setBool:!on forKey:@"EKTweaksDisabled"]; }

- (NSString *)rootlessFlagPath
{
    NSString *jb = EKPaths.jbroot;
    return jb ? [jb stringByAppendingString:@EK_ROOTLESS_MODE_FLAG] : nil;
}

- (BOOL)rootlessPackagesEnabled
{
    NSString *flag = self.rootlessFlagPath;
    return flag && [NSFileManager.defaultManager fileExistsAtPath:flag];
}

- (void)setRootlessPackagesEnabled:(BOOL)on
{
    NSString *flag = self.rootlessFlagPath;
    if (flag == nil) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (on) {
        [fm createDirectoryAtPath:flag.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
        [fm createFileAtPath:flag contents:[NSData data] attributes:nil];
    } else {
        [fm removeItemAtPath:flag error:nil];
    }
    // the indexes already downloaded follow the switch at once
    NSString *jb = EKPaths.jbroot;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        int files = 0, packages = 0;
        for (NSString *dir in @[ @"var/lib/apt/lists", @"var/lib/apt/sileolists" ]) {
            NSString *full = [jb stringByAppendingPathComponent:dir];
            for (NSString *n in [fm contentsOfDirectoryAtPath:full error:nil]) {
                NSString *path = [full stringByAppendingPathComponent:n];
                if (!ek_rootless_is_index(path.fileSystemRepresentation)) continue;
                int c = ek_rootless_index_rewrite(path.fileSystemRepresentation, on);
                if (c > 0) { files++; packages += c; }
            }
        }
        EKLog(@"rootless packages: %@; %d package(s) in %d index(es) %@", on ? @"on" : @"off", packages, files,
              on ? @"offered as roothide ones" : @"back to rootless");
    });
}

- (void)alertFrom:(UIViewController *)vc title:(NSString *)title message:(NSString *)message
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [vc presentViewController:a animated:YES completion:nil];
}

#pragma mark Certificate

- (void)certificateFrom:(UIViewController *)vc sender:(UIView *)sender
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Signing certificate"
        message:@"Escapist signs the programs it runs with the certificate SideStore uses for your apps."
        preferredStyle:UIAlertControllerStyleActionSheet];
    __weak UIViewController *from = vc;
    [a addAction:[UIAlertAction actionWithTitle:@"Import from SideStore" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        [UIApplication.sharedApplication openURL:[NSURL URLWithString:EKLoaderActions.certificateRequestURL] options:@{} completionHandler:^(BOOL ok) {
            if (!ok && from) [self alertFrom:from title:@"SideStore not found" message:@"Install SideStore, or import a .p12 file instead."];
        }];
    }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Import a .p12 file" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        if (!from) return;
        self->_pickPurpose = EKPickCertificate;
        self->_pickFrom = from;
        UTType *p12 = [UTType typeWithIdentifier:@"com.rsa.pkcs-12"] ?: UTTypeData;
        UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[ p12, UTTypeData ] asCopy:YES];
        p.delegate = self;
        [from presentViewController:p animated:YES completion:nil];
    }]];
    if (EKSigner.shared.hasCertificate) {
        [a addAction:[UIAlertAction actionWithTitle:@"Remove the certificate" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *x) {
            [EKSigner.shared removeCertificate];
            [EKShellViewController.shared certificateChanged];
        }]];
    }
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    // Since iOS 26 an action sheet with a source is a popover on iPhone too: anchor it to the
    // button, not the whole view (which put it below the bottom edge of the screen).
    UIView *anchor = sender ?: vc.view;
    a.popoverPresentationController.sourceView = anchor;
    a.popoverPresentationController.sourceRect = sender ? anchor.bounds : CGRectMake(CGRectGetMidX(anchor.bounds), CGRectGetMidY(anchor.bounds), 1, 1);
    [vc presentViewController:a animated:YES completion:nil];
}

- (void)importP12:(NSData *)p12 from:(UIViewController *)vc
{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Certificate password" message:nil preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) { f.secureTextEntry = YES; f.placeholder = @"Password"; }];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak UIViewController *from = vc;
    [a addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        NSString *err = nil;
        if ([EKSigner.shared setCertificate:p12 password:a.textFields.firstObject.text ?: @"" error:&err]) {
            [EKShellViewController.shared certificateChanged];
        } else if (from) {
            [self alertFrom:from title:@"Not imported" message:err ?: @"The certificate could not be read."];
        }
    }]];
    [vc presentViewController:a animated:YES completion:nil];
}

#pragma mark Packages and apps

- (void)importPackagesFrom:(UIViewController *)vc progress:(void (^)(NSString *))progress done:(void (^)(void))done
{
    if (!EKInstaller.isInstalled) { [self alertFrom:vc title:@"Install Stripe first" message:nil]; return; }
    _pickPurpose = EKPickPackage;
    _pickFrom = vc;
    _pickProgress = [progress copy];
    _pickDone = [done copy];
    NSMutableArray *types = [NSMutableArray array];
    UTType *deb = [UTType typeWithFilenameExtension:@"deb"], *ipa = [UTType typeWithFilenameExtension:@"ipa"];
    if (deb) [types addObject:deb];
    if (ipa) [types addObject:ipa];
    [types addObject:UTTypeData];
    UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
    p.delegate = self;
    p.allowsMultipleSelection = YES;
    [vc presentViewController:p animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls
{
    UIViewController *from = _pickFrom;
    if (_pickPurpose == EKPickCertificate) {
        NSURL *u = urls.firstObject;
        BOOL access = [u startAccessingSecurityScopedResource];
        NSData *d = [NSData dataWithContentsOfURL:u];
        if (access) [u stopAccessingSecurityScopedResource];
        if (d.length && from) dispatch_async(dispatch_get_main_queue(), ^{ [self importP12:d from:from]; });
        return;
    }
    void (^progress)(NSString *) = _pickProgress, (^done)(void) = _pickDone;
    _pickProgress = nil;
    _pickDone = nil;
    __block NSUInteger left = urls.count;
    if (left == 0 && done) done();
    for (NSURL *u in urls) {
        [EKInstaller importFile:u progress:^(NSString *line) { if (progress) progress(line); } completion:^(BOOL ok, NSString *summary) {
            if (progress) progress([NSString stringWithFormat:@"%@: %@", u.lastPathComponent, summary]);
            if (--left == 0) {
                if (EKInstaller.takeImportNeedsRespring) {
                    if (progress) progress(@"Restarting SpringBoard for the new tweaks…");
                    [EKShellViewController.shared respring];
                }
                if (done) done();
            }
        }];
    }
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller
{
    _pickProgress = nil;
    _pickDone = nil;
}

#pragma mark The rest

- (void)logsFrom:(UIViewController *)vc
{
    // A panel in the loader's own navigation controller, like the other settings pages
    if (vc.navigationController) {
        [vc.navigationController pushViewController:[EKLogViewController new] animated:YES];
        return;
    }
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[EKLogViewController new]];
    nav.navigationBarHidden = YES;
    nav.modalPresentationStyle = UIModalPresentationFullScreen;
    [vc presentViewController:nav animated:YES completion:nil];
}

- (void)uninstallFrom:(UIViewController *)vc done:(void (^)(void))done
{
    [EKInstaller uninstallWithCompletion:^{
        [EKShellViewController.shared respring];
        if (done) done();
    }];
}

- (void)pickWallpaper { [EKShellViewController.shared pickWallpaper]; }

- (void)respring
{
    [EKShellViewController.shared respring];
    [EKShellViewController.shared showHomeAnimated:YES];
}

- (void)restartAll
{
    [EKLaunchd.shared launchctl:@[ @"reboot", @"userspace" ] output:[NSMutableString string]];
    [EKShellViewController.shared showHomeAnimated:YES];
}

@end
