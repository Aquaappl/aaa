// Escapist — a hint in the package managers' "not for roothide" alert. roothide Sileo (and Zebra)
// show "Not Updated … you can try to convert it via roothide Patcher" for a rootless package. With
// the loader's Rootless Packages switch off, the alert also says that the switch converts such
// packages on install (EKRootlessIndex.c / EKRootlessDebs.c), and that not every one works after.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include "EKGuest.h"

static NSString *ek_patch_hint(void)
{
    BOOL ja = [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"];
    return ja ? @"Escapist: ローダーの 設定 › rootless パッケージ をオンにすると、rootless の tweak はインストールのときに自動で変換されます（変換しても動かないものもあります）。"
              : @"Escapist: turn on Settings › Rootless Packages in the loader, and rootless tweaks are converted automatically as they are installed (not every tweak works after converting).";
}

static void (*gPresent)(id, SEL, UIViewController *, BOOL, id);

static void ek_present(id self_, SEL sel, UIViewController *vc, BOOL animated, id completion)
{
    if ([vc isKindOfClass:UIAlertController.class] && !ek_rootless_mode()) {
        UIAlertController *a = (UIAlertController *)vc;
        NSString *m = a.message ?: @"";
        if ([m rangeOfString:@"Patcher" options:NSCaseInsensitiveSearch].location != NSNotFound &&
            [m rangeOfString:@"roothide" options:NSCaseInsensitiveSearch].location != NSNotFound &&
            ![m containsString:@"Escapist:"]) {
            a.message = [NSString stringWithFormat:@"%@\n\n%@", m, ek_patch_hint()];
            ek_log("patch hint: added to \"%s\"", (a.title ?: @"").UTF8String);
        }
    }
    gPresent(self_, sel, vc, animated, completion);
}

void ek_patch_hint_install(void)
{
    Method m = class_getInstanceMethod(UIViewController.class, @selector(presentViewController:animated:completion:));
    if (m == NULL || gPresent) return;
    gPresent = (void (*)(id, SEL, UIViewController *, BOOL, id))method_setImplementation(m, (IMP)ek_present);
}
