// Escapist's SpringBoard — Edit › Customize as a plain menu: Automatic / Light / Dark, large icons
// and dimming the wallpaper.
//
// iOS's Customize (PosterUI's style picker: default, dark, clear, tinted) was given up
// (2026-12-05, the user's choice): Escapist's apps cannot be drawn in the clear and tinted styles
// (IconServices only gives its blank placeholder for them, see the comment above SBApplication).
// SpringBoardHome's own edit menu (-[SBRootFolderView editMenu]) is kept; only its "customize"
// item becomes a UIKit menu with the choices that work. Light and dark are the window's interface
// style: SpringBoardHome then asks for the icons in that style and the apps' own light or dark
// images are drawn. Large icons and dimming are the same delegate calls the picker's buttons made.
#import "SpringBoard.h"
#import <objc/message.h>
#import <objc/runtime.h>

#define SBLog(fmt, ...) NSLog(@"SpringBoard: " fmt, ##__VA_ARGS__)

static NSString *const kAppearanceKey = @"EKSBAppearance";   // 0 automatic, 1 light, 2 dark

@implementation SBAppearance

+ (NSInteger)choice { return [NSUserDefaults.standardUserDefaults integerForKey:kAppearanceKey]; }

+ (void)applyToWindow:(UIWindow *)window
{
    NSInteger c = self.choice;
    window.overrideUserInterfaceStyle = c == 1 ? UIUserInterfaceStyleLight : c == 2 ? UIUserInterfaceStyleDark : UIUserInterfaceStyleUnspecified;
}

+ (void)setChoice:(NSInteger)choice
{
    [NSUserDefaults.standardUserDefaults setInteger:choice forKey:kAppearanceKey];
    UIWindow *w = ((SpringBoard *)UIApplication.sharedApplication).window;
    if (w) [self applyToWindow:w];
    // the icons are drawn again in the new style (SpringBoardHome caches their images)
    for (id icon in [SBIconController.sharedInstance applicationIcons]) {
        if ([icon respondsToSelector:NSSelectorFromString(@"reloadIconImage")]) ((void (*)(id, SEL))objc_msgSend)(icon, NSSelectorFromString(@"reloadIconImage"));
    }
    [NSNotificationCenter.defaultCenter postNotificationName:SBIconStyleDidChangeNotification object:nil];
    SBLog(@"appearance: %@", choice == 1 ? @"light" : choice == 2 ? @"dark" : @"automatic");
}

static BOOL SBJapanese(void) { return [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"]; }

static UIMenu *SBCustomizeMenu(UIMenuElement *original)
{
    BOOL ja = SBJapanese();
    NSInteger c = SBAppearance.choice;
    NSArray *names = ja ? @[ @"自動", @"ライト", @"ダーク" ] : @[ @"Automatic", @"Light", @"Dark" ];
    NSArray *symbols = @[ @"circle.lefthalf.filled", @"sun.max", @"moon" ];
    NSMutableArray *looks = [NSMutableArray array];
    for (NSInteger i = 0; i < 3; i++) {
        UIAction *a = [UIAction actionWithTitle:names[i] image:[UIImage systemImageNamed:symbols[i]] identifier:nil handler:^(UIAction *x) {
            [SBAppearance setChoice:i];
        }];
        a.state = i == c ? UIMenuElementStateOn : UIMenuElementStateOff;
        [looks addObject:a];
    }
    UIMenu *look = [UIMenu menuWithTitle:@"" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:looks];

    SBIconController *controller = SBIconController.sharedInstance;
    id manager = controller.iconManager;
    BOOL large = NO, dimmed = NO;
    if ([controller respondsToSelector:NSSelectorFromString(@"shouldUseHomeScreenLargeIconSizeForIconManager:")])
        large = ((BOOL (*)(id, SEL, id))objc_msgSend)(controller, NSSelectorFromString(@"shouldUseHomeScreenLargeIconSizeForIconManager:"), manager);
    if ([controller respondsToSelector:NSSelectorFromString(@"isHomeScreenWallpaperDimmedForIconManager:")])
        dimmed = ((BOOL (*)(id, SEL, id))objc_msgSend)(controller, NSSelectorFromString(@"isHomeScreenWallpaperDimmedForIconManager:"), manager);
    UIAction *size = [UIAction actionWithTitle:ja ? @"大きいアイコン" : @"Large Icons" image:[UIImage systemImageNamed:@"square.resize.up"] identifier:nil handler:^(UIAction *x) {
        ((void (*)(id, SEL, id))objc_msgSend)(controller, NSSelectorFromString(@"iconManagerWantsIconSizeToggled:"), manager);
    }];
    size.state = large ? UIMenuElementStateOn : UIMenuElementStateOff;
    UIAction *dim = [UIAction actionWithTitle:ja ? @"壁紙を暗くする" : @"Dim Wallpaper" image:[UIImage systemImageNamed:@"moon.haze"] identifier:nil handler:^(UIAction *x) {
        ((void (*)(id, SEL, id))objc_msgSend)(controller, NSSelectorFromString(@"iconManagerToggleHomeScreenWallpaperDimming:"), manager);
    }];
    dim.state = dimmed ? UIMenuElementStateOn : UIMenuElementStateOff;
    UIMenu *more = [UIMenu menuWithTitle:@"" image:nil identifier:nil options:UIMenuOptionsDisplayInline children:@[ size, dim ]];

    return [UIMenu menuWithTitle:original.title image:original.image identifier:nil options:0 children:@[ look, more ]];
}

static IMP gOrigEditMenu;
static UIMenu *SBEditMenu(id self, SEL _cmd)
{
    UIMenu *menu = gOrigEditMenu ? ((UIMenu * (*)(id, SEL))gOrigEditMenu)(self, _cmd) : nil;
    if (![menu isKindOfClass:UIMenu.class]) return menu;
    NSMutableArray *children = [menu.children mutableCopy];
    for (NSUInteger i = 0; i < children.count; i++) {
        UIMenuElement *e = children[i];
        if ([e isKindOfClass:UIAction.class] && [((UIAction *)e).identifier isEqualToString:@"customize"]) {
            children[i] = SBCustomizeMenu(e);
            return [menu menuByReplacingChildren:children];
        }
    }
    static BOOL logged;
    if (!logged) { logged = YES; SBLog(@"appearance: no customize item in the edit menu"); }
    return menu;
}

+ (void)installHooks
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class View = NSClassFromString(@"SBRootFolderView");
        Method m = View ? class_getInstanceMethod(View, NSSelectorFromString(@"editMenu")) : NULL;
        if (!m) { SBLog(@"appearance: -[SBRootFolderView editMenu] not found"); return; }
        class_addMethod(View, method_getName(m), method_getImplementation(m), method_getTypeEncoding(m));
        gOrigEditMenu = method_setImplementation(class_getInstanceMethod(View, method_getName(m)), (IMP)SBEditMenu);
        // a clear or tinted style kept from iOS's picker would still reach the widgets and icon views
        if (SBIconStyle.shared.configuration) SBIconStyle.shared.configuration = nil;
    });
}

@end
