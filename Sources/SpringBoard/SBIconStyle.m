// Escapist's SpringBoard — the home screen's icon style (Default, Dark, Clear, Tinted), set with
// iOS's own Customize picker (Edit › Customize: SpringBoardHome presents PosterUI's style picker
// itself).
//
// The style is SpringBoardHome's own SBHIconImageStyleConfiguration. On iOS, SpringBoard keeps it
// through iOS's home screen service; Escapist's SpringBoard keeps it itself and never asks iOS:
//   - the picker's choices reach the icon manager (stylePickerViewController:
//     didUpdateHomeScreenConfiguration:); after SpringBoardHome has handled them, the configuration
//     it makes from them (+styleConfigurationWithHomeScreenConfiguration:) is kept here;
//   - the icon views are told of it the way iOS's home screen service tells them
//     (homeScreenService:homeScreenIconStyleConfigurationDidChange:), also at launch and as new
//     icon views appear;
//   - it is saved in SpringBoard's defaults (archived) and put back at launch.
// The widgets read the same configuration (Widgets/WGAppearance.m).
#import "SpringBoard.h"
#include "../Shared/EKProtocol.h"
#import <objc/message.h>
#import <objc/runtime.h>

#define SBLog(fmt, ...) NSLog(@"SpringBoard: " fmt, ##__VA_ARGS__)

NSNotificationName const SBIconStyleDidChangeNotification = @"SBIconStyleDidChangeNotification";
static NSString *const kStyleKey = @"EKSBIconStyle";   // archived SBHIconImageStyleConfiguration


@implementation SBIconStyle {
    id _configuration;
}

+ (instancetype)shared
{
    static SBIconStyle *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [self new]; });
    return s;
}

- (instancetype)init
{
    if ((self = [super init])) {
        NSData *d = [NSUserDefaults.standardUserDefaults dataForKey:kStyleKey];
        Class Config = NSClassFromString(@"SBHIconImageStyleConfiguration");
        if (d && Config) {
            @try {
                NSKeyedUnarchiver *u = [[NSKeyedUnarchiver alloc] initForReadingFromData:d error:nil];
                u.requiresSecureCoding = NO;
                id c = [u decodeObjectForKey:NSKeyedArchiveRootObjectKey];
                if ([c isKindOfClass:Config]) _configuration = c;
            } @catch (NSException *e) {
                SBLog(@"icon style: the saved style cannot be read: %@", e.reason);
            }
        }
    }
    return self;
}

- (id)configuration { return _configuration; }

#pragma mark Applying

- (void)setConfiguration:(id)configuration
{
    if (configuration == _configuration || [configuration isEqual:_configuration]) return;
    _configuration = configuration;
    if (configuration) {
        @try {
            NSData *d = [NSKeyedArchiver archivedDataWithRootObject:configuration requiringSecureCoding:NO error:nil];
            if (d) [NSUserDefaults.standardUserDefaults setObject:d forKey:kStyleKey];
        } @catch (NSException *e) {
            SBLog(@"icon style: cannot save: %@", e.reason);
        }
    } else {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:kStyleKey];
    }
    static Class lastKind;
    if ([configuration class] != lastKind) {
        lastKind = [configuration class];
        SBLog(@"icon style: %@", configuration);
    }
    [self apply];
    [NSNotificationCenter.defaultCenter postNotificationName:SBIconStyleDidChangeNotification object:nil];
}

// On iOS the icon views hear of the style from iOS's home screen service
// (-[SBIconView homeScreenService:homeScreenIconStyleConfigurationDidChange:]). Escapist's
// SpringBoard does not ask iOS's service, so it tells its icon views itself, the same way, with
// the configuration's own SBSHomeScreenIconStyleConfiguration.
static NSUInteger gStyleGeneration;
static const void *kViewGeneration = &kViewGeneration;

static void SBTellIconView(UIView *view)
{
    id config = SBIconStyle.shared.configuration;
    SEL tell = NSSelectorFromString(@"homeScreenService:homeScreenIconStyleConfigurationDidChange:");
    SEL sbsSel = NSSelectorFromString(@"homeScreenIconStyleConfiguration");
    SEL override = NSSelectorFromString(@"setOverrideIconImageStyleConfiguration:");
    if (!config && !objc_getAssociatedObject(view, kViewGeneration)) return;
    if ([objc_getAssociatedObject(view, kViewGeneration) isEqual:@(gStyleGeneration)]) return;
    objc_setAssociatedObject(view, kViewGeneration, @(gStyleGeneration), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    @try {
        if ([view respondsToSelector:override])
            ((void (*)(id, SEL, id))objc_msgSend)(view, override, config);
        if (![view respondsToSelector:tell] || ![config respondsToSelector:sbsSel]) return;
        id sbs = ((id (*)(id, SEL))objc_msgSend)(config, sbsSel);
        if (sbs) ((void (*)(id, SEL, id, id))objc_msgSend)(view, tell, nil, sbs);
    } @catch (NSException *e) {
        static BOOL logged;
        if (!logged) { logged = YES; SBLog(@"icon style: an icon view did not take it: %@", e.reason); }
    }
}

static void SBTellIconViewsIn(UIView *view)
{
    static Class IconView;
    if (!IconView) IconView = NSClassFromString(@"SBIconView");
    if (IconView && [view isKindOfClass:IconView]) SBTellIconView(view);
    for (UIView *sub in view.subviews) SBTellIconViewsIn(sub);
}

static IMP gOrigDidMoveToWindow;
static void SBIconViewDidMoveToWindow(UIView *self_, SEL _cmd)
{
    ((void (*)(id, SEL))gOrigDidMoveToWindow)(self_, _cmd);
    if (self_.window) SBTellIconView(self_);
}

- (void)apply
{
    gStyleGeneration += 1;
    UIView *home = SBIconController.sharedInstance.homeScreenViewController.viewIfLoaded;
    if (home) SBTellIconViewsIn(home);
    // App icons are drawn by their data source (SBApplication) for the appearance: on iOS,
    // IconServices draws them again when the style changes. Every app icon is drawn again.
    for (id icon in [SBIconController.sharedInstance applicationIcons]) {
        if ([icon respondsToSelector:NSSelectorFromString(@"reloadIconImage")]) ((void (*)(id, SEL))objc_msgSend)(icon, NSSelectorFromString(@"reloadIconImage"));
    }
    static BOOL logged;
    if (!logged) {
        logged = YES;
        id config = _configuration;
        SEL sbsSel = NSSelectorFromString(@"homeScreenIconStyleConfiguration");
        SBLog(@"icon style: told the icon views %@", [config respondsToSelector:sbsSel] ? ((id (*)(id, SEL))objc_msgSend)(config, sbsSel) : @"(no SBS configuration)");
    }
}

#pragma mark iOS's Customize picker

static IMP gOrigDidUpdate;

static void SBStylePickerDidUpdate(id self, SEL _cmd, id picker, id homeScreenConfiguration)
{
    @try {
        if (gOrigDidUpdate) ((void (*)(id, SEL, id, id))gOrigDidUpdate)(self, _cmd, picker, homeScreenConfiguration);
    } @catch (NSException *e) {
        SBLog(@"icon style: the picker's update: %@", e.reason);
    }
    Class Config = NSClassFromString(@"SBHIconImageStyleConfiguration");
    SEL make = NSSelectorFromString(@"styleConfigurationWithHomeScreenConfiguration:");
    id config = nil;
    @try {
        if ([Config respondsToSelector:make]) config = ((id (*)(id, SEL, id))objc_msgSend)(Config, make, homeScreenConfiguration);
    } @catch (NSException *e) {
        SBLog(@"icon style: cannot read the picker's choice: %@", e.reason);
    }
    static BOOL logged;
    if (!logged) {
        logged = YES;
        SBLog(@"icon style: picker gives %@ → %@", homeScreenConfiguration, config);
    }
    if (config) {
        if (SBAppearance.choice) SBAppearance.choice = 0;
        SBIconStyle.shared.configuration = config;
    }
}

static IMP SBReplace(Class cls, NSString *name, IMP replacement)
{
    Method m = cls ? class_getInstanceMethod(cls, NSSelectorFromString(name)) : NULL;
    if (m == NULL) {
        SBLog(@"icon style: -[%@ %@] not found", cls, name);
        return NULL;
    }
    // added to the class itself first, so a superclass is not changed
    class_addMethod(cls, method_getName(m), method_getImplementation(m), method_getTypeEncoding(m));
    return method_setImplementation(class_getInstanceMethod(cls, method_getName(m)), replacement);
}

+ (void)installHooks
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *show = @"SBHIconManagerWillPresentStyleEditingSheetNotification";
        for (NSString *name in @[show, @"SBHIconManagerDidDismissStyleEditingSheetNotification"]) {
            [NSNotificationCenter.defaultCenter addObserverForName:name object:nil queue:NSOperationQueue.mainQueue
                usingBlock:^(NSNotification *note) {
                    [SBKernel call:EK_OP_SHELL request:@{@"action":@"style-sheet", @"visible":@([note.name isEqual:show])} error:NULL];
                }];
        }
        Class Manager = NSClassFromString(@"SBHIconManager");
        gOrigDidUpdate = SBReplace(Manager, @"stylePickerViewController:didUpdateHomeScreenConfiguration:", (IMP)SBStylePickerDidUpdate);
        gOrigDidMoveToWindow = SBReplace(NSClassFromString(@"SBIconView"), @"didMoveToWindow", (IMP)SBIconViewDidMoveToWindow);
    });
}

@end

// The picker expects a PosterUIFoundation configuration, including layoutInsets.
// Persist that object separately from the SpringBoardHome style used for rendering.
static NSString *const kPickerKey = @"EKSBPickerHome";
static id gPickerHome;

@implementation SBIconController (EKPicker)
- (id)iconStylePickerConfigurationForIconManager:(id)manager
{
    if (gPickerHome) return gPickerHome;
    NSData *bytes = [NSUserDefaults.standardUserDefaults dataForKey:kPickerKey];
    Class cls = NSClassFromString(@"PUIStylePickerHomeScreenConfiguration");
    if (bytes && cls) {
        @try {
            gPickerHome = [NSKeyedUnarchiver unarchivedObjectOfClass:cls fromData:bytes error:nil];
        } @catch (NSException *e) {
            SBLog(@"icon style: picker restore %@", e.name);
        }
    }
    return gPickerHome;
}

- (void)updateStyleConfiguration:(id)home forIconManager:(id)manager
{
    if (![home isKindOfClass:NSClassFromString(@"PUIStylePickerHomeScreenConfiguration")]) return;
    gPickerHome = [home copy];
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults removeObjectForKey:kPickerKey];
    @try {
        NSError *error = nil;
        NSData *bytes = [NSKeyedArchiver archivedDataWithRootObject:gPickerHome requiringSecureCoding:YES error:&error];
        if (bytes) [defaults setObject:bytes forKey:kPickerKey];
        SBLog(@"icon style: picker finished %@ saved=%d error=%@", [home class], bytes != nil, error.domain);
    } @catch (NSException *e) {
        SBLog(@"icon style: picker archive %@", e.name);
    }
}
@end
