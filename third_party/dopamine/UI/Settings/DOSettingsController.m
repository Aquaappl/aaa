//
//  DOSettingsController.m
//  Dopamine
//
//  Created by tomt000 on 08/01/2024.
//
//  Escapist: the same screen with Escapist's settings and actions in place of Dopamine's
//  (exploits, iDownload, JIT, jetsam, boot logo, password, hiding). See third_party/dopamine/VENDOR.md.
//

#import "DOSettingsController.h"
#import <objc/runtime.h>
#import "DOUIManager.h"
#import "DOHeaderCell.h"
#import "DOEnvironmentManager.h"
#import "DOPSListItemsController.h"
#import "DOThemeManager.h"
#import "DOSceneDelegate.h"
#import "DOButtonCell.h"
#import "EKLoaderActions.h"

@interface DOSettingsController ()

@end

@implementation DOSettingsController

- (void)viewDidLoad
{
    _lastKnownTheme = [[DOThemeManager sharedInstance] enabledTheme].key;
    [super viewDidLoad];
}

- (void)viewWillAppear:(BOOL)arg1
{
    [super viewWillAppear:arg1];
    if (_lastKnownTheme != [[DOThemeManager sharedInstance] enabledTheme].key)
    {
        [DOSceneDelegate relaunch];
    }
}

- (NSArray *)themeIdentifiers
{
    return [[DOThemeManager sharedInstance] getAvailableThemeKeys];
}

- (NSArray *)themeNames
{
    return [[DOThemeManager sharedInstance] getAvailableThemeNames];
}

- (PSSpecifier *)buttonSpecifier:(NSString *)title image:(NSString *)image action:(NSString *)action
{
    PSSpecifier *specifier = [PSSpecifier preferenceSpecifierNamed:@"" target:self set:@selector(setPreferenceValue:specifier:) get:@selector(readPreferenceValue:) detail:nil cell:PSStaticTextCell edit:nil];
    [specifier setProperty:title forKey:@"title"];
    [specifier setProperty:[DOButtonCell class] forKey:@"cellClass"];
    [specifier setProperty:@(44) forKey:@"height"];
    [specifier setProperty:image forKey:@"image"];
    [specifier setProperty:action forKey:@"action"];
    return specifier;
}

- (id)specifiers
{
    if(_specifiers == nil) {
        NSMutableArray *specifiers = [NSMutableArray new];
        DOEnvironmentManager *envManager = [DOEnvironmentManager sharedManager];

        SEL defGetter = @selector(readPreferenceValue:);
        SEL defSetter = @selector(setPreferenceValue:specifier:);

        PSSpecifier *headerSpecifier = [PSSpecifier emptyGroupSpecifier];
        [headerSpecifier setProperty:@"DOHeaderCell" forKey:@"headerCellClass"];
        [headerSpecifier setProperty:[NSString stringWithFormat:@"Settings"] forKey:@"title"];
        [specifiers addObject:headerSpecifier];

        PSSpecifier *settingsGroupSpecifier = [PSSpecifier emptyGroupSpecifier];
        settingsGroupSpecifier.name = DOLocalizedString(@"Escapist_Section_Settings");
        [specifiers addObject:settingsGroupSpecifier];

        PSSpecifier *tweakInjectionSpecifier = [PSSpecifier preferenceSpecifierNamed:DOLocalizedString(@"Settings_Tweak_Injection") target:self set:@selector(setTweakInjectionEnabled:specifier:) get:@selector(readTweakInjectionEnabled:) detail:nil cell:PSSwitchCell edit:nil];
        [tweakInjectionSpecifier setProperty:@YES forKey:@"enabled"];
        [tweakInjectionSpecifier setProperty:@"tweakInjectionEnabled" forKey:@"key"];
        [tweakInjectionSpecifier setProperty:@YES forKey:@"default"];
        [specifiers addObject:tweakInjectionSpecifier];

        // Escapist: rootless packages installed like roothide ones (EKLoaderActions rootlessPackagesEnabled)
        PSSpecifier *rootlessSpecifier = [PSSpecifier preferenceSpecifierNamed:DOLocalizedString(@"Escapist_Rootless_Packages") target:self set:@selector(setRootlessPackagesEnabled:specifier:) get:@selector(readRootlessPackagesEnabled:) detail:nil cell:PSSwitchCell edit:nil];
        [rootlessSpecifier setProperty:@YES forKey:@"enabled"];
        [rootlessSpecifier setProperty:@"rootlessPackagesEnabled" forKey:@"key"];
        [rootlessSpecifier setProperty:@NO forKey:@"default"];
        [settingsGroupSpecifier setProperty:DOLocalizedString(@"Escapist_Rootless_Packages_Footer") forKey:@"footerText"];
        [specifiers addObject:rootlessSpecifier];

        if (!envManager.isJailbroken) {
            PSSpecifier *verboseLogSpecifier = [PSSpecifier preferenceSpecifierNamed:DOLocalizedString(@"Settings_Verbose_Logs") target:self set:defSetter get:defGetter detail:nil cell:PSSwitchCell edit:nil];
            [verboseLogSpecifier setProperty:@YES forKey:@"enabled"];
            [verboseLogSpecifier setProperty:@"verboseLogsEnabled" forKey:@"key"];
            [verboseLogSpecifier setProperty:@NO forKey:@"default"];
            [specifiers addObject:verboseLogSpecifier];
        }

        PSSpecifier *actionsGroupSpecifier = [PSSpecifier emptyGroupSpecifier];
        actionsGroupSpecifier.name = DOLocalizedString(@"Section_Actions");
        NSString *certificate = [EKLoaderActions shared].certificateSummary;
        if (certificate) [actionsGroupSpecifier setProperty:certificate forKey:@"footerText"];
        [specifiers addObject:actionsGroupSpecifier];

        [specifiers addObject:[self buttonSpecifier:@"Escapist_Button_Certificate_Settings" image:@"person.badge.key" action:@"certificatePressed"]];
        if (envManager.isJailbroken) {
            [specifiers addObject:[self buttonSpecifier:@"Escapist_Button_Wallpaper" image:@"photo" action:@"wallpaperPressed"]];
        }
        [specifiers addObject:[self buttonSpecifier:@"Escapist_Button_Logs" image:@"doc.text.magnifyingglass" action:@"logsPressed"]];
        if (envManager.isJailbroken) {
            [specifiers addObject:[self buttonSpecifier:@"Escapist_Button_Uninstall" image:@"trash" action:@"removeJailbreakPressed"]];
        }

        PSSpecifier *themingGroupSpecifier = [PSSpecifier emptyGroupSpecifier];
        themingGroupSpecifier.name = DOLocalizedString(@"Section_Customization");
        [specifiers addObject:themingGroupSpecifier];

        PSSpecifier *themeSpecifier = [PSSpecifier preferenceSpecifierNamed:DOLocalizedString(@"Theme") target:self set:defSetter get:defGetter detail:nil cell:PSLinkListCell edit:nil];
        themeSpecifier.detailControllerClass = [DOPSListItemsController class];
        [themeSpecifier setProperty:@YES forKey:@"enabled"];
        [themeSpecifier setProperty:@"theme" forKey:@"key"];
        [themeSpecifier setProperty:[[self themeIdentifiers] firstObject] forKey:@"default"];
        [themeSpecifier setProperty:@"themeIdentifiers" forKey:@"valuesDataSource"];
        [themeSpecifier setProperty:@"themeNames" forKey:@"titlesDataSource"];
        [specifiers addObject:themeSpecifier];

        _specifiers = specifiers;
    }
    return _specifiers;
}

#pragma mark - Getters & Setters

- (void)setPreferenceValue:(id)value specifier:(PSSpecifier *)specifier
{
    NSString *key = [specifier propertyForKey:@"key"];
    [[DOPreferenceManager sharedManager] setPreferenceValue:value forKey:key];
}

- (id)readPreferenceValue:(PSSpecifier*)specifier
{
    NSString *key = [specifier propertyForKey:@"key"];
    id value = [[DOPreferenceManager sharedManager] preferenceValueForKey:key];
    if (!value) {
        return [specifier propertyForKey:@"default"];
    }
    return value;
}

- (id)readRootlessPackagesEnabled:(PSSpecifier *)specifier
{
    return @([EKLoaderActions shared].rootlessPackagesEnabled);
}

- (void)setRootlessPackagesEnabled:(id)value specifier:(PSSpecifier *)specifier
{
    [EKLoaderActions shared].rootlessPackagesEnabled = ((NSNumber *)value).boolValue;
    // Sileo and Zebra read the package lists when they start: an open one shows the old lists
    [[EKLoaderActions shared] alertFrom:self title:DOLocalizedString(@"Escapist_Rootless_Packages")
                                message:DOLocalizedString(@"Escapist_Rootless_Packages_Restart")];
}

- (id)readTweakInjectionEnabled:(PSSpecifier *)specifier
{
    return @([DOEnvironmentManager sharedManager].isTweakInjectionEnabled);
}

- (void)setTweakInjectionEnabled:(id)value specifier:(PSSpecifier *)specifier
{
    [[DOEnvironmentManager sharedManager] setTweakInjectionEnabled:((NSNumber *)value).boolValue];
    DOEnvironmentManager *envManager = [DOEnvironmentManager sharedManager];
    if (envManager.isJailbroken) {
        UIAlertController *userspaceRebootAlertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Alert_Tweak_Injection_Toggled_Title") message:DOLocalizedString(@"Alert_Tweak_Injection_Toggled_Body") preferredStyle:UIAlertControllerStyleAlert];
        UIAlertAction *rebootNowAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Alert_Tweak_Injection_Toggled_Reboot_Now") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
            [[DOEnvironmentManager sharedManager] rebootUserspace];
        }];
        UIAlertAction *rebootLaterAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Alert_Tweak_Injection_Toggled_Reboot_Later") style:UIAlertActionStyleCancel handler:nil];

        [userspaceRebootAlertController addAction:rebootNowAction];
        [userspaceRebootAlertController addAction:rebootLaterAction];
        [self presentViewController:userspaceRebootAlertController animated:YES completion:nil];
    }
}

#pragma mark - Button Actions

- (void)certificatePressed
{
    [[EKLoaderActions shared] certificateFrom:self sender:nil];
}

- (void)importPressed
{
    // the lines go to Escapist's install log and the Logs screen; here only the end is shown
    __weak DOSettingsController *weakSelf = self;
    __block NSMutableArray<NSString *> *results = [NSMutableArray array];
    [[EKLoaderActions shared] importPackagesFrom:self progress:^(NSString *line) {
        if ([line containsString:@": "]) [results addObject:line];
    } done:^{
        DOSettingsController *s = weakSelf;
        if (s && results.count) [[EKLoaderActions shared] alertFrom:s title:DOLocalizedString(@"Escapist_Button_Import") message:[results componentsJoinedByString:@"\n"]];
    }];
}

- (void)wallpaperPressed
{
    [[EKLoaderActions shared] pickWallpaper];
}

- (void)logsPressed
{
    [[EKLoaderActions shared] logsFrom:self];
}

- (void)removeJailbreakPressed
{
    UIAlertController *confirmationAlertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Escapist_Alert_Uninstall_Title") message:DOLocalizedString(@"Escapist_Alert_Uninstall_Body") preferredStyle:UIAlertControllerStyleAlert];
    UIAlertAction *uninstallAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Continue") style:UIAlertActionStyleDestructive handler:^(UIAlertAction * _Nonnull action) {
        [[EKLoaderActions shared] uninstallFrom:self done:^{
            [DOSceneDelegate relaunch];
        }];
    }];
    UIAlertAction *cancelAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Cancel") style:UIAlertActionStyleDefault handler:nil];
    [confirmationAlertController addAction:uninstallAction];
    [confirmationAlertController addAction:cancelAction];
    [self presentViewController:confirmationAlertController animated:YES completion:nil];
}

- (void)resetSettingsPressed
{
    [[DOUIManager sharedInstance] resetSettings];
    [self.navigationController popToRootViewControllerAnimated:YES];
    [self reloadSpecifiers];
}


@end
