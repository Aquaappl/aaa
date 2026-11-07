#import "KGLanguage.h"

NSString *const KGLanguageDefaultsKey = @"KAGURA_LANGUAGE";
NSNotificationName const KGLanguageDidChangeNotification = @"KGLanguageDidChangeNotification";

KGLanguageMode KGLanguageCurrent(void) {
    const char *override = getenv("KAGURA_LANGUAGE");
    if (override && override[0]) return strcmp(override, "ja") == 0 ? KGLanguageJapanese : KGLanguageEnglish;
    NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:KGLanguageDefaultsKey];
    if ([value isEqualToString:@"ja"]) return KGLanguageJapanese;
    if ([value isEqualToString:@"en"]) return KGLanguageEnglish;
    NSString *preferred = NSLocale.preferredLanguages.firstObject ?: @"en";
    return [preferred hasPrefix:@"ja"] ? KGLanguageJapanese : KGLanguageEnglish;
}

void KGLanguageSet(KGLanguageMode mode) {
    [NSUserDefaults.standardUserDefaults setObject:(mode == KGLanguageJapanese ? @"ja" : @"en")
                                            forKey:KGLanguageDefaultsKey];
    [NSUserDefaults.standardUserDefaults synchronize];
    [NSNotificationCenter.defaultCenter postNotificationName:KGLanguageDidChangeNotification object:nil];
}

NSString *KGLanguageCode(void) {
    return KGLanguageCurrent() == KGLanguageJapanese ? @"ja" : @"en";
}

BOOL KGLanguageIsJapanese(void) {
    return KGLanguageCurrent() == KGLanguageJapanese;
}

NSString *KGLocalized(NSString *english, NSString *japanese) {
    return KGLanguageIsJapanese() ? japanese : english;
}
