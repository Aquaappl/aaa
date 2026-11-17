#pragma once
#import <Foundation/Foundation.h>
#import "KGLocalizedText.h"

// Real values live in KGBetaConfig.local.h (gitignored). A clean checkout still
// builds; telemetry is simply disabled until the local header is supplied.
#if __has_include("KGBetaConfig.local.h")
#import "KGBetaConfig.local.h"
#endif

#ifndef KGBETA_CHANNEL
#define KGBETA_CHANNEL @"public"
#endif

// Fixed end date for the closed beta (JST).
#ifndef KGBETA_EXPIRES
#define KGBETA_EXPIRES @""
#endif

#ifndef KGBETA_ENDPOINT
#define KGBETA_ENDPOINT @""
#endif

#ifndef KGBETA_TOKEN
#define KGBETA_TOKEN @""
#endif

// Discord message/channel with the firmware ZIP. Empty means "ask the beta
// operator"; the onboarding still lets the tester pick a local ZIP.
#ifndef KGBETA_FIRMWARE_URL
#define KGBETA_FIRMWARE_URL @""
#endif

static inline NSString *KGBetaLanguageCode(void) {
    const char *override = getenv("KAGURA_LANGUAGE");
    if (override && override[0]) return strcmp(override, "ja") == 0 ? @"ja" : @"en";
    NSString *value = [NSUserDefaults.standardUserDefaults stringForKey:@"KAGURA_LANGUAGE"];
    if ([value isEqualToString:@"ja"] || [value isEqualToString:@"en"]) return value;
    NSString *language = NSLocale.preferredLanguages.firstObject ?: @"en";
    return [language hasPrefix:@"ja"] ? @"ja" : @"en";
}
static inline BOOL KGBetaIsJapanese(void) {
    return [KGBetaLanguageCode() isEqualToString:@"ja"];
}

// Onboarding text is translated from the English source in
// Resources/Localization; the Japanese argument stays as the reference
// translation for keys that are not in the table yet.
static inline NSString *KGBetaText(NSString *japanese, NSString *english) {
    NSString *translated = KGTranslationForKey(english);
    if (translated) return translated;
    return KGBetaIsJapanese() ? japanese : english;
}

static inline NSString *KGBetaConfiguredString(const char *value) {
    return value ? [NSString stringWithUTF8String:value] : @"";
}
