#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, KGLanguageMode) {
    KGLanguageEnglish = 0,
    KGLanguageJapanese = 1,
};

/// KAGURA-wide UI language. The host and Settings use the same defaults key.
extern NSString *const KGLanguageDefaultsKey;
extern NSNotificationName const KGLanguageDidChangeNotification;

KGLanguageMode KGLanguageCurrent(void);
void KGLanguageSet(KGLanguageMode mode);
/// "en" or "ja"; follows the device language until the user chooses one.
NSString *KGLanguageCode(void);
BOOL KGLanguageIsJapanese(void);
/// english is returned for English, japanese for Japanese.
NSString *KGLocalized(NSString *english, NSString *japanese);

NS_ASSUME_NONNULL_END
