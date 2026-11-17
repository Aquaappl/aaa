#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// UI text lives in Resources/Localization/<language>.strings, keyed by the
// English text. Callers pass the English string with its format specifiers;
// the table only stores the translation, so no key catalog has to be kept in
// sync with the source. A missing entry falls back to the English text.
//
//   KGLocalizedText(@"Open in app", nil)
//   KGLocalizedText(@"%ld days remaining. Ends: %@", (long)days, date)
NSString *KGLocalizedText(NSString *english, ...) NS_FORMAT_FUNCTION(1, 2);
/// The raw translation for a key, or nil when the table has no entry.
NSString * _Nullable KGTranslationForKey(NSString *key);
/// Drops the cached table so the next lookup reflects a language change.
void KGReloadTranslations(void);

NS_ASSUME_NONNULL_END
