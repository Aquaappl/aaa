#import <Foundation/Foundation.h>

// The URL scheme this build registers. The free/dev and store builds can be
// installed side by side; each must use a distinct scheme or iOS routes the
// certificate callback to whichever app registered "kagura" first.
static inline NSString *KGAppURLScheme(void) {
    id value = [NSBundle.mainBundle objectForInfoDictionaryKey:@"KAGURAURLScheme"];
    if ([value isKindOfClass:NSString.class] && [value length]) return value;
    return @"kagura";
}
