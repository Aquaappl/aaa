#import "KGLocalizedText.h"
#import "KGLanguage.h"

// Translation tables ship as .strings files beside the executable. The English
// table is the source text itself; Japanese is the reference translation.
static NSDictionary<NSString *, NSString *> *gTranslations;
static NSString *gTranslationsLanguage;

// Reads a quoted string starting at *index (which points at the opening quote)
// and leaves *index just past the closing quote.
static BOOL KGTranslationScanQuoted(NSString *text, NSUInteger *index, NSMutableString *out) {
    NSUInteger length = text.length;
    if (*index >= length || [text characterAtIndex:*index] != '"') return NO;
    (*index)++;
    while (*index < length) {
        unichar character = [text characterAtIndex:*index];
        (*index)++;
        if (character == '"') return YES;
        if (character != '\\' || *index >= length) {
            [out appendFormat:@"%C", character];
            continue;
        }
        unichar escaped = [text characterAtIndex:*index];
        (*index)++;
        switch (escaped) {
            case 'n': [out appendString:@"\n"]; break;
            case 't': [out appendString:@"\t"]; break;
            case 'r': [out appendString:@"\r"]; break;
            case '"': [out appendString:@"\""]; break;
            case '\\': [out appendString:@"\\"]; break;
            default: [out appendFormat:@"%C", escaped]; break;
        }
    }
    return NO;
}

static NSString *KGLocalizationDirectory(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    // A source checkout (test binaries, diagnostics) points at its own tables.
    const char *root = getenv("KAGURA_SOURCE_ROOT");
    if (root && root[0]) {
        NSString *candidate = [[NSString stringWithUTF8String:root]
            stringByAppendingPathComponent:@"Resources/Localization"];
        if ([fm fileExistsAtPath:candidate]) return candidate;
    }
    NSString *directory = [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Localization"];
    return [fm fileExistsAtPath:directory] ? directory : nil;
}

// "key" = "value"; pairs, with // and /* */ comments, as written by hand.
static NSDictionary<NSString *, NSString *> *KGTranslationTableFromText(NSString *text) {
    NSMutableDictionary *strings = [NSMutableDictionary dictionary];
    NSUInteger length = text.length, index = 0;
    while (index < length) {
        unichar character = [text characterAtIndex:index];
        if (character == '/' && index + 1 < length && [text characterAtIndex:index + 1] == '*') {
            NSRange end = [text rangeOfString:@"*/" options:0 range:NSMakeRange(index + 2, length - index - 2)];
            index = end.location == NSNotFound ? length : NSMaxRange(end);
            continue;
        }
        if (character == '/' && index + 1 < length && [text characterAtIndex:index + 1] == '/') {
            NSRange end = [text rangeOfString:@"\n" options:0 range:NSMakeRange(index, length - index)];
            index = end.location == NSNotFound ? length : NSMaxRange(end);
            continue;
        }
        if (character != '"') { index++; continue; }
        NSMutableString *key = [NSMutableString string];
        if (!KGTranslationScanQuoted(text, &index, key)) break;
        while (index < length && [text characterAtIndex:index] != '"' &&
               [text characterAtIndex:index] != '=') index++;
        if (index >= length || [text characterAtIndex:index] != '=') continue;
        index++;
        while (index < length && [text characterAtIndex:index] != '"') index++;
        NSMutableString *value = [NSMutableString string];
        if (!KGTranslationScanQuoted(text, &index, value)) break;
        if (key.length) strings[key] = value;
    }
    return strings;
}

static NSDictionary<NSString *, NSString *> *KGTranslationTable(void) {
    NSString *language = KGLanguageCode();
    if (gTranslations && [gTranslationsLanguage isEqual:language]) return gTranslations;
    gTranslationsLanguage = language;
    gTranslations = @{};
    NSString *directory = KGLocalizationDirectory();
    NSString *path = directory ? [directory stringByAppendingPathComponent:
        [language stringByAppendingPathExtension:@"strings"]] : nil;
    if (!path.length) return gTranslations;
    NSDictionary *table = [NSDictionary dictionaryWithContentsOfFile:path];
    if (![table isKindOfClass:NSDictionary.class]) {
        // .strings is a plist; a malformed file must not take the UI down.
        // Read it as text so a checkout that has not been converted yet works.
        NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        table = text.length ? KGTranslationTableFromText(text) : nil;
    }
    if (![table isKindOfClass:NSDictionary.class]) {
        NSLog(@"[localization] unreadable table %@", path.lastPathComponent);
        return gTranslations;
    }
    NSMutableDictionary *strings = [NSMutableDictionary dictionaryWithCapacity:table.count];
    for (id key in table) {
        id value = table[key];
        if ([key isKindOfClass:NSString.class] && [value isKindOfClass:NSString.class])
            strings[key] = value;
    }
    gTranslations = strings.copy;
    return gTranslations;
}

NSString *KGTranslationForKey(NSString *key) {
    if (![key isKindOfClass:NSString.class] || !key.length) return nil;
    return KGTranslationTable()[key];
}

void KGReloadTranslations(void) {
    gTranslations = nil;
    gTranslationsLanguage = nil;
}

NSString *KGLocalizedText(NSString *english, ...) {
    if (![english isKindOfClass:NSString.class]) return @"";
    NSString *translated = KGTranslationForKey(english) ?: english;
    BOOL hasArguments = NO;
    for (const char *scan = english.UTF8String; scan && *scan; scan++)
        if (*scan == '%' && scan[1] && scan[1] != '%') { hasArguments = YES; break; }
    if (!hasArguments) return translated;
    va_list arguments;
    va_start(arguments, english);
    NSString *formatted = [[NSString alloc] initWithFormat:translated arguments:arguments];
    va_end(arguments);
    return formatted ?: english;
}
