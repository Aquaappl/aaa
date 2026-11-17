// Localization contract: the tables are the only place UI text is translated,
// every key used in the source has an entry, and lookups fall back safely.
#import <Foundation/Foundation.h>
#import "KGLocalizedText.h"
#include <stdlib.h>

static int checks = 0;
static void check(BOOL condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(1);
    }
    checks++;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *root = argc > 1 ? @(argv[1]) : @".";
        setenv("KAGURA_SOURCE_ROOT", root.fileSystemRepresentation, 1);
        NSString *directory = [root stringByAppendingPathComponent:@"Resources/Localization"];
        NSFileManager *fm = NSFileManager.defaultManager;

        // Every table must be a readable plist of string pairs.
        NSArray<NSString *> *tables = @[@"en.strings", @"ja.strings"];
        NSMutableDictionary<NSString *, NSDictionary *> *loaded = [NSMutableDictionary dictionary];
        for (NSString *name in tables) {
            NSString *path = [directory stringByAppendingPathComponent:name];
            check([fm fileExistsAtPath:path], "translation table exists");
            NSDictionary *table = [NSDictionary dictionaryWithContentsOfFile:path];
            check([table isKindOfClass:NSDictionary.class], "translation table parses");
            for (id key in table)
                check([key isKindOfClass:NSString.class] && [table[key] isKindOfClass:NSString.class],
                      "translation entries are string pairs");
            loaded[name] = table;
        }
        check(loaded[@"en.strings"].count == 0, "English is the source language, so its table stays empty");

        // Every UI key in the sources is translated. Keys are the English text.
        NSMutableSet<NSString *> *keys = [NSMutableSet set];
        NSRegularExpression *localized = [NSRegularExpression regularExpressionWithPattern:
            @"KGLocalizedText\\(@\"((?:[^\"\\\\]|\\\\.)*)\"" options:0 error:nil];
        NSRegularExpression *beta = [NSRegularExpression regularExpressionWithPattern:
            @"KGBetaText\\(@\"((?:[^\"\\\\]|\\\\.)*)\",\\s*@\"((?:[^\"\\\\]|\\\\.)*)\"\\)" options:0 error:nil];
        NSDirectoryEnumerator *files = [fm enumeratorAtPath:[root stringByAppendingPathComponent:@"Sources"]];
        for (NSString *relative in files) {
            if (![relative.pathExtension isEqualToString:@"m"]) continue;
            NSString *source = [NSString stringWithContentsOfFile:
                [[root stringByAppendingPathComponent:@"Sources"] stringByAppendingPathComponent:relative]
                encoding:NSUTF8StringEncoding error:nil];
            if (!source.length) continue;
            NSRange whole = NSMakeRange(0, source.length);
            [localized enumerateMatchesInString:source options:0 range:whole usingBlock:^(NSTextCheckingResult *match, NSMatchingFlags flags, BOOL *stop) {
                (void)flags;
                [keys addObject:[source substringWithRange:[match rangeAtIndex:1]]];
            }];
            [beta enumerateMatchesInString:source options:0 range:whole usingBlock:^(NSTextCheckingResult *match, NSMatchingFlags flags, BOOL *stop) {
                (void)flags;
                [keys addObject:[source substringWithRange:[match rangeAtIndex:2]]];
            }];
        }
        check(keys.count > 100, "source scan found the UI strings");
        NSDictionary *japanese = loaded[@"ja.strings"];
        NSMutableArray<NSString *> *missing = [NSMutableArray array];
        for (NSString *key in keys) {
            NSString *unescaped = [key stringByReplacingOccurrencesOfString:@"\\n" withString:@"\n"];
            if (!japanese[key] && !japanese[unescaped]) [missing addObject:key];
        }
        if (missing.count) fprintf(stderr, "missing translations: %s\n",
            [[missing componentsJoinedByString:@", "] UTF8String]);
        check(missing.count == 0, "every UI key has a Japanese translation");

        // Lookup behaviour: English source passes through, Japanese uses the table.
        setenv("KAGURA_LANGUAGE", "en", 1);
        KGReloadTranslations();
        check([KGLocalizedText(@"Cancel", nil) isEqualToString:@"Cancel"], "English returns the source text");
        check([KGLocalizedText(@"%ld days remaining. Ends: %@", (long)3, @"Nov 30")
            isEqualToString:@"3 days remaining. Ends: Nov 30"], "English formats the source text");
        check([KGLocalizedText(@"Untranslated string", nil) isEqualToString:@"Untranslated string"],
            "a missing key falls back to English");
        check(KGTranslationForKey(@"Not a key") == nil, "unknown keys are reported as missing");

        setenv("KAGURA_LANGUAGE", "ja", 1);
        KGReloadTranslations();
        check([KGLocalizedText(@"Cancel", nil) isEqualToString:@"キャンセル"], "Japanese uses the table");
        check([KGLocalizedText(@"Ended: %@", @"Nov 30") isEqualToString:@"終了日: Nov 30"],
            "Japanese keeps the format specifiers");
        check([KGLocalizedText(@"Untranslated string", nil) isEqualToString:@"Untranslated string"],
            "Japanese falls back for a missing key");
        check([KGLocalizedText(@"100%% sure", nil) isEqualToString:@"100% sure"],
            "a lone percent sign is not treated as a format");
        check([KGLocalizedText(@"%ld days remaining. Ends: %@", (long)2, @"Nov 30")
            isEqualToString:@"残り 2 日です。終了日: Nov 30"], "Japanese formats the translation");

        printf("PASS: localization tables (%d assertions)\n", checks);
    }
    return 0;
}
