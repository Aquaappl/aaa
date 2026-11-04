#pragma once
#import <Foundation/Foundation.h>

// Preserve the first stanza, byte-for-byte. Only semantically identical
// duplicates (including all unknown fields) may be removed, never conflicts.
static inline NSString *KGDpkgRemoveIdenticalDuplicates(NSString *status) {
    NSMutableDictionary *seen = [NSMutableDictionary dictionary];
    NSMutableArray *kept = [NSMutableArray array];
    BOOL changed = NO;
    for (NSString *block in [status componentsSeparatedByString:@"\n\n"]) {
        NSMutableDictionary *fields = [NSMutableDictionary dictionary];
        NSString *last = nil;
        BOOL valid = YES;
        for (NSString *line in [block componentsSeparatedByString:@"\n"]) {
            if (!line.length) continue;
            if ([line hasPrefix:@" "] || [line hasPrefix:@"\t"]) {
                if (!last) { valid = NO; break; }
                fields[last] = [fields[last] stringByAppendingFormat:@"\n%@", line];
                continue;
            }
            NSRange colon = [line rangeOfString:@":"];
            if (!colon.length) { valid = NO; break; }
            last = [line substringToIndex:colon.location];
            if (fields[last]) { valid = NO; break; }
            fields[last] = [[line substringFromIndex:colon.location + 1]
                stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        }
        if (!valid) return nil;
        NSString *package = fields[@"Package"], *arch = fields[@"Architecture"];
        if (package.length) {
            NSString *key = [NSString stringWithFormat:@"%@/%@", package, arch ?: @""];
            if (seen[key]) {
                if (![seen[key] isEqual:fields]) return nil;
                changed = YES;
                continue;
            }
            seen[key] = fields;
        }
        [kept addObject:block];
    }
    if (!changed) return status;
    NSString *result = [kept componentsJoinedByString:@"\n\n"];
    if ([status hasSuffix:@"\n"] && ![result hasSuffix:@"\n"]) result = [result stringByAppendingString:@"\n"];
    return result;
}
