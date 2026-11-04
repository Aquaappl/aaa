#pragma once
#import <Foundation/Foundation.h>

static inline void KGCollectPreferenceDomains(id value, NSMutableSet *domains) {
    if ([value isKindOfClass:NSDictionary.class]) {
        id domain = value[@"defaults"];
        if ([domain isKindOfClass:NSString.class] && [domain containsString:@"."] &&
            ![domain hasPrefix:@"com.apple."] && ![domain hasPrefix:@"group."] &&
            [domain rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/\\\n\r"]].location == NSNotFound)
            [domains addObject:domain];
        for (id child in [value allValues]) KGCollectPreferenceDomains(child, domains);
    } else if ([value isKindOfClass:NSArray.class]) {
        for (id child in value) KGCollectPreferenceDomains(child, domains);
    }
}

// Only explicitly declared installed preference domains are shared. App defaults
// and arbitrary suite names must retain their normal per-container isolation.
static inline NSSet *KGInstalledPreferenceDomains(NSString *bindfs) {
    NSMutableSet *domains = [NSMutableSet set];
    if (!bindfs.length) return domains;
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *relative in @[@"var/jb/Library/PreferenceBundles", @"Library/PreferenceBundles"]) {
        NSString *root = [bindfs stringByAppendingPathComponent:relative];
        for (NSString *entry in [fm enumeratorAtPath:root]) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"plist"]) continue;
            NSData *data = [NSData dataWithContentsOfFile:[root stringByAppendingPathComponent:entry]];
            if (data) KGCollectPreferenceDomains([NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL], domains);
        }
    }
    return [domains copy];
}
