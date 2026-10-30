#import "KGInstalledTweaks.h"
#import <CommonCrypto/CommonDigest.h>

static NSString *KGInstalledDigest(NSData *data) {
    if (!data) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *text = [NSMutableString string];
    for (unsigned i = 0; i < sizeof(digest); i++) [text appendFormat:@"%02x", digest[i]];
    return text;
}

NSDictionary *KGReconcileInstalledTweaks(NSArray<NSString *> *roots, NSString *cache, NSString *signingContext,
    BOOL (^prepare)(NSString *, NSError **), void (^log)(NSString *)) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *manifestPath = [cache stringByAppendingPathComponent:@"manifest.plist"];
    NSDictionary *old = [NSDictionary dictionaryWithContentsOfFile:manifestPath] ?: @{};
    NSMutableDictionary *manifest = [old mutableCopy];
    NSMutableDictionary *sources = [NSMutableDictionary dictionary];
    NSMutableSet *managed = [NSMutableSet setWithArray:old.allKeys];
    NSMutableArray *ready = [NSMutableArray array];
    for (NSString *root in roots) {
        for (NSString *entry in [[fm contentsOfDirectoryAtPath:root error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
            if (![entry.pathExtension isEqualToString:@"dylib"] || [entry containsString:@".disabled"] || [entry hasPrefix:@"."]) continue;
            if (!sources[entry]) sources[entry] = [root stringByAppendingPathComponent:entry];
            [managed addObject:entry];
        }
    }
    [fm createDirectoryAtPath:cache withIntermediateDirectories:YES attributes:nil error:nil];
    for (NSString *entry in [managed.allObjects sortedArrayUsingSelector:@selector(compare:)]) {
        NSString *source = sources[entry];
        if (!source) {
            // Keep the receipt and cached binary for rollback, but do not load it.
            manifest[entry] = @{@"removed": @YES};
            continue;
        }
        NSString *filter = [source.stringByDeletingPathExtension stringByAppendingPathExtension:@"plist"];
        NSData *data = [NSData dataWithContentsOfFile:source];
        NSData *filterData = [NSData dataWithContentsOfFile:filter];
        BOOL unreadableFilter = [fm fileExistsAtPath:filter] && !filterData;
        NSString *digest = KGInstalledDigest(data);
        NSString *filterDigest = filterData ? KGInstalledDigest(filterData) : @"absent";
        NSString *fingerprint = digest ? [NSString stringWithFormat:@"prepare-v2:%@:%@:%@", signingContext ?: @"", digest, filterDigest] : nil;
        NSDictionary *previous = [old[entry] isKindOfClass:NSDictionary.class] ? old[entry] : @{};
        NSString *relative = previous[@"binary"];
        NSString *existing = [relative isKindOfClass:NSString.class] ? [cache stringByAppendingPathComponent:relative] : nil;
        if (fingerprint && [previous[@"fingerprint"] isEqual:fingerprint] &&
            [existing hasPrefix:[cache stringByAppendingString:@"/"]] &&
            ![relative.pathComponents containsObject:@".."] && [fm fileExistsAtPath:existing]) {
            [ready addObject:existing];
            continue;
        }
        // A new generation retains the preceding signed copy for recovery. A
        // failed prepare never publishes an unsigned binary or reuses old code.
        NSString *generation = NSUUID.UUID.UUIDString;
        NSString *directory = [cache stringByAppendingPathComponent:generation];
        NSString *binary = [directory stringByAppendingPathComponent:entry];
        NSError *error = nil;
        BOOL ok = data && !unreadableFilter && [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error] &&
            [fm copyItemAtPath:source toPath:binary error:&error];
        if (ok && filterData) {
            id plist = [NSPropertyListSerialization propertyListWithData:filterData options:0 format:NULL error:&error];
            ok = [plist isKindOfClass:NSDictionary.class] && [filterData writeToFile:
                [binary.stringByDeletingPathExtension stringByAppendingPathExtension:@"plist"] options:NSDataWritingAtomic error:&error];
        }
        if (ok) ok = prepare && prepare(binary, &error);
        if (ok) {
            manifest[entry] = @{@"fingerprint": fingerprint,
                @"binary": [generation stringByAppendingPathComponent:entry], @"source": source};
            [ready addObject:binary];
        } else {
            // Preserve the old receipt, including on a first-install failure.
            manifest[entry] = previous.count ? previous : @{@"failed": @YES};
        }
        if (log) log([NSString stringWithFormat:@"%@ prepare=%d %@", entry, ok, error.localizedDescription ?: @""]);
    }
    BOOL persisted = YES;
    if (![manifest isEqual:old]) {
        if ([fm fileExistsAtPath:manifestPath]) {
            NSString *backup = [cache stringByAppendingPathComponent:
                [NSString stringWithFormat:@"manifest.previous-%@.plist", NSUUID.UUID.UUIDString]];
            persisted = [fm copyItemAtPath:manifestPath toPath:backup error:nil];
        }
        if (persisted) persisted = [manifest writeToFile:manifestPath atomically:YES];
    }
    if (!persisted) {
        if (log) log(@"Could not persist installed-tweak receipts; refusing prepared copies");
        [ready removeAllObjects];
    }
    return @{@"paths": ready, @"managedNames": managed};
}
