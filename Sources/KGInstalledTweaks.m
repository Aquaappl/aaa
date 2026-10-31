#import "KGInstalledTweaks.h"
#import <CommonCrypto/CommonDigest.h>
#import <fcntl.h>
#import <mach-o/loader.h>
#import <sys/stat.h>
#import <unistd.h>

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

NSString *KGPrepareInstalledSupportLibrary(NSString *source, NSString *cache, NSString *signingContext,
    BOOL (^prepare)(NSString *, NSError **), NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSData *data = [NSData dataWithContentsOfFile:source options:0 error:error];
    if (!data) return nil;
    NSString *key = KGInstalledDigest([[NSString stringWithFormat:@"prepare-v1:%@:%@", signingContext ?: @"",
        KGInstalledDigest(data)] dataUsingEncoding:NSUTF8StringEncoding]);
    NSString *root = [cache stringByAppendingPathComponent:@"Support"];
    NSString *directory = [root stringByAppendingPathComponent:key];
    NSString *binary = [directory stringByAppendingPathComponent:source.lastPathComponent];
    if ([fm fileExistsAtPath:binary]) return binary;
    NSString *staging = [root stringByAppendingPathComponent:[@".staging-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSString *candidate = [staging stringByAppendingPathComponent:source.lastPathComponent];
    BOOL ok = [fm createDirectoryAtPath:staging withIntermediateDirectories:YES attributes:nil error:error] &&
        [fm copyItemAtPath:source toPath:candidate error:error] && prepare(candidate, error) &&
        [fm moveItemAtPath:staging toPath:directory error:error];
    if (!ok) [fm removeItemAtPath:staging error:nil];
    return ok ? binary : nil;
}

NSDictionary *KGMachOLoadInfo(NSString *path) {
    NSMutableArray *dylibs = [NSMutableArray array], *rpaths = [NSMutableArray array];
    NSDictionary *result = @{@"dylibs": dylibs, @"rpaths": rpaths};
    NSFileHandle *file = [NSFileHandle fileHandleForReadingAtPath:path];
    NSData *headerData = [file readDataOfLength:sizeof(struct mach_header_64)];
    if (headerData.length < sizeof(struct mach_header_64)) { [file closeFile]; return result; }
    struct mach_header_64 header;
    memcpy(&header, headerData.bytes, sizeof(header));
    if (header.magic != MH_MAGIC_64) { [file closeFile]; return result; }
    NSData *commands = [file readDataOfLength:header.sizeofcmds];
    [file closeFile];
    const uint8_t *base = commands.bytes;
    size_t offset = 0;
    for (uint32_t i = 0; i < header.ncmds && offset + sizeof(struct load_command) <= commands.length; i++) {
        const struct load_command *command = (const struct load_command *)(base + offset);
        if (command->cmdsize < sizeof(struct load_command) || offset + command->cmdsize > commands.length) break;
        uint32_t nameOffset = 0;
        NSMutableArray *list = nil;
        if (command->cmd == LC_LOAD_DYLIB || command->cmd == LC_LOAD_WEAK_DYLIB || command->cmd == LC_REEXPORT_DYLIB) {
            if (command->cmdsize >= sizeof(struct dylib_command)) {
                nameOffset = ((const struct dylib_command *)command)->dylib.name.offset;
                list = dylibs;
            }
        } else if (command->cmd == LC_RPATH && command->cmdsize >= sizeof(struct rpath_command)) {
            nameOffset = ((const struct rpath_command *)command)->path.offset;
            list = rpaths;
        }
        if (list && nameOffset < command->cmdsize) {
            const char *name = (const char *)command + nameOffset;
            size_t length = strnlen(name, command->cmdsize - nameOffset);
            NSString *value = [[NSString alloc] initWithBytes:name length:length encoding:NSUTF8StringEncoding];
            if (value.length) [list addObject:value];
        }
        offset += command->cmdsize;
    }
    return result;
}

static NSString *KGExistingFile(NSString *path) {
    BOOL directory = NO;
    return [NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&directory] && !directory ? path : nil;
}

// One candidate path, after @-prefixes are expanded, mapped onto the package tree.
static NSString *KGMapBootstrapPath(NSString *path, NSString *bootstrap, NSString *root, BOOL (^systemProvides)(NSString *)) {
    if (![path hasPrefix:@"/"]) return nil;
    path = path.stringByStandardizingPath;
    if ([path hasPrefix:@"/private/var/"]) path = [path substringFromIndex:@"/private".length];
    if ([path hasPrefix:@"/var/jb/"])
        return KGExistingFile([bootstrap stringByAppendingPathComponent:[path substringFromIndex:@"/var/jb/".length]]);
    NSString *standardRoot = root.stringByStandardizingPath;
    if ([path hasPrefix:[standardRoot stringByAppendingString:@"/"]]) return KGExistingFile(path);
    if ([path hasPrefix:@"/System/"] || (systemProvides && systemProvides(path))) return nil;
    return KGExistingFile([bootstrap stringByAppendingPathComponent:path]) ?:
        KGExistingFile([root stringByAppendingPathComponent:path]);
}

static NSString *KGExpandLoaderPath(NSString *path, NSString *sourceDirectory, NSString *bootstrap) {
    static NSString *const prefix = @"@loader_path/";
    if ([path isEqualToString:@"@loader_path"]) return sourceDirectory;
    if (![path hasPrefix:prefix]) return path;
    NSString *relative = [path substringFromIndex:prefix.length];
    if ([relative hasPrefix:@".jbroot/"])
        return [bootstrap stringByAppendingPathComponent:[relative substringFromIndex:@".jbroot/".length]];
    return sourceDirectory ? [sourceDirectory stringByAppendingPathComponent:relative] : nil;
}

NSString *KGResolveBootstrapLibrary(NSString *name, NSArray<NSString *> *rpaths, NSString *sourceDirectory,
    NSString *bootstrap, NSString *root, BOOL (^systemProvides)(NSString *)) {
    if ([name hasPrefix:@"@loader_path/.KG"] || [name isEqualToString:@"@loader_path/libprefs"]) return nil;
    if ([name hasPrefix:@"@rpath/"]) {
        NSString *relative = [name substringFromIndex:@"@rpath/".length];
        for (NSString *rpath in rpaths) {
            NSString *directory = KGExpandLoaderPath(rpath, sourceDirectory, bootstrap);
            NSString *found = directory ? KGMapBootstrapPath([directory stringByAppendingPathComponent:relative],
                bootstrap, root, systemProvides) : nil;
            if (found) return found;
        }
        return nil;
    }
    NSString *expanded = KGExpandLoaderPath(name, sourceDirectory, bootstrap);
    return expanded ? KGMapBootstrapPath(expanded, bootstrap, root, systemProvides) : nil;
}

static void KGWalkDependencies(NSString *binary, NSString *sourceDirectory, NSString *bootstrap, NSString *root,
    BOOL (^systemProvides)(NSString *), NSDictionary *(^inspect)(NSString *), NSString *(^prepare)(NSString *, NSError **),
    void (^log)(NSString *), NSMutableSet *visited, NSMutableArray *order) {
    NSDictionary *info = inspect(binary);
    for (NSString *name in info[@"dylibs"]) {
        NSString *source = KGResolveBootstrapLibrary(name, info[@"rpaths"], sourceDirectory, bootstrap, root, systemProvides);
        if (!source || [visited containsObject:source]) continue;
        [visited addObject:source];
        NSError *error = nil;
        NSString *prepared = prepare(source, &error);
        if (!prepared) {
            if (log) log([NSString stringWithFormat:@"%@ needed by %@ not prepared: %@", source.lastPathComponent,
                binary.lastPathComponent, error.localizedDescription ?: @"-"]);
            continue;
        }
        KGWalkDependencies(prepared, source.stringByDeletingLastPathComponent, bootstrap, root, systemProvides,
            inspect, prepare, log, visited, order);
        [order addObject:prepared];
    }
}

NSArray<NSString *> *KGPrepareDependencyClosure(NSString *binary, NSString *sourceDirectory,
    NSString *bootstrap, NSString *root, BOOL (^systemProvides)(NSString *),
    NSDictionary *(^inspect)(NSString *), NSString *(^prepare)(NSString *, NSError **), void (^log)(NSString *)) {
    NSMutableArray *order = [NSMutableArray array];
    KGWalkDependencies(binary, sourceDirectory, bootstrap, root, systemProvides, inspect ?: ^(NSString *path) {
        return KGMachOLoadInfo(path);
    }, prepare, log, [NSMutableSet set], order);
    return order;
}

BOOL KGInstalledPackagesBusy(NSString *dpkgDirectory) {
    if (!dpkgDirectory.length) return NO;
    // dpkg guards its database with fcntl write locks; try to take the same
    // locks without blocking to learn whether a transaction is in flight.
    for (NSString *name in @[@"lock-frontend", @"lock"]) {
        NSString *path = [dpkgDirectory stringByAppendingPathComponent:name];
        int fd = open(path.fileSystemRepresentation, O_RDWR | O_CREAT, 0644);
        if (fd < 0) return errno != ENOENT;
        struct flock lock;
        memset(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        int status = fcntl(fd, F_SETLK, &lock);
        int savedError = errno;
        close(fd);
        if (status != 0 && (savedError == EAGAIN || savedError == EACCES)) return YES;
    }
    return NO;
}

// dpkg list files spell paths as ./usr/lib/x.dylib, /var/jb/usr/lib/x.dylib or
// usr/lib/x.dylib; reduce them to a bootstrap-relative form.
static NSString *KGInPlaceListEntry(NSString *entry) {
    NSString *normalized = [entry stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([normalized hasPrefix:@"./"]) normalized = [normalized substringFromIndex:2];
    if ([normalized hasPrefix:@"/"]) normalized = [normalized substringFromIndex:1];
    if ([normalized hasPrefix:@"var/jb/"]) normalized = [normalized substringFromIndex:@"var/jb/".length];
    return normalized;
}

static NSString *KGInPlaceFileDigest(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    return KGInstalledDigest(data);
}

NSInteger KGInPlaceSignInstalledPackages(NSString *dpkgDirectory, NSString *bootstrap,
    NSString *manifestPath, NSString *signingContext,
    BOOL (^prepare)(NSString *binary, NSError **error), void (^log)(NSString *message), NSError **error) {
    if (!dpkgDirectory.length || !bootstrap.length || !manifestPath.length || !prepare) {
        if (error) *error = [NSError errorWithDomain:@"KGInstalledTweaks" code:1
            userInfo:@{NSLocalizedDescriptionKey: @"incomplete in-place signing arguments"}];
        return -1;
    }
    if (KGInstalledPackagesBusy(dpkgDirectory)) {
        if (error) *error = [NSError errorWithDomain:@"KGInstalledTweaks" code:2
            userInfo:@{NSLocalizedDescriptionKey: @"dpkg is busy"}];
        return -1;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *infoDirectory = [dpkgDirectory stringByAppendingPathComponent:@"info"];
    NSData *manifestData = [NSData dataWithContentsOfFile:manifestPath];
    NSDictionary *loaded = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:nil] : nil;
    NSMutableDictionary *manifest = [loaded isKindOfClass:NSDictionary.class] ? [loaded mutableCopy]
        : [NSMutableDictionary dictionary];
    NSMutableDictionary *updated = [NSMutableDictionary dictionary];
    NSMutableSet *seen = [NSMutableSet set];
    NSInteger signedCount = 0, skippedCount = 0, failedCount = 0;
    for (NSString *list in [[fm contentsOfDirectoryAtPath:infoDirectory error:nil]
                              sortedArrayUsingSelector:@selector(compare:)]) {
        if (![list.pathExtension isEqualToString:@"list"]) continue;
        NSString *content = [NSString stringWithContentsOfFile:
            [infoDirectory stringByAppendingPathComponent:list]
            encoding:NSUTF8StringEncoding error:nil];
        if (!content.length) continue;
        for (NSString *line in [content componentsSeparatedByString:@"\n"]) {
            NSString *relative = KGInPlaceListEntry(line);
            if (!relative.length || [seen containsObject:relative]) continue;
            [seen addObject:relative];
            NSString *path = [bootstrap stringByAppendingPathComponent:relative];
            NSDictionary *attributes = [fm attributesOfItemAtPath:path error:nil];
            if (!attributes) continue;
            if ([attributes[NSFileType] isEqualToString:NSFileTypeSymbolicLink]) continue;
            struct stat info;
            if (lstat(path.fileSystemRepresentation, &info) != 0 || !S_ISREG(info.st_mode)) continue;
            FILE *fp = fopen(path.fileSystemRepresentation, "rb");
            if (!fp) continue;
            uint32_t magic = 0;
            size_t got = fread(&magic, 1, 4, fp);
            fclose(fp);
            if (got < 4 || magic != MH_MAGIC_64) {
                if (magic == 0xbebafecau || magic == 0xcafebabeu || magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_CIGAM_64)
                    if (log) log([NSString stringWithFormat:@"%@ is a fat binary; not signed in place", relative]);
                continue;
            }
            unsigned long long size = [attributes[NSFileSize] unsignedLongLongValue];
            NSDictionary *record = manifest[relative];
            if (record && [record[@"size"] unsignedLongLongValue] == size &&
                [record[@"context"] isEqualToString:signingContext] &&
                [record[@"hash"] isEqualToString:KGInPlaceFileDigest(path)]) {
                skippedCount++;
                updated[relative] = record;
                continue;
            }
            NSError *fileError = nil;
            if (!prepare(path, &fileError)) {
                failedCount++;
                if (log) log([NSString stringWithFormat:@"%@ not signed: %@", relative,
                    fileError.localizedDescription ?: @"unknown"]);
                continue;
            }
            NSString *digest = KGInPlaceFileDigest(path);
            NSDictionary *newAttributes = [fm attributesOfItemAtPath:path error:nil];
            updated[relative] = @{
                @"size": newAttributes[NSFileSize] ?: @(size),
                @"hash": digest ?: @"",
                @"context": signingContext,
            };
            signedCount++;
        }
    }
    (void)skippedCount;
    NSData *json = [NSJSONSerialization dataWithJSONObject:updated options:NSJSONWritingPrettyPrinted error:error];
    if (!json) return -1;
    if (![fm createDirectoryAtPath:manifestPath.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:error]) return -1;
    if (![json writeToFile:manifestPath atomically:YES]) {
        if (error) *error = [NSError errorWithDomain:@"KGInstalledTweaks" code:3
            userInfo:@{NSLocalizedDescriptionKey: @"cannot write the in-place signing manifest"}];
        return -1;
    }
    if (log) log([NSString stringWithFormat:@"signed %ld, current %ld, failed %ld of %ld package files",
        (long)signedCount, (long)skippedCount, (long)failedCount, (long)seen.count]);
    return signedCount;
}
