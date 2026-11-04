#import "KGInstalledTweaks.h"
#import <mach-o/dyld.h>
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

#ifndef F_OFD_SETLK
#define F_OFD_SETLK 90
#endif

static NSError *KGInPlaceError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"KGInstalledTweaks" code:code
        userInfo:@{NSLocalizedDescriptionKey: message}];
}

static void KGUnlockDpkg(NSArray<NSNumber *> *held) {
    for (NSNumber *fd in held) close(fd.intValue);
}

// Take dpkg's database locks without blocking and keep them until KGUnlockDpkg.
// Open file description locks are used so that closing another descriptor for
// the same file in this process cannot drop them silently. nil means a
// transaction owns the database (or the locks cannot be taken at all).
static NSArray<NSNumber *> *KGLockDpkg(NSString *dpkgDirectory) {
    NSMutableArray<NSNumber *> *held = [NSMutableArray array];
    for (NSString *name in @[@"lock-frontend", @"lock"]) {
        NSString *path = [dpkgDirectory stringByAppendingPathComponent:name];
        int fd = open(path.fileSystemRepresentation, O_RDWR | O_CREAT, 0644);
        struct flock lock;
        memset(&lock, 0, sizeof(lock));
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        if (fd < 0 || fcntl(fd, F_OFD_SETLK, &lock) != 0) {
            if (fd >= 0) close(fd);
            KGUnlockDpkg(held);
            return nil;
        }
        [held addObject:@(fd)];
    }
    return held;
}

BOOL KGInstalledPackagesBusy(NSString *dpkgDirectory) {
    if (!dpkgDirectory.length) return NO;
    // A non-empty updates directory is an interrupted transaction.
    NSArray *pending = [NSFileManager.defaultManager contentsOfDirectoryAtPath:
        [dpkgDirectory stringByAppendingPathComponent:@"updates"] error:nil];
    if (pending.count) return YES;
    NSArray *held = KGLockDpkg(dpkgDirectory);
    if (!held) return YES;
    KGUnlockDpkg(held);
    return NO;
}

// Packages dpkg considers completely installed ("install ok installed").
static NSSet<NSString *> *KGInstalledPackageNames(NSString *dpkgDirectory) {
    NSString *status = [NSString stringWithContentsOfFile:
        [dpkgDirectory stringByAppendingPathComponent:@"status"] encoding:NSUTF8StringEncoding error:nil];
    NSMutableSet *names = [NSMutableSet set];
    for (NSString *block in [status componentsSeparatedByString:@"\n\n"]) {
        NSString *name = nil;
        BOOL installed = NO;
        for (NSString *line in [block componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"Package:"])
                name = [[line substringFromIndex:8] stringByTrimmingCharactersInSet:
                    NSCharacterSet.whitespaceCharacterSet];
            else if ([line hasPrefix:@"Status:"])
                installed = [line hasSuffix:@"install ok installed"];
        }
        if (name.length && installed) [names addObject:name];
    }
    return names;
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

// YES for an arm64 thin image or a fat container; anything else is not ours to sign.
static BOOL KGInPlaceIsMachO(NSString *path) {
    FILE *fp = fopen(path.fileSystemRepresentation, "rb");
    if (!fp) return NO;
    uint32_t magic = 0;
    size_t got = fread(&magic, 1, 4, fp);
    fclose(fp);
    return got == 4 && (magic == MH_MAGIC_64 || magic == 0xbebafecau);
}

// Bootstrap-relative form of an absolute path inside the package tree, or nil.
static NSString *KGInPlaceRelative(NSString *bootstrap, NSString *absolutePath) {
    NSString *base = bootstrap.stringByResolvingSymlinksInPath;
    NSString *real = absolutePath.stringByResolvingSymlinksInPath;
    NSString *prefix = [base stringByAppendingString:@"/"];
    return [real hasPrefix:prefix] ? [real substringFromIndex:prefix.length] : nil;
}

static NSString *KGInPlaceRuntimeTargetsPath(NSString *manifestPath) {
    return [manifestPath.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"runtime-targets.json"];
}

NSString *KGInPlaceLoadablePath(NSString *manifestPath, NSString *bootstrap, NSString *absolutePath,
    NSString *signingContext) {
    NSString *relative = KGInPlaceRelative(bootstrap, absolutePath);
    NSData *data = relative.length && signingContext.length ? [NSData dataWithContentsOfFile:manifestPath] : nil;
    id loaded = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![loaded isKindOfClass:NSDictionary.class] || [loaded[@"version"] integerValue] != 2) return nil;
    NSDictionary *record = [loaded[@"files"] isKindOfClass:NSDictionary.class] ? loaded[@"files"][relative] : nil;
    if (![record isKindOfClass:NSDictionary.class] || ![record[@"state"] isEqual:@"signed"] ||
        ![record[@"context"] isEqual:signingContext]) return nil;
    NSString *real = absolutePath.stringByResolvingSymlinksInPath;
    return [record[@"hash"] isEqual:KGInPlaceFileDigest(real)] ? real : nil;
}

void KGInPlaceRecordRuntimeTarget(NSString *manifestPath, NSString *bootstrap, NSString *absolutePath) {
    NSString *relative = KGInPlaceRelative(bootstrap, absolutePath);
    if (!relative.length) return;
    NSString *path = KGInPlaceRuntimeTargetsPath(manifestPath);
    NSData *data = [NSData dataWithContentsOfFile:path];
    id existing = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSMutableOrderedSet *targets = [NSMutableOrderedSet orderedSetWithArray:
        [existing isKindOfClass:NSArray.class] ? existing : @[]];
    if ([targets containsObject:relative]) return;
    [targets addObject:relative];
    [NSFileManager.defaultManager createDirectoryAtPath:path.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:nil];
    [[NSJSONSerialization dataWithJSONObject:targets.array options:0 error:nil] writeToFile:path atomically:YES];
}

static BOOL KGInPlaceWriteManifest(NSString *manifestPath, NSDictionary *files, NSError **error) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"version": @2, @"files": files}
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:error];
    if (!json) return NO;
    if (![NSFileManager.defaultManager createDirectoryAtPath:manifestPath.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    if (![json writeToFile:manifestPath atomically:YES]) {
        if (error) *error = KGInPlaceError(3, @"cannot write the in-place signing manifest");
        return NO;
    }
    return YES;
}

// Replace path with candidate. The original is untouched until rename(2) succeeds.
static BOOL KGInPlacePublish(NSString *candidate, NSString *path, mode_t mode, NSString **failure) {
    if (chmod(candidate.fileSystemRepresentation, mode & 07777) != 0) {
        *failure = @"cannot restore file mode";
        return NO;
    }
    if (rename(candidate.fileSystemRepresentation, path.fileSystemRepresentation) == 0) return YES;
    int direct = errno;
    // The work area may be on another volume; stage a sibling and swap that in.
    NSString *sibling = [path.stringByDeletingLastPathComponent stringByAppendingPathComponent:
        [NSString stringWithFormat:@".kgsign-%@", NSUUID.UUID.UUIDString]];
    if ([NSFileManager.defaultManager copyItemAtPath:candidate toPath:sibling error:nil] &&
        chmod(sibling.fileSystemRepresentation, mode & 07777) == 0 &&
        rename(sibling.fileSystemRepresentation, path.fileSystemRepresentation) == 0) return YES;
    int fallback = errno;
    unlink(sibling.fileSystemRepresentation);
    *failure = [NSString stringWithFormat:@"cannot replace file (errno %d, sibling errno %d)", direct, fallback];
    return NO;
}

static NSInteger KGInPlacePass(NSString *dpkgDirectory, NSString *bootstrap, NSArray<NSString *> *roots,
    NSString *workDirectory, NSString *manifestPath, NSString *signingContext,
    BOOL (^prepare)(NSString *, NSError **), BOOL (^verify)(NSString *, NSError **),
    void (^linkDirectory)(NSString *), void (^log)(NSString *), NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (KGInstalledPackagesBusy(dpkgDirectory)) {
        if (error) *error = KGInPlaceError(2, @"dpkg is busy");
        return -1;
    }
    // Candidates from an interrupted pass are never reused.
    [fm removeItemAtPath:workDirectory error:nil];

    NSData *manifestData = [NSData dataWithContentsOfFile:manifestPath];
    id loaded = manifestData ? [NSJSONSerialization JSONObjectWithData:manifestData options:0 error:nil] : nil;
    NSDictionary *recorded = [loaded isKindOfClass:NSDictionary.class] && [loaded[@"version"] integerValue] == 2 &&
        [loaded[@"files"] isKindOfClass:NSDictionary.class] ? loaded[@"files"] : @{};
    NSMutableDictionary *files = [NSMutableDictionary dictionary];

    // 1. Plan: completely installed packages' loadable libraries, plus the libraries
    // they depend on inside the package tree, that need signing.
    NSSet *installed = KGInstalledPackageNames(dpkgDirectory);
    NSString *infoDirectory = [dpkgDirectory stringByAppendingPathComponent:@"info"];
    NSMutableSet *owned = [NSMutableSet set];
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableArray<NSDictionary *> *planned = [NSMutableArray array];
    NSInteger currentCount = 0, failedCount = 0;
    for (NSString *list in [[fm contentsOfDirectoryAtPath:infoDirectory error:nil]
                              sortedArrayUsingSelector:@selector(compare:)]) {
        if (![list.pathExtension isEqualToString:@"list"]) continue;
        NSString *package = list.stringByDeletingPathExtension;
        NSRange arch = [package rangeOfString:@":"];
        if (arch.location != NSNotFound) package = [package substringToIndex:arch.location];
        if (![installed containsObject:package]) continue;
        NSString *content = [NSString stringWithContentsOfFile:[infoDirectory stringByAppendingPathComponent:list]
            encoding:NSUTF8StringEncoding error:nil];
        for (NSString *line in [content componentsSeparatedByString:@"\n"]) {
            NSString *relative = KGInPlaceListEntry(line);
            if (!relative.length) continue;
            [owned addObject:relative];
            if (![relative.pathExtension isEqualToString:@"dylib"]) continue;
            for (NSString *root in roots)
                if ([relative hasPrefix:[root stringByAppendingString:@"/"]]) { [candidates addObject:relative]; break; }
        }
    }
    // Dependencies of those tweaks. Only files a completely installed package owns
    // are added; the system and the shared cache are left to the system.
    NSString *realBootstrap = bootstrap.stringByResolvingSymlinksInPath;
    NSString *emulatedRoot = bootstrap.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent;
    NSMutableArray<NSString *> *dependencies = [NSMutableArray array];
    for (NSString *relative in [candidates copy]) {
        NSString *path = [bootstrap stringByAppendingPathComponent:relative];
        for (NSString *found in KGPrepareDependencyClosure(path, path.stringByDeletingLastPathComponent, bootstrap,
                emulatedRoot, ^BOOL(NSString *candidate) { return _dyld_shared_cache_contains_path(candidate.fileSystemRepresentation); },
                nil, ^NSString *(NSString *source, NSError **e) { return source; }, nil)) {
            NSString *real = found.stringByResolvingSymlinksInPath;
            if (![real hasPrefix:[realBootstrap stringByAppendingString:@"/"]]) continue;
            NSString *inTree = [real substringFromIndex:realBootstrap.length + 1];
            NSString *viaLink = [found hasPrefix:[bootstrap stringByAppendingString:@"/"]] ?
                [found substringFromIndex:bootstrap.length + 1] : inTree;
            if ([owned containsObject:inTree]) [dependencies addObject:inTree];
            else if ([owned containsObject:viaLink]) [dependencies addObject:inTree];
        }
    }
    [candidates addObjectsFromArray:dependencies];
    // Libraries the loader needed at run time, when a package owns them.
    NSData *runtimeData = [NSData dataWithContentsOfFile:KGInPlaceRuntimeTargetsPath(manifestPath)];
    id runtimeTargets = runtimeData ? [NSJSONSerialization JSONObjectWithData:runtimeData options:0 error:nil] : nil;
    if ([runtimeTargets isKindOfClass:NSArray.class])
        for (id target in runtimeTargets)
            if ([target isKindOfClass:NSString.class] && [owned containsObject:target]) [candidates addObject:target];
    for (NSString *relative in candidates) {
        if ([seen containsObject:relative]) continue;
        NSString *path = [bootstrap stringByAppendingPathComponent:relative];
        struct stat info;
        if (lstat(path.fileSystemRepresentation, &info) != 0 || !S_ISREG(info.st_mode) || !KGInPlaceIsMachO(path))
            continue;
        [seen addObject:relative];
        NSString *digest = KGInPlaceFileDigest(path);
        NSDictionary *record = recorded[relative];
        BOOL sameContext = [record[@"context"] isEqual:signingContext];
        if (sameContext && [record[@"state"] isEqual:@"signed"] && [record[@"hash"] isEqual:digest]) {
            files[relative] = record;
            currentCount++;
        } else if (sameContext && [record[@"state"] isEqual:@"failed"] && [record[@"source"] isEqual:digest]) {
            files[relative] = record;
            failedCount++;
        } else {
            [planned addObject:@{@"relative": relative, @"path": path, @"digest": digest ?: @"",
                                 @"mode": @(info.st_mode)}];
        }
    }

    // 2. Build: sign candidates in the work area; originals are not touched.
    NSMutableArray<NSDictionary *> *ready = [NSMutableArray array];
    for (NSDictionary *item in planned) {
        NSString *relative = item[@"relative"];
        NSString *directory = [workDirectory stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSString *candidate = [directory stringByAppendingPathComponent:[item[@"path"] lastPathComponent]];
        NSError *step = nil;
        NSString *failure = nil;
        if (![fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&step] ||
            ![fm copyItemAtPath:item[@"path"] toPath:candidate error:&step])
            failure = [NSString stringWithFormat:@"cannot create candidate (%@)", step.localizedDescription];
        else if (!prepare(candidate, &step))
            failure = step.localizedDescription ?: @"signing failed";
        else if (verify && !verify(candidate, &step))
            failure = [NSString stringWithFormat:@"verification failed (%@)", step.localizedDescription ?: @"unknown"];
        if (failure) {
            failedCount++;
            if (log) log([NSString stringWithFormat:@"%@ not signed: %@", relative, failure]);
            files[relative] = @{@"state": @"failed", @"source": item[@"digest"], @"context": signingContext};
            [fm removeItemAtPath:directory error:nil];
            continue;
        }
        [ready addObject:@{@"relative": relative, @"path": item[@"path"], @"digest": item[@"digest"],
                           @"mode": item[@"mode"], @"candidate": candidate, @"directory": directory}];
    }

    // 3. Publish under dpkg's locks; skip anything that changed since planning.
    NSInteger signedCount = 0, deferredCount = 0;
    NSArray *held = ready.count ? KGLockDpkg(dpkgDirectory) : @[];
    for (NSDictionary *item in ready) {
        NSString *relative = item[@"relative"], *path = item[@"path"], *failure = nil;
        if (!held) {
            deferredCount++;
        } else if (![KGInPlaceFileDigest(path) isEqual:item[@"digest"]]) {
            deferredCount++;
            if (log) log([NSString stringWithFormat:@"%@ changed while signing; deferred", relative]);
        } else if (!KGInPlacePublish(item[@"candidate"], path, (mode_t)[item[@"mode"] unsignedShortValue], &failure)) {
            deferredCount++;
            if (log) log([NSString stringWithFormat:@"%@ not published: %@", relative, failure]);
        } else {
            NSDictionary *attributes = [fm attributesOfItemAtPath:path error:nil];
            files[relative] = @{@"state": @"signed", @"hash": KGInPlaceFileDigest(path) ?: @"",
                                @"source": item[@"digest"], @"size": attributes[NSFileSize] ?: @0,
                                @"context": signingContext};
            signedCount++;
            // A rewritten library reaches the host shims through links beside it.
            if (linkDirectory) {
                for (NSString *name in KGMachOLoadInfo(path)[@"dylibs"])
                    if ([name hasPrefix:@"@loader_path/.KG"] || [name isEqualToString:@"@loader_path/libprefs"]) {
                        linkDirectory(path.stringByDeletingLastPathComponent);
                        break;
                    }
            }
            KGInPlaceWriteManifest(manifestPath, files, nil);
        }
    }
    KGUnlockDpkg(held);
    [fm removeItemAtPath:workDirectory error:nil];
    if (!KGInPlaceWriteManifest(manifestPath, files, error)) return -1;
    if (log) log([NSString stringWithFormat:@"signed %ld, current %ld, failed %ld, deferred %ld of %ld package libraries",
        (long)signedCount, (long)currentCount, (long)failedCount, (long)deferredCount, (long)seen.count]);
    if (!held && deferredCount) {
        if (error) *error = KGInPlaceError(2, @"dpkg is busy");
        return -1;
    }
    return signedCount;
}

NSInteger KGInPlaceSignInstalledPackages(NSString *dpkgDirectory, NSString *bootstrap, NSArray<NSString *> *roots,
    NSString *workDirectory, NSString *manifestPath, NSString *signingContext,
    BOOL (^prepare)(NSString *candidate, NSError **error), BOOL (^verify)(NSString *candidate, NSError **error),
    void (^linkDirectory)(NSString *directory), void (^log)(NSString *message), NSError **error) {
    if (!dpkgDirectory.length || !bootstrap.length || !roots.count || !workDirectory.length ||
        !manifestPath.length || !signingContext.length || !prepare) {
        if (error) *error = KGInPlaceError(1, @"incomplete in-place signing arguments");
        return -1;
    }
    // One pass at a time; a request that arrives mid-pass queues exactly one rerun.
    static NSObject *gate;
    static BOOL running, rerun;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gate = [NSObject new]; });
    @synchronized (gate) {
        if (running) {
            rerun = YES;
            if (error) *error = KGInPlaceError(4, @"a pass is already running; a rerun is queued");
            return -1;
        }
        running = YES;
    }
    NSInteger total = 0, result = 0;
    BOOL again = NO;
    do {
        @synchronized (gate) { rerun = NO; }
        result = KGInPlacePass(dpkgDirectory, bootstrap, roots, workDirectory, manifestPath, signingContext,
            prepare, verify, linkDirectory, log, error);
        if (result > 0) total += result;
        @synchronized (gate) {
            again = rerun && result >= 0;
            if (!again) running = NO;
        }
    } while (again);
    return result < 0 ? result : total;
}
