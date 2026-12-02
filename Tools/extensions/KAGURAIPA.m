#import "KGFirmwareArchive.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"
#import "KGGuestSigning.h"
#import "KGInstalledTweaks.h"
#import "LCMachOUtils.h"
#import "KGLocalSigning.h"
#import <mach-o/loader.h>
#import <TargetConditionals.h>
#import <objc/runtime.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdatomic.h>

@interface KAGURAIPAInstaller : NSObject
+ (BOOL)isPreparingApps;
+ (BOOL)installedAppIsPreparedAtPath:(NSString *)appPath;
+ (BOOL)repairInstalledAppAtPath:(NSString *)appPath error:(NSError **)error;
+ (BOOL)prepareInstalledAppAtPath:(NSString *)appPath error:(NSError **)error;
+ (void)requestInPlaceSigningWithLog:(void (^)(NSString *))log;
+ (NSDictionary *)debugFallbackSigningCredentials;
@end

#import "KGFirmwareArchive.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"
#import "KGGuestSigning.h"
#import "KGInstalledTweaks.h"
#import "LCMachOUtils.h"
#import <mach-o/loader.h>
#include <fcntl.h>
#include <unistd.h>
#include <TargetConditionals.h>
#include <stdatomic.h>

static atomic_bool gIPAPreparing;

// Resolve the signed loader, not the host identity or a temporary candidate name.
static NSDictionary *IPAPreparationContext(void) {
    NSString *plugins = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"PlugIns"];
    for (NSString *entry in [NSFileManager.defaultManager contentsOfDirectoryAtPath:plugins error:nil]) {
        if (![entry.pathExtension isEqual:@"appex"]) continue;
        NSString *path = [plugins stringByAppendingPathComponent:entry];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
        if (![info[@"NSExtension"][@"NSExtensionPointIdentifier"] isEqual:@"com.apple.live-process"]) {
            if (![entry isEqual:@"LiveProcess.appex"]) continue;
        }
        NSString *exe = info[@"CFBundleExecutable"];
        if (![exe isKindOfClass:NSString.class] || ![exe.lastPathComponent isEqual:exe]) continue;
        NSString *binary = [path stringByAppendingPathComponent:exe];
        NSString *team = [KGCSigner teamIDOfFileAt:binary], *identifier = [KGCSigner identifierOfFileAt:binary];
        NSDictionary *credentials = [KGEnvironmentStore signingCredentials] ?: [KAGURAIPAInstaller debugFallbackSigningCredentials];
        NSDictionary *identity = credentials ? [KGCSigner identityInfoForP12:credentials[@"p12"] pass:credentials[@"password"] error:nil] : nil;
        NSDate *expires = credentials[@"info"][@"expires"];
        if (!team.length || !identifier.length || ![identity[@"team"] isEqual:team] ||
            ![identity[@"fingerprint"] length] || (expires && expires.timeIntervalSinceNow <= 0)) return nil;
        return @{@"team":team, @"identifier":identifier, @"fingerprint":identity[@"fingerprint"], @"credentials":credentials};
    }
    return nil;
}

static BOOL IPASignPreparedTree(NSString *path, NSError **error) {
    NSDictionary *context = IPAPreparationContext();
    if (!context) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.IPA" code:2 userInfo:@{NSLocalizedDescriptionKey:
            @"署名設定を確認してください。有効な証明書とLiveProcessのTeamが一致する必要があります。"}];
        return NO;
    }
    NSDictionary *credentials = context[@"credentials"];
    if (![KGCSigner ensureSignedTreeAt:path p12:credentials[@"p12"] pass:credentials[@"password"]
        expectedTeam:context[@"team"] identifier:context[@"identifier"] force:YES summary:nil error:error]) return NO;
    return [KGGuestSigning writePreparedReceiptAt:path team:context[@"team"] identifier:context[@"identifier"]
        fingerprint:context[@"fingerprint"] error:error];
}

static BOOL IPAError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"KAGURA.IPA" code:1
                                            userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}

// Turn the app's MH_EXECUTE main binary into MH_DYLIB before it is placed in
// Documents/Applications. Without this dlopen reports "cannot dlopen a main
// executable". This is the same LiveContainer conversion used for staged dpkg guests.
static BOOL IPARewriteExecutableRPaths(NSString *path, NSError **error) {
    NSMutableData *data = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!data) return NO;
    if (data.length < sizeof(struct mach_header_64)) return IPAError(error, @"Invalid app executable.");
    struct mach_header_64 *header = (struct mach_header_64 *)data.mutableBytes;
    if (header->magic != MH_MAGIC_64 || header->sizeofcmds > data.length - sizeof(*header))
        return IPAError(error, @"Invalid app executable header.");
    const uint8_t *end = (const uint8_t *)data.mutableBytes + sizeof(*header) + header->sizeofcmds;
    uint8_t *cursor = (uint8_t *)data.mutableBytes + sizeof(*header);
    BOOL found = NO;
    BOOL hasLoaderFrameworks = NO;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *command = (struct load_command *)cursor;
        if (command->cmdsize < sizeof(*command) || cursor + command->cmdsize > end)
            break;
        if (command->cmd == LC_RPATH) {
            struct rpath_command *rpath = (struct rpath_command *)command;
            char *value = (char *)command + rpath->path.offset;
            if (!strcmp(value, "@loader_path/Frameworks")) hasLoaderFrameworks = YES;
        }
        cursor += command->cmdsize;
    }
    cursor = (uint8_t *)data.mutableBytes + sizeof(*header);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *command = (struct load_command *)cursor;
        if (command->cmdsize < sizeof(*command) || cursor + command->cmdsize > end)
            break;
        if (command->cmd == LC_RPATH) {
            struct rpath_command *rpath = (struct rpath_command *)command;
            char *value = (char *)command + rpath->path.offset;
            if (!strcmp(value, "@executable_path/Frameworks")) {
                // dlopen()ing the IPA executable makes @executable_path point at KAGURA,
                // not at the guest app. Resolve the app's framework directory relative
                // to the loaded image instead. AltStore already has the canonical
                // @loader_path/Frameworks rpath; dyld rejects duplicate LC_RPATHs, so
                // use an equivalent non-duplicate spelling in that case.
                const char *replacement = hasLoaderFrameworks
                    ? "@loader_path/./Frameworks" : "@loader_path/Frameworks";
                memset(value, 0, command->cmdsize - rpath->path.offset);
                strlcpy(value, replacement, command->cmdsize - rpath->path.offset);
                found = YES;
            }
        }
        if ((command->cmd == LC_LOAD_DYLIB || command->cmd == LC_LOAD_WEAK_DYLIB ||
             command->cmd == LC_REEXPORT_DYLIB || command->cmd == LC_LOAD_UPWARD_DYLIB) &&
            command->cmdsize >= sizeof(struct dylib_command)) {
            struct dylib_command *dependency = (void *)command;
            uint32_t offset = dependency->dylib.name.offset;
            if (offset >= sizeof(*dependency) && offset < command->cmdsize) {
                char *value = (char *)command + offset;
                size_t available = command->cmdsize - offset;
                if (memchr(value, 0, available) && !strncmp(value, "@executable_path/", 17)) {
                    NSString *replacement = [@"@loader_path/" stringByAppendingString:@(value + 17)];
                    memset(value, 0, available);
                    strlcpy(value, replacement.UTF8String, available);
                    found = YES;
                }
            }
        }
        cursor += command->cmdsize;
    }
    if (!found) return YES;
    return [data writeToFile:path options:NSDataWritingAtomic error:error];
}

static BOOL IPAThinFatFile(NSString *path, NSError **error) {
    NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:error];
    if (!data || data.length < 8) return YES;
    const uint8_t *bytes = data.bytes;
    uint32_t magic = 0;
    memcpy(&magic, bytes, 4);
    if (magic != 0xcafebabe && magic != 0xbebafeca) return YES;
    BOOL swap = (magic == 0xbebafeca);
    uint32_t count = 0;
    memcpy(&count, bytes + 4, 4);
    if (swap) count = OSSwapInt32(count);
    if (count == 0 || count > 16 || data.length < 8 + count * 20) return YES;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t cpu = 0, offset = 0, size = 0;
        memcpy(&cpu, bytes + 8 + i * 20, 4);
        memcpy(&offset, bytes + 8 + i * 20 + 8, 4);
        memcpy(&size, bytes + 8 + i * 20 + 12, 4);
        if (swap) { cpu = OSSwapInt32(cpu); offset = OSSwapInt32(offset); size = OSSwapInt32(size); }
        if (cpu != CPU_TYPE_ARM64 && cpu != CPU_TYPE_ARM64_32) continue;
        if ((uint64_t)offset + size > data.length) return YES;
        NSData *slice = [data subdataWithRange:NSMakeRange(offset, size)];
        return [slice writeToFile:path options:NSDataWritingAtomic error:error];
    }
    return YES;
}

static BOOL IPAThinFatFiles(NSString *directory, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:directory];
    for (NSString *relative in enumerator) {
        if ([relative containsString:@"_CodeSignature"]) continue;
        NSString *full = [directory stringByAppendingPathComponent:relative];
        NSDictionary *attributes = [fm attributesOfItemAtPath:full error:nil];
        if (![attributes[NSFileType] isEqual:NSFileTypeRegular]) continue;
        NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:full];
        NSData *magic = [handle readDataOfLength:4];
        [handle closeFile];
        if (magic.length != 4) continue;
        uint32_t value = 0;
        memcpy(&value, magic.bytes, 4);
        if (value != 0xcafebabe && value != 0xbebafeca) continue;
        if (!IPAThinFatFile(full, error)) return NO;
    }
    return YES;
}

static BOOL IPAAddLoaderRPathsToFile(NSString *path, NSError **error) {
    NSMutableData *data = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!data || data.length < sizeof(struct mach_header_64)) return YES;
    struct mach_header_64 *header = (struct mach_header_64 *)data.mutableBytes;
    if (header->magic != MH_MAGIC_64 || header->filetype != MH_DYLIB) return YES;
    if (header->sizeofcmds > data.length - sizeof(*header)) return YES;
    const uint8_t *base = data.mutableBytes;
    uint8_t *cursor = (uint8_t *)base + sizeof(*header);
    uint64_t headerEnd = sizeof(*header) + header->sizeofcmds;
    uint64_t ceiling = data.length;
    BOOL hasLoader = NO, hasParent = NO;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *command = (struct load_command *)cursor;
        if (command->cmdsize < sizeof(*command) || (uint8_t *)command + command->cmdsize > base + headerEnd)
            return YES;
        if (command->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *segment = (struct segment_command_64 *)command;
            if (segment->fileoff == 0) {
                struct section_64 *section = (struct section_64 *)(segment + 1);
                for (uint32_t s = 0; s < segment->nsects; s++)
                    if (section[s].offset && section[s].offset < ceiling) ceiling = section[s].offset;
            }
        } else if (command->cmd == LC_RPATH) {
            struct rpath_command *rpath = (struct rpath_command *)command;
            const char *value = (const char *)command + rpath->path.offset;
            if (!strcmp(value, "@loader_path")) hasLoader = YES;
            if (!strcmp(value, "@loader_path/..")) hasParent = YES;
        }
        cursor += command->cmdsize;
    }
    const char *wanted[2] = { "@loader_path", "@loader_path/.." };
    BOOL have[2] = { hasLoader, hasParent };
    for (int i = 0; i < 2; i++) {
        if (have[i]) continue;
        size_t nameLen = strlen(wanted[i]) + 1;
        uint32_t cmdsize = (uint32_t)((12 + nameLen + 7) & ~7);
        if (headerEnd + cmdsize > ceiling) continue;
        struct rpath_command *command = (struct rpath_command *)((uint8_t *)data.mutableBytes + headerEnd);
        memset(command, 0, cmdsize);
        command->cmd = LC_RPATH;
        command->cmdsize = cmdsize;
        command->path.offset = 12;
        memcpy((uint8_t *)command + 12, wanted[i], nameLen);
        header->ncmds++;
        header->sizeofcmds += cmdsize;
        headerEnd += cmdsize;
        ceiling = headerEnd;
    }
    return [data writeToFile:path options:NSDataWritingAtomic error:error];
}

static BOOL IPAAddLoaderRPaths(NSString *appPath, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:appPath];
    for (NSString *relative in enumerator) {
        if ([relative containsString:@"_CodeSignature"] || [relative hasSuffix:@".plist"]) continue;
        NSString *full = [appPath stringByAppendingPathComponent:relative];
        NSDictionary *attributes = [fm attributesOfItemAtPath:full error:nil];
        if (![attributes[NSFileType] isEqual:NSFileTypeRegular]) continue;
        NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:full];
        NSData *magic = [handle readDataOfLength:4];
        [handle closeFile];
        if (magic.length != 4) continue;
        uint32_t value = 0;
        memcpy(&value, magic.bytes, 4);
        if (value != MH_MAGIC_64) continue;
        if (!IPAAddLoaderRPathsToFile(full, error)) return NO;
    }
    return YES;
}

static BOOL IPAPatchMainExecutable(NSString *path, BOOL *segMismatch, NSError **error) {
    __block int patchResult = 0;
    NSString *parseError = LCParseMachO(path.fileSystemRepresentation, false,
        ^(const char *p, struct mach_header_64 *header, int fd, void *filePtr) {
            patchResult |= LCPatchExecSlice(p, header, false);
        });
    if (parseError) return IPAError(error, [NSString stringWithFormat:@"Mach-O patch failed: %@", parseError]);
    if (patchResult & PATCH_EXEC_RESULT_NO_SPACE_FOR_TWEAKLOADER)
        return IPAError(error, @"The app executable has no room for a dylib load command.");
    if (!IPARewriteExecutableRPaths(path, error)) return NO;
    if (segMismatch) *segMismatch = (patchResult & PATCH_EXEC_RESULT_SEG_COUNT_MISMATCH) != 0;
    return YES;
}

static uint32_t IPASDKVersion(NSString *executable) {
    int fd = open(executable.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return 0;
    struct mach_header_64 header;
    if (read(fd, &header, sizeof(header)) != sizeof(header) || header.magic != MH_MAGIC_64) {
        close(fd); return 0;
    }
    uint32_t result = 0;
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command command;
        if (read(fd, &command, sizeof(command)) != sizeof(command)) break;
        if (command.cmdsize < sizeof(command)) break;
        if (command.cmd == LC_BUILD_VERSION && command.cmdsize >= 24) {
            uint32_t fields[3] = {0, 0, 0};
            if (read(fd, fields, sizeof(fields)) == sizeof(fields)) result = fields[2];
            lseek(fd, -(off_t)sizeof(fields), SEEK_CUR);
        }
        if (lseek(fd, (off_t)command.cmdsize - (off_t)sizeof(command), SEEK_CUR) < 0) break;
    }
    close(fd);
    return result;
}

// Defined by the host: refreshes the bridge links tweaks reach the host shims through.
extern void KGHostRefreshTweakLinks(NSString *directory);

@implementation KAGURAIPAInstaller
+ (BOOL)isPreparingApps { return atomic_load(&gIPAPreparing); }

+ (BOOL)installedAppIsPreparedAtPath:(NSString *)appPath {
    NSDictionary *c = IPAPreparationContext();
    return c && [KGGuestSigning preparedReceiptAt:appPath team:c[@"team"] identifier:c[@"identifier"] fingerprint:c[@"fingerprint"]] != nil;
}

+ (BOOL)repairInstalledAppAtPath:(NSString *)appPath error:(NSError **)error {
    @synchronized(self) {
        atomic_store(&gIPAPreparing, true);
        @try {
            NSFileManager *fm = NSFileManager.defaultManager;
            NSString *apps = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Applications"];
            if (![[appPath stringByDeletingLastPathComponent] isEqual:apps] || ![appPath.pathExtension isEqual:@"app"])
                return IPAError(error, @"このアプリはIPAの再インストールが必要です。");
            NSString *candidate = [apps stringByAppendingPathComponent:[@".kagura-repair-" stringByAppendingString:NSUUID.UUID.UUIDString]];
            if (![fm copyItemAtPath:appPath toPath:candidate error:error]) { [fm removeItemAtPath:candidate error:nil]; return NO; }
            BOOL ok = NO;
            @try {
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[candidate stringByAppendingPathComponent:@"Info.plist"]];
                NSString *exe = info[@"CFBundleExecutable"];
                if (![exe isKindOfClass:NSString.class] || !exe.length || ![exe.lastPathComponent isEqual:exe])
                    return IPAError(error, @"実行ファイル情報が不正です。IPAを再インストールしてください。");
                NSString *binary = [candidate stringByAppendingPathComponent:exe];
                struct mach_header_64 header = {0};
                int fd = open(binary.fileSystemRepresentation, O_RDONLY);
                BOOL valid = fd >= 0 && read(fd, &header, sizeof(header)) == sizeof(header) && header.magic == MH_MAGIC_64;
                if (fd >= 0) close(fd);
                if (!valid) return IPAError(error, @"実行ファイルが破損しています。IPAを再インストールしてください。");
                // exec conversion is not blindly repeated on already patched dylibs.
                if (header.filetype == MH_EXECUTE) {
                    if (!IPAPatchMainExecutable(binary, NULL, error)) return NO;
                } else if (header.filetype != MH_DYLIB || !IPARewriteExecutableRPaths(binary, error)) return NO;
                if (!IPAThinFatFiles(candidate, error) || !IPAAddLoaderRPaths(candidate, error) || !IPASignPreparedTree(candidate, error)) return NO;
                ok = [KGGuestSigning publishCandidate:candidate atPath:appPath keepPrevious:YES error:error];
                return ok;
            } @finally { if (!ok) [fm removeItemAtPath:candidate error:nil]; }
        } @catch (NSException *exception) {
            return IPAError(error, @"修復を完了できませんでした。元のアプリは保持されています。");
        } @finally { atomic_store(&gIPAPreparing, false); }
    }
}

+ (BOOL)prepareInstalledAppAtPath:(NSString *)appPath error:(NSError **)error {
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *name = info[@"CFBundleExecutable"];
    if (![name isKindOfClass:NSString.class] || !name.length || ![name.lastPathComponent isEqualToString:name])
        return IPAError(error, @"Invalid app executable name.");
    NSString *executable = [appPath stringByAppendingPathComponent:name];
    NSData *original = [NSData dataWithContentsOfFile:executable options:0 error:error];
    if (!original) return NO;
    NSString *temporary = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    if (![original writeToFile:temporary options:NSDataWritingAtomic error:error]) return NO;
    BOOL ok = IPARewriteExecutableRPaths(temporary, error);
    NSData *updated = ok ? [NSData dataWithContentsOfFile:temporary] : nil;
    if (ok && ![original isEqualToData:updated]) {
        NSString *backup = [executable stringByAppendingString:@".kagura-before-dependency-repair"];
        NSFileManager *fm = NSFileManager.defaultManager;
        if (![fm fileExistsAtPath:backup]) ok = [fm copyItemAtPath:executable toPath:backup error:error];
        if (ok) ok = [self prepareTweakAtPath:temporary error:error];
        if (ok) ok = [[NSData dataWithContentsOfFile:temporary] writeToFile:executable options:NSDataWritingAtomic error:error];
    }
    [NSFileManager.defaultManager removeItemAtPath:temporary error:nil];
    return ok;
}
+ (BOOL)installIPAAtURL:(NSURL *)url error:(NSError **)error {
    return [self installIPAAtURL:url progress:nil installedBundleIdentifier:NULL error:error];
}
+ (BOOL)installIPAAtURL:(NSURL *)url progress:(void (^)(double))progress
    installedBundleIdentifier:(NSString **)bundleIdentifier error:(NSError **)error {
    @synchronized(self) {
        atomic_store(&gIPAPreparing, true);
        @try { return [self installPreparedIPAAtURL:url progress:progress installedBundleIdentifier:bundleIdentifier error:error]; }
        @finally { atomic_store(&gIPAPreparing, false); }
    }
}

+ (BOOL)installPreparedIPAAtURL:(NSURL *)url progress:(void (^)(double))progress
    installedBundleIdentifier:(NSString **)bundleIdentifier error:(NSError **)error {
    void (^report)(double) = ^(double fraction) { if (progress) progress(fraction); };
    report(0.02);
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *stage = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"kagura-ipa-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSURL *stageURL = [NSURL fileURLWithPath:stage isDirectory:YES];
    if (![KGFirmwareArchive extractZIP:url toDirectory:stageURL allowSymlinks:YES error:error]) {
        [fm removeItemAtPath:stage error:nil];
        return NO;
    }
    report(0.25);
    NSString *payload = [stage stringByAppendingPathComponent:@"Payload"];
    NSArray *entries = [fm contentsOfDirectoryAtPath:payload error:error];
    NSString *appName = nil;
    for (NSString *entry in entries) if ([entry.pathExtension.lowercaseString isEqual:@"app"]) { appName = entry; break; }
    if (!appName) { [fm removeItemAtPath:stage error:nil]; return IPAError(error, @"The IPA has no Payload/*.app bundle."); }
    NSString *source = [payload stringByAppendingPathComponent:appName];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[source stringByAppendingPathComponent:@"Info.plist"]];
    NSString *bundleID = info[@"CFBundleIdentifier"];
    NSString *executable = info[@"CFBundleExecutable"];
    if (![bundleID isKindOfClass:NSString.class] || !bundleID.length ||
        ![executable isKindOfClass:NSString.class] || !executable.length) {
        [fm removeItemAtPath:stage error:nil];
        return IPAError(error, @"The IPA has an invalid Info.plist.");
    }
    report(0.30);
    NSString *executablePath = [source stringByAppendingPathComponent:executable];
    struct mach_header_64 header;
    int fd = open(executablePath.fileSystemRepresentation, O_RDONLY);
    BOOL valid = fd >= 0 && read(fd, &header, sizeof(header)) == sizeof(header) && header.magic == MH_MAGIC_64;
    if (fd >= 0) close(fd);
    if (!valid) { [fm removeItemAtPath:stage error:nil]; return IPAError(error, @"The IPA executable is not an arm64 Mach-O."); }

    // CydiaSubstrate and some tweak dylibs are fat/unsigned. dyld will not accept an
    // unsigned fat image, and the in-app signer works on thin arm64 slices.
    if (!IPAThinFatFiles(source, error)) {
        [fm removeItemAtPath:stage error:nil];
        return NO;
    }
    report(0.38);

    BOOL segMismatch = NO;
    if (!IPAPatchMainExecutable(executablePath, &segMismatch, error)) {
        [fm removeItemAtPath:stage error:nil];
        return NO;
    }
    // Nested dylibs often have @rpath/CydiaSubstrate-style dependencies with no
    // @loader_path rpath. Since the guest is dlopen()ed, @executable_path points at
    // KAGURA; teach every dylib to look next to itself instead.
    if (!IPAAddLoaderRPaths(source, error)) {
        [fm removeItemAtPath:stage error:nil];
        return NO;
    }
    report(0.45);

    if (!IPASignPreparedTree(source, error)) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    report(0.85);

    NSString *apps = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Applications"];
    if (![fm createDirectoryAtPath:apps withIntermediateDirectories:YES attributes:nil error:error]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    // Match by bundle identifier, not by the name supplied by the archive. Keep
    // the old path and metadata: both are used by launch and guest containers.
    NSString *existing = nil;
    for (NSString *entry in [fm contentsOfDirectoryAtPath:apps error:nil]) {
        if (![entry.pathExtension.lowercaseString isEqual:@"app"]) continue;
        NSString *candidate = [apps stringByAppendingPathComponent:entry];
        NSDictionary *candidateInfo = [NSDictionary dictionaryWithContentsOfFile:[candidate stringByAppendingPathComponent:@"Info.plist"]];
        if ([candidateInfo[@"CFBundleIdentifier"] isEqual:bundleID]) {
            if (existing) { [fm removeItemAtPath:stage error:nil]; return IPAError(error, @"Multiple installed apps have this bundle identifier; update cancelled."); }
            existing = candidate;
        }
    }
    NSString *destination = existing ?: [apps stringByAppendingPathComponent:appName];
    if (!existing && [fm fileExistsAtPath:destination]) {
        [fm removeItemAtPath:stage error:nil];
        return IPAError(error, @"An unrelated app already uses this app bundle name.");
    }
    NSDictionary *previousInfo = existing ? [NSDictionary dictionaryWithContentsOfFile:
        [existing stringByAppendingPathComponent:@"LCAppInfo.plist"]] : nil;
    if (existing && !previousInfo) {
        [fm removeItemAtPath:stage error:nil];
        return IPAError(error, @"The installed app has no readable data-container metadata; update cancelled.");
    }
    NSString *uuid = previousInfo[@"LCDataUUID"];
    if (existing && (![uuid isKindOfClass:NSString.class] || !uuid.length || ![uuid.lastPathComponent isEqualToString:uuid])) {
        [fm removeItemAtPath:stage error:nil];
        return IPAError(error, @"The installed app has invalid data-container metadata; update cancelled.");
    }
    if (!uuid) uuid = NSUUID.UUID.UUIDString;
    NSMutableDictionary *appInfo = previousInfo ? [previousInfo mutableCopy] : [NSMutableDictionary dictionary];
    appInfo[@"LCDataUUID"] = uuid;
    appInfo[@"LCOrignalBundleIdentifier"] = bundleID;
    if (segMismatch) appInfo[@"segCountMismatch"] = @YES;
    else [appInfo removeObjectForKey:@"segCountMismatch"];
    uint32_t sdk = IPASDKVersion(executablePath);
    if (sdk) appInfo[@"spoofSDKVersion"] = @(sdk);
    else [appInfo removeObjectForKey:@"spoofSDKVersion"];
    if (![appInfo writeToFile:[source stringByAppendingPathComponent:@"LCAppInfo.plist"] atomically:YES]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    NSString *container = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Data/Application"]
        stringByAppendingPathComponent:uuid];
    if (![fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:error] ||
        ![fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Documents"]
        withIntermediateDirectories:YES attributes:nil error:error]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    // Stage on the same volume and swap only after all preparation succeeds.
    NSString *incoming = [apps stringByAppendingPathComponent:[@".kagura-update-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    if (![fm copyItemAtPath:source toPath:incoming error:error]) {
        [fm removeItemAtPath:incoming error:nil]; [fm removeItemAtPath:stage error:nil]; return NO;
    }
    BOOL installed = NO;
    if (existing) {
        installed = [KGGuestSigning publishCandidate:incoming atPath:destination keepPrevious:YES error:error];
    } else {
        installed = [fm moveItemAtPath:incoming toPath:destination error:error];
    }
    if (!installed) {
        [fm removeItemAtPath:incoming error:nil]; [fm removeItemAtPath:stage error:nil]; return NO;
    }
    report(0.95);
    [fm removeItemAtPath:stage error:nil];
    if (bundleIdentifier) *bundleIdentifier = bundleID;
    report(1.0);
    return YES;
}
+ (BOOL)prepareTweakAtPath:(NSString *)path error:(NSError **)error {
    if (![self thinFatFileAtPath:path error:error]) return NO;
    if (![self rewriteTweakDependenciesAtPath:path error:error]) return NO;
    if ([KGEnvironmentStore hasImportedIdentity]) {
        // signGuestAt uses the imported identity and preserves the current path.
        if (![KGEnvironmentStore signGuestAt:path error:error]) return NO;
        // Verify the output actually matches its signature and re-sign once if
        // anything raced or drifted; the guest runtime only reports a bare
        // "code signature invalid" for a mismatch, which is hard to trace.
        NSError *verifyError = nil;
        if ([KGCSigner verifyFileAt:path error:&verifyError]) return YES;
        if (![KGEnvironmentStore signGuestAt:path error:error]) return NO;
        if ([KGCSigner verifyFileAt:path error:&verifyError]) return YES;
        return IPAError(error, verifyError.localizedDescription ?: @"signature verification failed");
    }
    NSDictionary *fallback = [self debugFallbackSigningCredentials];
    if (!fallback) return IPAError(error, @"No signing identity is available.");
    return [KGCSigner signFileAt:path p12:fallback[@"p12"] pass:fallback[@"password"]
              dynamicRequirements:YES error:error] != nil;
}

+ (NSDictionary *)debugFallbackSigningCredentials {
    NSString *p12Path = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"P12/devidentity.p12"];
    NSData *p12 = [NSData dataWithContentsOfFile:p12Path];
    if (!p12.length) return nil;
    NSString *password = KGLocalSigningPassword();
    if (!password.length) return nil;
    return @{@"p12": p12, @"password": password};
}

+ (void)requestInPlaceSigningWithLog:(void (^)(NSString *))log {
    if (![self inPlaceSigningEnabled]) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *home = NSHomeDirectory();
        NSString *bootstrap = [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
        NSString *state = [home stringByAppendingPathComponent:@"Documents/Library/KAGURA/InPlaceSigning"];
        NSError *error = nil;
        NSInteger count = KGInPlaceSignInstalledPackages(
            [bootstrap stringByAppendingPathComponent:@"var/lib/dpkg"], bootstrap,
            @[@"Library/MobileSubstrate/DynamicLibraries", @"Library/TweakInject"],
            [state stringByAppendingPathComponent:@"work"],
            [self inPlaceManifestPath],
            [self inPlaceSigningContext],
            ^BOOL(NSString *candidate, NSError **prepareError) {
                return [self prepareTweakAtPath:candidate error:prepareError];
            },
            ^BOOL(NSString *candidate, NSError **verifyError) {
                return [KGCSigner verifyFileAt:candidate error:verifyError];
            }, ^(NSString *directory) { KGHostRefreshTweakLinks(directory); }, log, &error);
        if (count < 0 && log) log([NSString stringWithFormat:@"pass deferred: %@",
            error.localizedDescription ?: @"unknown"]);
    });
}

+ (NSString *)inPlaceSigningContext {
    return [NSString stringWithFormat:@"%@:%lu:%@",
        [KGEnvironmentStore hasImportedIdentity] ? @"imported" : @"debug",
        (unsigned long)KGCSigner.signerGeneration,
        [KGEnvironmentStore signingInfo][@"fingerprint"] ?: @"bundled"];
}

// In-place signing and loading are on by default. KAGURA_INPLACE_OFF in the environment,
// or the file Documents/Library/KAGURA/inplace-disabled, turns them off and returns to
// prepared copies (apps installed through AltStore cannot be given environment variables).
+ (BOOL)inPlaceDisabled {
    return getenv("KAGURA_INPLACE_OFF") || [NSFileManager.defaultManager fileExistsAtPath:[NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/Library/KAGURA/inplace-disabled"]];
}

+ (BOOL)inPlaceSigningEnabled {
    return ![self inPlaceDisabled];
}

+ (BOOL)inPlaceLoadingEnabled {
    return ![self inPlaceDisabled];
}

+ (NSString *)inPlaceManifestPath {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/InPlaceSigning/manifest-v2.json"];
}
+ (BOOL)thinFatFileAtPath:(NSString *)path error:(NSError **)error {
    return IPAThinFatFile(path, error);
}
+ (BOOL)rewriteTweakDependenciesAtPath:(NSString *)path
                          replacements:(NSDictionary<NSString *, NSString *> *)replacements
                                 error:(NSError **)error {
    NSMutableData *data = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!data) return NO;
    if (data.length < sizeof(struct mach_header_64)) return IPAError(error, @"Invalid Mach-O header.");
    struct mach_header_64 *header = data.mutableBytes;
    if (header->magic != MH_MAGIC_64) return YES;
    uint8_t *base = data.mutableBytes;
    uint32_t offset = sizeof(struct mach_header_64);
    BOOL changed = NO;
    for (uint32_t i = 0; i < header->ncmds && offset + sizeof(struct load_command) <= data.length; i++) {
        struct load_command *command = (struct load_command *)(base + offset);
        if (command->cmdsize < sizeof(struct load_command) || offset + command->cmdsize > data.length) break;
        if (command->cmd == LC_LOAD_DYLIB || command->cmd == LC_LOAD_WEAK_DYLIB || command->cmd == LC_REEXPORT_DYLIB) {
            struct dylib_command *dylib = (struct dylib_command *)command;
            if (dylib->dylib.name.offset < command->cmdsize) {
                char *oldPath = (char *)command + dylib->dylib.name.offset;
                size_t available = command->cmdsize - dylib->dylib.name.offset;
                size_t oldLength = strnlen(oldPath, available);
                NSString *name = oldLength
                    ? [[NSString alloc] initWithBytes:oldPath length:oldLength encoding:NSUTF8StringEncoding]
                    : nil;
                if (!name) continue;
                for (NSString *key in replacements) {
                    // Substring match, so one entry covers "@rpath/CydiaSubstrate…"
                    // and "/usr/lib/libsubstrate.dylib" style spellings alike.
                    if (![name containsString:key]) continue;
                    const char *replacement = [replacements[key] cStringUsingEncoding:NSUTF8StringEncoding];
                    if (strlen(replacement) + 1 > available) break;
                    memset(oldPath, 0, available);
                    strcpy(oldPath, replacement);
                    changed = YES;
                    break;
                }
            }
        }
        offset += command->cmdsize;
    }
    if (!changed) return YES;
    return [data writeToFile:path atomically:YES] ? YES : IPAError(error, @"Could not update tweak dependencies.");
}

+ (BOOL)rewriteTweakDependenciesAtPath:(NSString *)path error:(NSError **)error {
    // KAGURA's own adapter files sit next to the loading binary under short,
    // size-constrained names; the guest staging stages those files as siblings.
    return [self rewriteTweakDependenciesAtPath:path replacements:@{
        @"CydiaSubstrate.framework/CydiaSubstrate": @"@loader_path/.KGCydiaSubstrate",
        @"libsubstrate.dylib": @"@loader_path/.KGCydiaSubstrate",
        @"libprefs.dylib": @"@loader_path/libprefs",
    } error:error];
}
@end


static void KGIPALog(NSString *format, ...) {
    va_list args; va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    const char *tmp = getenv("TMPDIR"); if (!tmp) return;
    char path[512]; snprintf(path, sizeof(path), "%s/kagura-ipa-ext.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    NSString *line = [message stringByAppendingString:@"\n"];
    write(fd, line.UTF8String, line.length); close(fd);
}

// Replace the host class methods with this extension's implementation when it loads.
// Without the extension the host keeps its compiled-in copy as a fallback.
static BOOL KGIPAExtPrepare(id self, SEL _cmd, NSString *path, NSError **error) {
    KGIPALog(@"prepare %@", path);
    return [KAGURAIPAInstaller prepareInstalledAppAtPath:path error:error];
}
static BOOL KGIPAExtRepair(id self, SEL _cmd, NSString *path, NSError **error) {
    return [KAGURAIPAInstaller repairInstalledAppAtPath:path error:error];
}
static BOOL KGIPAExtPrepared(id self, SEL _cmd, NSString *path) {
    BOOL prepared = [KAGURAIPAInstaller installedAppIsPreparedAtPath:path];
    KGIPALog(@"isPrepared %@ -> %d", path.lastPathComponent, (int)prepared);
    return prepared;
}
static BOOL KGIPAExtPreparing(id self, SEL _cmd) {
    return [KAGURAIPAInstaller isPreparingApps];
}
static void KGIPAExtInPlace(id self, SEL _cmd, void (^log)(NSString *)) {
    KGIPALog(@"inplace signing request");
    [KAGURAIPAInstaller requestInPlaceSigningWithLog:log];
}
__attribute__((constructor)) static void KAGURAIPAInstallHooks(void) {
    Class cls = NSClassFromString(@"KGIPAInstaller");
    if (!cls) return;
    struct { const char *name; IMP imp; } hooks[] = {
        {"prepareInstalledAppAtPath:error:", (IMP)KGIPAExtPrepare},
        {"repairInstalledAppAtPath:error:", (IMP)KGIPAExtRepair},
        {"installedAppIsPreparedAtPath:", (IMP)KGIPAExtPrepared},
        {"isPreparingApps", (IMP)KGIPAExtPreparing},
        {"requestInPlaceSigningWithLog:", (IMP)KGIPAExtInPlace},
    };
    int installed = 0;
    for (size_t i = 0; i < sizeof(hooks)/sizeof(hooks[0]); i++) {
        Method method = class_getClassMethod(cls, sel_registerName(hooks[i].name));
        if (method) { method_setImplementation(method, hooks[i].imp); installed++; }
    }
    KGIPALog(@"kagura-ipa hooks installed=%d/%lu class=%p", installed,
             (unsigned long)(sizeof(hooks)/sizeof(hooks[0])), cls);
}
