#import "KGEnvironmentStore.h"
#import "KGP12Legacy.h"
#import <objc/message.h>
#import "KGLanguage.h"

extern void CLOG(const char *format, ...);
#import "KGFirmwareArchive.h"
#import "KGCSigner.h"
#import "KGSetupRunner.h"
#import "KGDpkgDatabase.h"
#import <Security/Security.h>
#import "KGLocalSigning.h"
#import <CommonCrypto/CommonDigest.h>
#include <mach-o/loader.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <sys/sysctl.h>
#include <mach/machine.h>

static NSString *HostBundle, *StoreRoot, *HostHome;
static void AppendSetupLog(NSString *path, NSString *message) {
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_APPEND | O_NOFOLLOW);
    if (fd < 0) return;
    NSData *bytes = [[message stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    const uint8_t *cursor = bytes.bytes;
    NSUInteger remaining = bytes.length;
    while (remaining) {
        ssize_t count = write(fd, cursor, remaining);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        cursor += count; remaining -= count;
    }
    close(fd);
}
static NSArray<NSString *> *RuntimeDirectories(void) {
    return @[@"etc/apt/apt.conf.d", @"etc/apt/sources.list.d", @"etc/apt/trusted.gpg.d", @"usr/share/keyrings",
             @"var/lib/apt/lists/partial", @"var/cache/apt/archives/partial", @"var/log/apt", @"var/lib/dpkg/info",
             @"var/lib/dpkg/updates", @"var/lib/dpkg/triggers", @"var/lib/dpkg/alternatives", @"tmp"];
}
static NSData *ReadRegularFile(NSString *path, NSUInteger maximum) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return nil;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > maximum) { close(fd); return nil; }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)st.st_size];
    NSUInteger offset = 0;
    while (offset < data.length) {
        ssize_t result = read(fd, (char *)data.mutableBytes + offset, data.length - offset);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) { close(fd); return nil; }
        offset += result;
    }
    close(fd);
    return data;
}
static BOOL StoreError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"KAGURA.Environment" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}
static NSString *Digest(NSData *data) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, hash);
    NSMutableString *hex = [NSMutableString string];
    for (unsigned int i = 0; i < sizeof(hash); i++) [hex appendFormat:@"%02x", hash[i]];
    return hex;
}
static BOOL SafePath(id value) {
    if (![value isKindOfClass:NSString.class] || ![value length] || [value hasPrefix:@"/"] ||
        [value containsString:@"\\"] || [value containsString:@":"] ||
        [value rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound) return NO;
    for (NSString *part in [value componentsSeparatedByString:@"/"])
        if (!part.length || [part isEqual:@"."] || [part isEqual:@".."]) return NO;
    return YES;
}
static NSDictionary *KeyQuery(void) {
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService:@"jp.amania.kagura.signing", (__bridge id)kSecAttrAccount:@"identity-v1"};
}
static NSDictionary *Credentials(void) {
    NSMutableDictionary *q = [KeyQuery() mutableCopy];
    q[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &result) != errSecSuccess) return nil;
    NSData *data = CFBridgingRelease(result);
    id credentials = [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:nil];
    return [credentials isKindOfClass:NSDictionary.class] ? credentials : nil;
}
// Older imports stored the original PBES2/AES p12. SecPKCS12Import can open it
// only through the legacy conversion, so migrate it once and persist the legacy
// copy; every signing path then gets a p12 the Security framework accepts.
static NSDictionary *KGMigratedCredentials(void) {
    NSDictionary *credentials = Credentials();
    NSData *p12 = credentials[@"p12"];
    if (!p12.length) return credentials;
    NSString *password = credentials[@"password"] ?: @"";
    NSError *error = nil;
    if ([KGCSigner identityInfoForP12:p12 pass:password error:&error]) return credentials;
    NSData *legacy = KGP12ReexportLegacy(p12, password);
    if (!legacy.length) return credentials;
    NSError *legacyError = nil;
    if (![KGCSigner identityInfoForP12:legacy pass:password error:&legacyError]) return credentials;
    NSMutableDictionary *updated = [credentials mutableCopy];
    updated[@"p12"] = legacy;
    NSData *encoded = [NSPropertyListSerialization dataWithPropertyList:updated
        format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    if (!encoded) return updated;
    NSDictionary *attrs = @{(__bridge id)kSecValueData:encoded,
        (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)KeyQuery(), (__bridge CFDictionaryRef)attrs);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *add = [KeyQuery() mutableCopy];
        [add addEntriesFromDictionary:attrs];
        status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    CLOG("[p12] migrated stored identity to legacy format status=%d", (int)status);
    return updated;
}

// Decode the certificate's validity sequence, not arbitrary date-looking DER bytes.
static NSData *TLV(NSData *data, NSUInteger *offset, uint8_t *tag) {
    const uint8_t *b = data.bytes; NSUInteger p = *offset;
    if (p + 2 > data.length) return nil;
    *tag = b[p++]; NSUInteger length = b[p++];
    if (length & 0x80) {
        NSUInteger bytes = length & 0x7f; length = 0;
        if (!bytes || bytes > 4 || p + bytes > data.length) return nil;
        while (bytes--) length = (length << 8) | b[p++];
    }
    if (length > data.length - p) return nil;
    *offset = p + length;
    return [data subdataWithRange:NSMakeRange(p, length)];
}
static NSArray<NSDate *> *Validity(NSData *der) {
    NSUInteger p = 0; uint8_t tag;
    NSData *outer = TLV(der, &p, &tag); if (!outer || tag != 0x30) return nil;
    p = 0; NSData *tbs = TLV(outer, &p, &tag); if (!tbs || tag != 0x30) return nil;
    p = 0; if (!TLV(tbs, &p, &tag)) return nil;
    if (tag == 0xa0 && !TLV(tbs, &p, &tag)) return nil; // serial after optional version
    for (int i = 0; i < 2; i++) if (!TLV(tbs, &p, &tag)) return nil; // signature, issuer
    NSData *validity = TLV(tbs, &p, &tag); if (!validity || tag != 0x30) return nil;
    p = 0; NSMutableArray *dates = [NSMutableArray array];
    for (int i = 0; i < 2; i++) {
        NSData *raw = TLV(validity, &p, &tag);
        if (!raw || (tag != 0x17 && tag != 0x18)) return nil;
        NSString *text = [[NSString alloc] initWithData:raw encoding:NSASCIIStringEncoding];
        if (tag == 0x17 && text.length == 13) {
            int year = [[text substringToIndex:2] intValue];
            text = [NSString stringWithFormat:@"%d%@", year >= 50 ? 19 : 20, text];
        }
        NSDateFormatter *format = [[NSDateFormatter alloc] init];
        format.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        format.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
        format.dateFormat = @"yyyyMMddHHmmss'Z'";
        NSDate *date = [format dateFromString:text]; if (!date) return nil;
        [dates addObject:date];
    }
    return dates;
}

@implementation KGEnvironmentStore
+ (void)initialize {
    if (self != KGEnvironmentStore.class) return;
    HostBundle = NSBundle.mainBundle.bundlePath.copy;
    HostHome = NSHomeDirectory().copy;
    StoreRoot = [[NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/KAGURA"] copy];
}
+ (NSDictionary *)active {
    id json = [NSJSONSerialization JSONObjectWithData:ReadRegularFile([StoreRoot stringByAppendingPathComponent:@"active.json"], 4096) ?: [NSData data] options:0 error:nil];
    return [json isKindOfClass:NSDictionary.class] && SafePath(json[@"release"]) && ![json[@"release"] containsString:@"/"] ? json : nil;
}
+ (NSDictionary *)firmwareInfo {
    NSDictionary *active = [self active];
    if (!active) return nil;
    NSString *path = [StoreRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"Firmware/%@/manifest.json", active[@"release"]]];
    id info = [NSJSONSerialization JSONObjectWithData:ReadRegularFile(path, 16 * 1024 * 1024) ?: [NSData data] options:0 error:nil];
    return [info isKindOfClass:NSDictionary.class] ? info : nil;
}
+ (BOOL)hasImportedFirmware {
    NSFileManager *fm = NSFileManager.defaultManager;
    // Offer cleanup for leftovers from an older, data-preserving uninstall too.
    for (NSString *path in @[[StoreRoot stringByAppendingPathComponent:@"Firmware"],
                             [StoreRoot stringByAppendingPathComponent:@"Staging"],
                             [StoreRoot stringByAppendingPathComponent:@"RuntimeStaging"],
                             [HostHome stringByAppendingPathComponent:@"Documents/bindfs"],
                             [HostHome stringByAppendingPathComponent:@"Documents/Applications"],
                             [HostHome stringByAppendingPathComponent:@"Documents/Data"],
                             [HostHome stringByAppendingPathComponent:@"Documents/aptpayload"],
                             [HostHome stringByAppendingPathComponent:@"Library/Sileo"]])
        if ([fm fileExistsAtPath:path]) return YES;
    return NO;
}
+ (BOOL)uninstallFirmware:(NSError **)error {
    return [self uninstallFirmwareAtRoot:StoreRoot home:HostHome error:error];
}
+ (BOOL)seedDefaultRepositories:(NSError **)error {
    return [self seedDefaultRepositoriesAtRoot:StoreRoot home:HostHome error:error];
}
+ (BOOL)seedDefaultRepositoriesAtRoot:(NSString *)root home:(NSString *)home error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *marker = [home stringByAppendingPathComponent:@"Documents/bindfs/.kagura-default-repositories-v1"];
    NSString *apt = [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/etc/apt"];
    NSString *sources = [apt stringByAppendingPathComponent:@"sources.list.d"];
    if (![fm createDirectoryAtPath:sources withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    NSMutableSet *hosts = [NSMutableSet set];
    NSMutableSet *hostsOutsideKaguraDefaults = [NSMutableSet set];
    NSMutableArray *paths = [NSMutableArray arrayWithObject:[apt stringByAppendingPathComponent:@"sources.list"]];
    NSArray *entries = [fm contentsOfDirectoryAtPath:sources error:error];
    if (!entries) return NO;
    for (NSString *name in entries) if ([@[@"list", @"sources"] containsObject:name.pathExtension])
        [paths addObject:[sources stringByAppendingPathComponent:name]];
    for (NSString *path in paths) {
        NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
        for (NSString *line in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
            NSString *content = [[line componentsSeparatedByString:@"#"] firstObject];
            for (NSString *word in [content componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet]) {
                NSURL *url = [NSURL URLWithString:word];
                if (([url.scheme.lowercaseString isEqual:@"https"] || [url.scheme.lowercaseString isEqual:@"http"]) &&
                    (url.path.length == 0 || [url.path isEqual:@"/"]) && url.host.length) {
                    [hosts addObject:url.host.lowercaseString];
                    if (![[path lastPathComponent] hasPrefix:@"kagura-"])
                        [hostsOutsideKaguraDefaults addObject:url.host.lowercaseString];
                }
            }
        }
    }
    NSDictionary *defaults = @{@"chariz":@"repo.chariz.com", @"havoc":@"havoc.app"};
    // Older installs may already contain both a Sileo source and KAGURA's own
    // source for the same host. apt then warns that Packages is configured
    // multiple times and can resolve an archive against the wrong list. Remove
    // only KAGURA's duplicate; never touch a user-managed source file.
    for (NSString *name in defaults) {
        NSString *host = defaults[name];
        NSString *duplicate = [sources stringByAppendingPathComponent:
            [NSString stringWithFormat:@"kagura-%@.sources", name]];
        if ([fm fileExistsAtPath:duplicate] && [hostsOutsideKaguraDefaults containsObject:host]) {
            if ([fm removeItemAtPath:duplicate error:nil])
                NSLog(@"[repositories] removed duplicate %@ (already configured elsewhere)", host);
        }
    }
    if ([fm fileExistsAtPath:marker]) return YES;
    for (NSString *name in defaults) {
        NSString *host = defaults[name];
        if ([hosts containsObject:host]) continue;
        NSString *destination = [sources stringByAppendingPathComponent:[NSString stringWithFormat:@"kagura-%@.sources", name]];
        if ([fm fileExistsAtPath:destination])
            destination = [sources stringByAppendingPathComponent:[NSString stringWithFormat:@"kagura-%@-%@.sources", name, NSUUID.UUID.UUIDString]];
        NSString *body = [NSString stringWithFormat:@"Types: deb\nURIs: https://%@/\nSuites: ./\n", host];
        if (![body writeToFile:destination atomically:YES encoding:NSUTF8StringEncoding error:error]) return NO;
    }
    if (![fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    return [@"1\n" writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:error];
}
+ (BOOL)uninstallFirmwareAtRoot:(NSString *)root home:(NSString *)home error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    home = home.stringByStandardizingPath;
    root = root.stringByStandardizingPath;
    if (![home hasPrefix:@"/"] || [home isEqual:@"/"] || ![root hasPrefix:[home stringByAppendingString:@"/"]])
        return StoreError(error, @"Invalid environment cleanup location.");
    NSString *active = [root stringByAppendingPathComponent:@"active.json"];
    // Block launch before deleting anything: a partial failure must remain in
    // Bootloader, never boot a half-deleted package database.
    if ([fm fileExistsAtPath:active] && ![fm removeItemAtPath:active error:error]) return NO;
    NSMutableArray *targets = [NSMutableArray array];
    for (NSString *relative in @[@"Firmware", @"Staging", @"RuntimeStaging", @"MissingFirmware", @"default-repositories-v1"])
        [targets addObject:[root stringByAppendingPathComponent:relative]];
    for (NSString *relative in @[@"Documents/bindfs", @"Documents/Applications", @"Documents/Data",
                                 @"Documents/aptpayload", @"Documents/.aptpayload.stamp", @"Documents/sileo-refresh.log",
                                 @"Library/Caches", @"Library/Sileo", @"Library/KAGURA/Database",
                                 @"Library/KAGURA/Downloads", @"Library/KAGURA/Networking"])
        [targets addObject:[home stringByAppendingPathComponent:relative]];
    for (NSString *path in targets) {
        struct stat st;
        if (lstat(path.fileSystemRepresentation, &st)) {
            if (errno == ENOENT) continue;
            return StoreError(error, @"Could not inspect environment data.");
        }
        // Fixed environment-owned paths only; remove a symlink itself, not its
        // target. Do not delete Documents/Library wholesale or touch Keychain.
        if (![fm removeItemAtPath:path error:error]) return NO;
    }
    return YES;
}
+ (NSString *)componentPath:(NSString *)component {
    if (![@[@"ProcursusBootstrap", @"SileoPayload", @"APTPayload"] containsObject:component]) return nil;
    NSDictionary *active = [self active];
    if (active) return [StoreRoot stringByAppendingPathComponent:[NSString stringWithFormat:@"Firmware/%@/%@", active[@"release"], component]];
    // No bundled fallback: stale staged guests and development payloads must not
    // make an uninstalled environment bootable.
    return [[StoreRoot stringByAppendingPathComponent:@"MissingFirmware"] stringByAppendingPathComponent:component];
}
+ (BOOL)hasImportedIdentity { return Credentials() != nil; }
+ (NSDictionary *)signingInfo { return Credentials()[@"info"]; }
+ (NSString *)bootError {
    NSDictionary *active = [self active];
    if (!active) return @"Firmware required";
    for (NSString *path in @[[[self componentPath:@"ProcursusBootstrap"] stringByAppendingPathComponent:@"usr/bin/dpkg"],
                             [[self componentPath:@"SileoPayload"] stringByAppendingPathComponent:@"Sileo"],
                             [[self componentPath:@"APTPayload"] stringByAppendingPathComponent:@"apt-get"]]) {
        if (![NSFileManager.defaultManager fileExistsAtPath:path]) return @"Firmware required";
    }
    NSString *bindfs = [HostHome stringByAppendingPathComponent:@"Documents/bindfs"];
    NSDictionary *ready = [NSJSONSerialization JSONObjectWithData:ReadRegularFile([bindfs stringByAppendingPathComponent:@".kagura-runtime.json"], 4096) ?: NSData.data options:0 error:nil];
    if (![ready isKindOfClass:NSDictionary.class] || ![ready[@"release"] isEqual:active[@"release"]] || ![ready[@"setupVersion"] isEqual:@2])
        return @"Firmware setup required";
    for (NSString *relative in RuntimeDirectories()) {
        BOOL directory = NO;
        if (![NSFileManager.defaultManager fileExistsAtPath:[[bindfs stringByAppendingPathComponent:@"var/jb"] stringByAppendingPathComponent:relative] isDirectory:&directory] || !directory)
            return @"Firmware setup required";
    }
    NSString *prefix = [bindfs stringByAppendingPathComponent:@"var/jb"];
    if (![KGDpkgDatabase isUnifiedAtPrefix:prefix]) return @"Firmware setup required";
    if (!ReadRegularFile([prefix stringByAppendingPathComponent:@"var/lib/dpkg/status"], 16 * 1024 * 1024).length ||
        !ReadRegularFile([prefix stringByAppendingPathComponent:@"etc/apt/apt.conf.d/00-kagura.conf"], 4096).length)
        return @"Firmware setup required";
    NSDictionary *info = [self signingInfo];
    if (info) return [info[@"expires"] timeIntervalSinceNow] <= 0 ? @"Signing certificate expired" : nil;
#if DEBUG
    if ([NSFileManager.defaultManager fileExistsAtPath:[HostBundle stringByAppendingPathComponent:@"P12/devidentity.p12"]]) return nil;
#endif
    return @"Signing identity required";
}
+ (NSString *)setupLogPath { return [StoreRoot stringByAppendingPathComponent:@"setup.log"]; }
+ (BOOL)runSetup:(NSError **)error {
    NSDictionary *active = [self active];
    if (!active) return StoreError(error, @"Import firmware first.");
    NSString *release = active[@"release"];
    return [self installRuntimeForRelease:release root:StoreRoot home:HostHome
        script:[HostBundle stringByAppendingPathComponent:@"Setup/setup.sh"] error:error];
}
+ (BOOL)mergeBootstrap:(NSString *)source into:(NSString *)destination error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *entries = [fm contentsOfDirectoryAtPath:source error:error];
    if (!entries) return NO;
    for (NSString *name in entries) {
        NSString *from = [source stringByAppendingPathComponent:name], *to = [destination stringByAppendingPathComponent:name];
        struct stat src, dst;
        if (lstat(from.fileSystemRepresentation, &src)) return StoreError(error, @"Cannot read bootstrap entry.");
        BOOL exists = lstat(to.fileSystemRepresentation, &dst) == 0;
        if (!exists && errno != ENOENT) return StoreError(error, @"Cannot inspect candidate runtime.");
        if (S_ISDIR(src.st_mode)) {
            if (exists && S_ISLNK(dst.st_mode) && [to hasSuffix:@"/Library/dpkg"] &&
                [[fm destinationOfSymbolicLinkAtPath:to error:nil] isEqual:@"../var/lib/dpkg"]) {
                NSString *canonical = [[to.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"../var/lib/dpkg"] stringByStandardizingPath];
                if (![self mergeBootstrap:from into:canonical error:error]) return NO;
                continue;
            }
            if (exists && !S_ISDIR(dst.st_mode)) return StoreError(error, @"Bootstrap directory conflicts with existing data. Uninstall firmware for a clean install.");
            if (!exists && ![fm createDirectoryAtPath:to withIntermediateDirectories:NO attributes:nil error:error]) return NO;
            if (![self mergeBootstrap:from into:to error:error]) return NO;
        } else {
            // Keep real package-owned files; replace host links to older payloads.
            if (exists && !S_ISLNK(dst.st_mode)) continue;
            if (exists && ![fm removeItemAtPath:to error:error]) return NO;
            if (![fm copyItemAtPath:from toPath:to error:error]) return NO;
        }
    }
    return YES;
}
// Capabilities the host itself provides, recorded as package stanzas so apt can
// resolve repository packages that depend on them. Only stanzas carrying this
// marker are ever replaced or removed; other packages stay byte-for-byte intact.
static BOOL KGDeviceCPUIsArm64e(void) {
    cpu_subtype_t subtype = 0;
    size_t size = sizeof(subtype);
    if (sysctlbyname("hw.cpusubtype", &subtype, &size, NULL, 0) != 0) return NO;
    return (subtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
}
+ (BOOL)reconcileRuntimeCapabilitiesAtPrefix:(NSString *)prefix cpuIsArm64e:(BOOL)cpuIsArm64e error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *dpkg = [prefix stringByAppendingPathComponent:@"var/lib/dpkg"];
    NSString *statusPath = [dpkg stringByAppendingPathComponent:@"status"];
    // Never edit the database underneath a running or interrupted dpkg. Retried next launch.
    int lockFD = open([dpkg stringByAppendingPathComponent:@"lock"].fileSystemRepresentation, O_RDWR | O_CREAT | O_CLOEXEC, 0640);
    if (lockFD < 0) return StoreError(error, @"Cannot open the dpkg lock.");
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    BOOL ok = YES;
    if (fcntl(lockFD, F_SETLK, &lock) == 0 &&
        ![fm contentsOfDirectoryAtPath:[dpkg stringByAppendingPathComponent:@"updates"] error:nil].count) {
        NSData *raw = ReadRegularFile(statusPath, 16 * 1024 * 1024);
        NSString *current = raw.length ? [[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding] : nil;
        if (!current) ok = StoreError(error, @"Cannot read dpkg status for runtime capabilities.");
        else {
            NSString *marker = @"X-KAGURA-Managed: runtime-capability-v1";
            NSMutableArray<NSString *> *stanzas = [NSMutableArray array];
            for (NSString *block in [current componentsSeparatedByString:@"\n\n"]) {
                NSString *stanza = [block stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
                if (stanza.length && ![stanza containsString:marker]) [stanzas addObject:stanza];
            }
            NSMutableDictionary<NSString *, NSString *> *wanted = [NSMutableDictionary dictionary];
            wanted[@"kagura-ellekit"] = [NSString stringWithFormat:
                @"Package: kagura-ellekit\nStatus: install ok installed\nSection: System\nMaintainer: KAGURA\n"
                 "Architecture: iphoneos-arm64\nVersion: 0.3+kagura1\nProvides: ellekit (= 0.3)\n"
                 "Description: Loaded KGEllekit Substrate API compatibility provider\n%@", marker];
            if (cpuIsArm64e) wanted[@"kagura-cpu-arm64e"] = [NSString stringWithFormat:
                @"Package: kagura-cpu-arm64e\nStatus: install ok installed\nSection: System\nMaintainer: KAGURA\n"
                 "Architecture: iphoneos-arm64\nVersion: 1.0\nProvides: cy+cpu.arm64e\n"
                 "Description: arm64e CPU capability reported by hw.cpusubtype\n%@", marker];
            for (NSString *name in [wanted.allKeys sortedArrayUsingSelector:@selector(compare:)])
                [stanzas addObject:wanted[name]];
            NSString *updated = [[stanzas componentsJoinedByString:@"\n\n"] stringByAppendingString:@"\n\n"];
            NSMutableSet *currentStanzas = [NSMutableSet set], *updatedStanzas = [NSMutableSet setWithArray:stanzas];
            for (NSString *block in [current componentsSeparatedByString:@"\n\n"]) {
                NSString *stanza = [block stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
                if (stanza.length) [currentStanzas addObject:stanza];
            }
            if (![currentStanzas isEqualToSet:updatedStanzas])
                ok = [updated writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:error];
            NSString *info = [dpkg stringByAppendingPathComponent:@"info"];
            if (ok) ok = [fm createDirectoryAtPath:info withIntermediateDirectories:YES attributes:nil error:error];
            for (NSString *name in @[@"kagura-ellekit", @"kagura-cpu-arm64e"]) {
                NSString *list = [info stringByAppendingPathComponent:[name stringByAppendingPathExtension:@"list"]];
                if (!ok) break;
                if (!wanted[name]) [fm removeItemAtPath:list error:nil];
                else if (![fm fileExistsAtPath:list])
                    ok = [@"" writeToFile:list atomically:YES encoding:NSUTF8StringEncoding error:error];
            }
        }
    }
    close(lockFD);
    return ok;
}
+ (BOOL)ensureRuntimeCapabilityPackages:(NSError **)error {
    NSString *prefix = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *status = [prefix stringByAppendingPathComponent:@"var/lib/dpkg/status"];
    if (![NSFileManager.defaultManager fileExistsAtPath:status]) return YES;
    return [self reconcileRuntimeCapabilitiesAtPrefix:prefix cpuIsArm64e:KGDeviceCPUIsArm64e() error:error];
}
+ (NSString *)platformPackagesAtPrefix:(NSString *)prefix sileoPayload:(NSString *)sileoPayload error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *statusPath = [prefix stringByAppendingPathComponent:@"var/lib/dpkg/status"];
    NSData *raw = ReadRegularFile(statusPath, 16 * 1024 * 1024);
    if (!raw.length) { StoreError(error, @"Cannot read dpkg status for platform packages."); return nil; }
    NSMutableArray<NSString *> *stanzas = [NSMutableArray array];
    for (NSString *block in [[[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding]
                             componentsSeparatedByString:@"\n\n"]) {
        NSString *stanza = [block stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
        if (!stanza.length) continue;
        NSString *name = nil;
        for (NSString *line in [stanza componentsSeparatedByString:@"\n"])
            if ([line hasPrefix:@"Package: "]) { name = [line substringFromIndex:9]; break; }
        // These require kernel R/W or a real jailbreak; keeping their records makes
        // apt report an unsatisfiable libkrw0-plugin dependency forever.
        if ([@[@"libkrw0", @"libkrw0-plugin", @"libdimentio0", @"shshd", @"uikittools"] containsObject:name]) continue;
        [stanzas addObject:stanza];
    }
    NSOperatingSystemVersion os = NSProcessInfo.processInfo.operatingSystemVersion;
    NSString *iosVersion = [NSString stringWithFormat:@"%ld.%ld.%ld", (long)os.majorVersion, (long)os.minorVersion, (long)os.patchVersion];
    NSDictionary *sileoInfo = sileoPayload ? [NSDictionary dictionaryWithContentsOfFile:
        [sileoPayload stringByAppendingPathComponent:@"Info.plist"]] : nil;
    NSString *sileoVersion = sileoInfo[@"CFBundleShortVersionString"] ?: @"2.5.1";
    NSArray *managed = @[
        @[@"firmware", iosVersion, @"Actual iOS version provided by the running host (not a jailbreak)"],
        @[@"org.coolstar.sileo", sileoVersion, @"Sileo payload staged by KAGURA"],
        @[@"mobilesubstrate", @"99.0-kagura", @"KAGURA in-process substrate compatibility (MSHookFunction/MSHookMessageEx)"],
    ];
    NSMutableDictionary *existing = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < managed.count; i++) {
        NSString *name = managed[i][0];
        for (NSString *stanza in stanzas) {
            if ([stanza hasPrefix:[NSString stringWithFormat:@"Package: %@\n", name]] ||
                [stanza hasPrefix:[NSString stringWithFormat:@"Package: %@\r\n", name]]) {
                existing[name] = @([stanzas indexOfObject:stanza]);
                break;
            }
        }
    }
    for (NSArray *entry in managed) {
        NSString *name = entry[0], *version = entry[1], *description = entry[2];
        NSString *stanza = [NSString stringWithFormat:
            @"Package: %@\nStatus: install ok installed\nPriority: optional\nSection: System\n"
             "Architecture: iphoneos-arm64\nVersion: %@\nMaintainer: KAGURA\n"
             "X-KAGURA-Managed: platform-v1\nDescription: %@", name, version, description];
        NSNumber *index = existing[name];
        if (index) stanzas[index.unsignedIntegerValue] = stanza;
        else [stanzas addObject:stanza];
    }
    NSString *updated = [[stanzas componentsJoinedByString:@"\n\n"] stringByAppendingString:@"\n\n"];
    if (![updated writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:error]) return nil;
    // The three removed packages were libraries; drop their unowned files too.
    for (NSString *directory in @[@"usr/lib", @"usr/sbin", @"usr/bin", @"usr/libexec", @"Library/dpkg/info", @"var/lib/dpkg/info"]) {
        NSString *path = [prefix stringByAppendingPathComponent:directory];
        for (NSString *name in [fm contentsOfDirectoryAtPath:path error:nil])
            if ([name hasPrefix:@"libkrw"] || [name hasPrefix:@"libdimentio"] || [name hasPrefix:@"shshd"] || [name hasPrefix:@"uikittools"] || [name isEqual:@"uicache"])
                [fm removeItemAtPath:[path stringByAppendingPathComponent:name] error:nil];
    }
    // Maintainer scripts are often run by dash, where a registered-only tool is
    // not visible through execvp. Provide a real no-op update-alternatives and
    // pre-create the one alternative these packages need (awk -> gawk).
    NSString *bin = [prefix stringByAppendingPathComponent:@"usr/bin"];
    if (![fm createDirectoryAtPath:bin withIntermediateDirectories:YES attributes:nil error:error]) return nil;
    NSString *alt = [bin stringByAppendingPathComponent:@"update-alternatives"];
    // The bootstrap ships a real Mach-O update-alternatives that cannot exec as
    // a child here; replace it with a host-managed no-op. The only alternative
    // these packages need is awk, created below.
    if (![@"#!/bin/sh\nexit 0\n" writeToFile:alt atomically:YES encoding:NSUTF8StringEncoding error:error]) return nil;
    [fm setAttributes:@{NSFilePosixPermissions:@0755} ofItemAtPath:alt error:nil];
    NSString *awk = [bin stringByAppendingPathComponent:@"awk"];
    if (![fm fileExistsAtPath:awk]) symlink("gawk", awk.fileSystemRepresentation);
    NSString *info = [prefix stringByAppendingPathComponent:@"var/lib/dpkg/info"];
    if (![fm createDirectoryAtPath:info withIntermediateDirectories:YES attributes:nil error:error]) return nil;
    [@"/Applications/Sileo.app\n" writeToFile:[info stringByAppendingPathComponent:@"org.coolstar.sileo.list"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"" writeToFile:[info stringByAppendingPathComponent:@"mobilesubstrate.list"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"" writeToFile:[info stringByAppendingPathComponent:@"firmware.list"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return [NSString stringWithFormat:@"packages: firmware=%@ sileo=%@ substrate=compat; unregistered libkrw0/libdimentio0/shshd/uikittools", iosVersion, sileoVersion];
}

+ (BOOL)checkSetupPaths:(NSString *)prefix requireDirectories:(BOOL)require error:(NSError **)error {
    char *base = realpath(prefix.fileSystemRepresentation, NULL);
    if (!base) return StoreError(error, @"Runtime directory unavailable.");
    NSString *boundary = [@(base) stringByAppendingString:@"/"]; free(base);
    for (NSString *relative in RuntimeDirectories()) {
        NSString *path = [prefix stringByAppendingPathComponent:relative];
        NSString *probe = path;
        struct stat st;
        while (lstat(probe.fileSystemRepresentation, &st) && errno == ENOENT) probe = probe.stringByDeletingLastPathComponent;
        char *resolved = realpath(probe.fileSystemRepresentation, NULL);
        if (!resolved) return StoreError(error, @"Unsafe runtime directory link.");
        NSString *physical = @(resolved); free(resolved);
        if (![physical hasPrefix:boundary] && ![physical isEqual:[boundary substringToIndex:boundary.length - 1]])
            return StoreError(error, @"Runtime setup path escapes the candidate directory.");
        if (require) {
            BOOL directory = NO;
            if (![NSFileManager.defaultManager fileExistsAtPath:path isDirectory:&directory] || !directory)
                return StoreError(error, [NSString stringWithFormat:@"Setup did not create %@.", relative]);
            NSString *test = [path stringByAppendingPathComponent:[@".kagura-write-" stringByAppendingString:NSUUID.UUID.UUIDString]];
            int fd = open(test.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd < 0) return StoreError(error, [NSString stringWithFormat:@"Setup directory is not writable: %@", relative]);
            close(fd); unlink(test.fileSystemRepresentation);
        }
    }
    return YES;
}
+ (BOOL)installRuntimeForRelease:(NSString *)release root:(NSString *)root home:(NSString *)home script:(NSString *)script error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *source = [root stringByAppendingPathComponent:[NSString stringWithFormat:@"Firmware/%@/ProcursusBootstrap", release]];
    NSString *work = [root stringByAppendingPathComponent:[@"RuntimeStaging/" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSString *stageHome = [work stringByAppendingPathComponent:@"Home"];
    NSString *candidate = [stageHome stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString *current = [home stringByAppendingPathComponent:@"Documents/bindfs"];
    NSString *backup = [work stringByAppendingPathComponent:@"PreviousBindfs"];
    NSString *prefix = [candidate stringByAppendingPathComponent:@"var/jb"];
    NSString *log = [root stringByAppendingPathComponent:@"setup.log"];
    BOOL ok = [fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:error];
    if (ok) ok = [@"setup: preparing isolated runtime\n" writeToFile:log atomically:YES encoding:NSUTF8StringEncoding error:error];
    if (ok) ok = [fm createDirectoryAtPath:candidate.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error];
    struct stat currentStat;
    BOOL hadRuntime = lstat(current.fileSystemRepresentation, &currentStat) == 0;
    if (ok && hadRuntime && !S_ISDIR(currentStat.st_mode)) ok = StoreError(error, @"Active runtime must be a real directory.");
    if (ok && hadRuntime) ok = [fm copyItemAtPath:current toPath:candidate error:error];
    if (ok) ok = [fm createDirectoryAtPath:prefix withIntermediateDirectories:YES attributes:nil error:error];
    if (ok) ok = [self mergeBootstrap:source into:prefix error:error];
    if (ok) ok = [self signRuntimePrefix:prefix log:^(NSString *line) { AppendSetupLog(log, line); } error:error];
    if (ok) ok = [self checkSetupPaths:prefix requireDirectories:NO error:error];
    if (ok) ok = [KGSetupRunner runScript:script prefix:prefix log:log error:error];
    if (ok) ok = [self checkSetupPaths:prefix requireDirectories:YES error:error];
    if (ok) ok = [KGDpkgDatabase unifyAtPrefix:prefix error:error];
    if (ok) AppendSetupLog(log, @"setup: Sileo Library/dpkg and apt var/lib/dpkg share one database");
    if (ok) {
        NSString *summary = [self platformPackagesAtPrefix:prefix
            sileoPayload:[root stringByAppendingPathComponent:[NSString stringWithFormat:@"Firmware/%@/SileoPayload", release]]
            error:error];
        ok = summary != nil;
        if (ok) AppendSetupLog(log, summary);
    }
    if (ok) ok = [self reconcileRuntimeCapabilitiesAtPrefix:prefix cpuIsArm64e:KGDeviceCPUIsArm64e() error:error];
    if (ok) {
        // Sileo verifies Release.gpg itself through `sh apt-key verify`. The
        // bootstrap script assumes a real gpg/gpgv child; this shim routes the
        // same status-fd protocol to our in-process gpgv and repository keyrings.
        // minish is intentionally small and does not implement `[`; keep the
        // Sileo hot path unconditional. The verifier ignores the leading word
        // "verify", and unsupported apt-key operations fail in gpgv.
        // minish does not implement "$@" word splitting. Sileo's fixed verify
        // invocation is: sh apt-key verify -q --status-fd 1 <sig> <data>.
        NSString *aptKey = @"#!/bin/sh\n"
            "/var/jb/usr/bin/kagura-gpgv-verify \"$2\" \"$3\" \"$4\" \"$5\" \"$6\"\n"
            "exit $?\n";
        NSString *aptKeyDirectory = [prefix stringByAppendingPathComponent:@"usr/bin"];
        ok = [NSFileManager.defaultManager createDirectoryAtPath:aptKeyDirectory
                                     withIntermediateDirectories:YES attributes:nil error:error];
        NSString *aptKeyPath = [aptKeyDirectory stringByAppendingPathComponent:@"apt-key"];
        if (ok) ok = [aptKey writeToFile:aptKeyPath atomically:YES encoding:NSUTF8StringEncoding error:error];
        if (ok) ok = [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions:@0755} ofItemAtPath:aptKeyPath error:error];
        if (!ok) ok = StoreError(error, @"Could not install the apt-key verification shim.");
        else AppendSetupLog(log, @"setup: apt-key verify uses in-process gpgv");
    }
    if (ok) {
        NSData *status = ReadRegularFile([prefix stringByAppendingPathComponent:@"var/lib/dpkg/status"], 16 * 1024 * 1024);
        if (!status.length) ok = StoreError(error, @"Bootstrap is missing its dpkg status database; setup will not invent installed packages.");
    }
    if (ok) {
        NSString *config = @"APT::Architecture \"iphoneos-arm64\";\nAPT::Architectures { \"iphoneos-arm64\"; };\n";
        ok = [config writeToFile:[prefix stringByAppendingPathComponent:@"etc/apt/apt.conf.d/00-kagura.conf"] atomically:YES encoding:NSUTF8StringEncoding error:error];
    }
    NSString *oldRepoMarker = [root stringByAppendingPathComponent:@"default-repositories-v1"];
    NSString *newRepoMarker = [candidate stringByAppendingPathComponent:@".kagura-default-repositories-v1"];
    if (ok && [fm fileExistsAtPath:oldRepoMarker] && ![fm fileExistsAtPath:newRepoMarker])
        ok = [fm copyItemAtPath:oldRepoMarker toPath:newRepoMarker error:error];
    if (ok) ok = [self seedDefaultRepositoriesAtRoot:root home:stageHome error:error];
    if (ok) {
        NSData *ready = [NSJSONSerialization dataWithJSONObject:@{@"release":release, @"setupVersion":@2} options:0 error:error];
        ok = ready && [ready writeToFile:[candidate stringByAppendingPathComponent:@".kagura-runtime.json"] options:NSDataWritingAtomic error:error];
    }
    if (ok) ok = [fm createDirectoryAtPath:current.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error];
    BOOL movedOld = NO, movedNew = NO;
    if (ok && hadRuntime) { ok = [fm moveItemAtPath:current toPath:backup error:error]; movedOld = ok; }
    if (ok) { ok = [fm moveItemAtPath:candidate toPath:current error:error]; movedNew = ok; }
    if (ok) {
        NSData *selection = [NSJSONSerialization dataWithJSONObject:@{@"release":release} options:0 error:error];
        ok = selection && [selection writeToFile:[root stringByAppendingPathComponent:@"active.json"] options:NSDataWritingAtomic error:error];
    }
    if (!ok) {
        if (movedNew) [fm moveItemAtPath:current toPath:candidate error:nil];
        if (movedOld && ![fm moveItemAtPath:backup toPath:current error:nil]) {
            AppendSetupLog(log, @"setup: rollback failed; previous runtime retained in RuntimeStaging");
            return StoreError(error, @"Setup rollback failed. Previous runtime is retained in RuntimeStaging; do not uninstall if you need its data.");
        }
    }
    AppendSetupLog(log, ok ? @"setup: installation complete" : [NSString stringWithFormat:@"setup: failed: %@", error && *error ? (*error).localizedDescription : @"unknown error"]);
    [fm removeItemAtPath:work error:nil];
    return ok;
}
+ (BOOL)importIdentity:(NSData *)p12 password:(NSString *)password error:(NSError **)error {
    return [self importIdentity:p12 password:password method:@"manual_p12" report:NULL error:error];
}
+ (BOOL)importIdentity:(NSData *)p12 password:(NSString *)password method:(NSString *)method
                report:(NSDictionary<NSString *,id> **)report error:(NSError **)error {
    NSMutableDictionary<NSString *, id> *info = [@{
        @"method": method.length ? method : @"unknown",
        @"container": @"unknown", @"pbe": @"unknown", @"key": @"unknown",
        @"chain": @"unknown", @"identities": @0, @"normalized": @"direct",
        @"result": @"error", @"error_stage": @"decode",
        @"crypto": KGP12CryptoSource(), @"bags": @"none", @"legacy": @"not_needed",
    } mutableCopy];
    NSDictionary<NSString *, NSString *> *described = KGP12Describe(p12);
    if (described[@"container"]) info[@"container"] = described[@"container"];
    if (described[@"pbe"]) info[@"pbe"] = described[@"pbe"];
    if (described[@"bags"]) info[@"bags"] = described[@"bags"];
    if (described[@"key"]) info[@"key"] = described[@"key"];
    void (^finish)(NSDictionary<NSString *, id> **) = ^(NSDictionary<NSString *, id> **out) {
        if (out) *out = [info copy];
        CLOG("[signing-import] method=%s container=%s pbe=%s key=%s chain=%s identities=%ld normalized=%s crypto=%s bags=%s legacy=%s result=%s stage=%s",
             [info[@"method"] UTF8String] ?: "-", [info[@"container"] UTF8String] ?: "-",
             [info[@"pbe"] UTF8String] ?: "-", [info[@"key"] UTF8String] ?: "-",
             [info[@"chain"] UTF8String] ?: "-", (long)[info[@"identities"] integerValue],
             [info[@"normalized"] UTF8String] ?: "-", [info[@"crypto"] UTF8String] ?: "-",
             [info[@"bags"] UTF8String] ?: "-", [info[@"legacy"] UTF8String] ?: "-",
             [info[@"result"] UTF8String] ?: "-", [info[@"error_stage"] UTF8String] ?: "-");
        Class telemetry = NSClassFromString(@"KGTelemetry");
        SEL selector = NSSelectorFromString(@"logEvent:props:");
        if (telemetry && [telemetry respondsToSelector:selector])
            ((void(*)(id,SEL,id,id))objc_msgSend)(telemetry, selector, @"signing_import", info);
    };
    if (!p12.length || p12.length > 4 * 1024 * 1024) {
        info[@"error_stage"] = @"io";
        finish(report);
        return StoreError(error, @"Invalid p12 file size.");
    }
    NSError *identityError = nil;
    NSDictionary *identity = nil;
    NSData *storedP12 = p12;
    if (getenv("KAGURA_FORCE_P12_LEGACY")) {
        NSData *forced = KGP12ReexportLegacy(p12, password ?: @"");
        info[@"legacy"] = forced.length ? @"ok" : @"fail";
        if (forced.length) {
            identity = [KGCSigner identityInfoForP12:forced pass:password ?: @"" error:&identityError];
            if (identity) { info[@"normalized"] = @"openssl_legacy"; storedP12 = forced; }
        }
    }
    if (!identity)
        identity = [KGCSigner identityInfoForP12:p12 pass:password ?: @"" error:&identityError];
    if (!identity) {
        NSData *legacy = KGP12ReexportLegacy(p12, password ?: @"");
        info[@"legacy"] = legacy.length ? @"ok" : @"fail";
        if (legacy.length) {
            identity = [KGCSigner identityInfoForP12:legacy pass:password ?: @"" error:&identityError];
            if (identity) { info[@"normalized"] = @"openssl_legacy"; storedP12 = legacy; }
        }
    }
    if (!identity) {
        NSString *detail = identityError.localizedDescription ?: @"unknown";
        BOOL missingIdentity = [identityError.domain isEqualToString:@"KGCSigner"] && identityError.code == 2;
        info[@"key"] = @"missing";
        info[@"error_stage"] = missingIdentity ? @"key"
            : ([detail containsString:@"-25293"] ? @"password" : @"decode");
        finish(report);
        NSString *message = [info[@"error_stage"] isEqualToString:@"key"]
            ? @"This p12 contains a certificate but no private key."
            : ([info[@"error_stage"] isEqualToString:@"password"]
                ? @"The p12 password did not match."
                : @"The p12 could not be decoded. It may use an unsupported format or be damaged.");
        return StoreError(error, [NSString stringWithFormat:@"%@ (%@)", message, detail]);
    }
    info[@"identities"] = @1;
    NSArray *dates = Validity(identity[@"leafDER"]);
    if (!dates || [dates[0] timeIntervalSinceNow] > 0 || [dates[1] timeIntervalSinceNow] <= 0) {
        info[@"error_stage"] = @"expiry";
        finish(report);
        return StoreError(error, @"Certificate is expired or not yet valid.");
    }
    NSString *team = identity[@"team"];
    if (!team.length) {
        info[@"error_stage"] = @"team";
        finish(report);
        return StoreError(error, @"An Apple development signing identity is required.");
    }
    NSData *profile = [NSData dataWithContentsOfFile:[HostBundle stringByAppendingPathComponent:@"embedded.mobileprovision"]];
    NSString *text = [[NSString alloc] initWithData:profile encoding:NSISOLatin1StringEncoding];
    NSRange begin = [text rangeOfString:@"<plist"], end = [text rangeOfString:@"</plist>"];
    if (text && begin.location != NSNotFound && end.location != NSNotFound && end.location > begin.location) {
        NSData *xml = [[text substringWithRange:NSMakeRange(begin.location, NSMaxRange(end) - begin.location)] dataUsingEncoding:NSISOLatin1StringEncoding];
        NSDictionary *plist = [NSPropertyListSerialization propertyListWithData:xml options:0 format:nil error:nil];
        NSString *hostTeam = [plist[@"TeamIdentifier"] firstObject];
        if (hostTeam && ![hostTeam isEqual:team]) {
            info[@"error_stage"] = @"team";
            finish(report);
            return StoreError(error, @"Certificate team does not match KAGURA's provisioning profile.");
        }
        NSArray *developerCertificates = plist[@"DeveloperCertificates"];
        if ([developerCertificates isKindOfClass:NSArray.class] && developerCertificates.count) {
            BOOL matches = NO;
            for (id certData in developerCertificates)
                if ([certData isKindOfClass:NSData.class] && [certData isEqualToData:identity[@"leafDER"]]) {
                    matches = YES;
                    break;
                }
            if (!matches) {
                info[@"error_stage"] = @"profile";
                finish(report);
                return StoreError(error, KGLocalized(
                    @"This certificate is not the one that signed KAGURA. Import the AltStore certificate, or reinstall KAGURA with this certificate.",
                    @"この証明書は KAGURA の署名証明書と一致しません。AltStore の証明書をインポートするか、この証明書で KAGURA を入れ直してください。"));
            }
        }
    }
    SecIdentityRef ident = (__bridge SecIdentityRef)identity[@"identity"];
    SecKeyRef key = NULL; SecIdentityCopyPrivateKey(ident, &key);
    BOOL supported = key && SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign, kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256);
    if (key) CFRelease(key);
    info[@"key"] = supported ? @"rsa" : @"ec";
    if (!supported) {
        info[@"error_stage"] = @"key";
        finish(report);
        return StoreError(error, @"This signer requires an RSA private key.");
    }
    NSArray *chain = identity[@"chain"];
    if ([identity[@"chainCompleted"] boolValue]) info[@"chain"] = @"completed";
    else info[@"chain"] = chain.count > 1 ? @"included" : @"missing";
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)identity[@"leafDER"]);
    NSString *name = CFBridgingRelease(SecCertificateCopySubjectSummary(cert)); CFRelease(cert);
    NSDictionary *metadata = @{@"name":name ?: @"Signing identity", @"team":team, @"expires":dates[1], @"fingerprint":Digest(identity[@"leafDER"])};
    NSData *encoded = [NSPropertyListSerialization dataWithPropertyList:@{
        @"p12": storedP12, @"password": password, @"info": metadata}
        format:NSPropertyListBinaryFormat_v1_0 options:0 error:error];
    if (!encoded) { info[@"error_stage"] = @"io"; finish(report); return NO; }
    NSDictionary *attrs = @{(__bridge id)kSecValueData:encoded, (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)KeyQuery(), (__bridge CFDictionaryRef)attrs);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *add = [KeyQuery() mutableCopy]; [add addEntriesFromDictionary:attrs];
        status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
    if (status != errSecSuccess) {
        info[@"error_stage"] = @"io";
        finish(report);
        return StoreError(error, @"Could not save signing identity to Keychain.");
    }
    info[@"result"] = @"ok";
    info[@"error_stage"] = @"";
    finish(report);
    return YES;
}
+ (BOOL)removeIdentity:(NSError **)error {
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)KeyQuery());
    return status == errSecSuccess || status == errSecItemNotFound || StoreError(error, @"Could not remove signing identity.");
}
// Anything this process loads must carry its CodeDirectory identifier. AMFI selects the
// provisioning profile by team + identifier, and an app-specific profile (AltStore, SideStore)
// matches nothing else: dyld then reports "code signature invalid".
static NSString *KGLoadingProcessIdentifier(void) {
    NSString *executable = NSBundle.mainBundle.executablePath;
    NSString *identifier = executable.length ? [KGCSigner identifierOfFileAt:executable] : nil;
    return identifier.length ? identifier : NSBundle.mainBundle.bundleIdentifier;
}
+ (BOOL)signGuestAt:(NSString *)path error:(NSError **)error {
    NSDictionary *credentials = KGMigratedCredentials();
    if (!credentials) return StoreError(error, @"Import a signing identity first.");
    if ([credentials[@"info"][@"expires"] timeIntervalSinceNow] <= 0) return StoreError(error, @"Signing certificate has expired.");
    return [KGCSigner signFileAt:path p12:credentials[@"p12"] pass:credentials[@"password"] identifier:KGLoadingProcessIdentifier() error:error] != nil;
}
+ (BOOL)signMachOFilesAt:(NSString *)directory error:(NSError **)error {
    NSDictionary *credentials = KGMigratedCredentials();
    if (!credentials) return StoreError(error, @"Import a signing identity first.");
    if ([credentials[@"info"][@"expires"] timeIntervalSinceNow] <= 0) return StoreError(error, @"Signing certificate has expired.");
    // Every Mach-O is re-signed through a verified sibling candidate that is renamed into
    // place (never rewritten in place), and enumeration or per-file failures fail the call
    // rather than being skipped; a failure leaves each original file as it was.
    NSError *treeError = nil;
    if ([KGCSigner ensureSignedTreeAt:directory p12:credentials[@"p12"] pass:credentials[@"password"]
                         expectedTeam:nil force:YES summary:nil error:&treeError]) return YES;
    return StoreError(error, treeError.localizedDescription ?: @"signing failed");
}
// Resolve the p12 to sign runtime binaries with: the imported identity first,
// then the development staging identity when this build carries one. Public
// builds ship neither, and setup fails with an explicit message instead of
// producing a runtime whose binaries dyld rejects.
+ (NSDictionary *)runtimeSigningCredentials {
    NSDictionary *credentials = KGMigratedCredentials();
    if (credentials[@"p12"]) return credentials;
    NSData *bundled = [NSData dataWithContentsOfFile:[HostBundle stringByAppendingPathComponent:@"P12/devidentity.p12"]];
    if (!bundled) return nil;
    NSString *password = KGLocalSigningPassword();
    if (!password.length) return nil;
    return @{@"p12": bundled, @"password": password};
}
+ (NSDictionary *)signingCredentials {
    NSDictionary *credentials = KGMigratedCredentials();
    if (!credentials[@"p12"]) return nil;
    return @{@"p12": credentials[@"p12"], @"password": credentials[@"password"] ?: @""};
}
// The firmware bootstrap merges into the runtime by plain file copy and never
// passes through a staging step that signs, so its binaries would reach /var/jb
// unsigned and dyld would reject every dlopen/exec under library validation.
// Sign every Mach-O in the freshly staged candidate prefix with the active
// identity; dpkg-installed tweaks sign separately when they are prepared for
// loading. Setups are infrequent, so no stamp: each setup produces a fully
// signed runtime even when it refreshes an older unsigned one.
+ (BOOL)signRuntimePrefix:(NSString *)prefix log:(void (^)(NSString *))log error:(NSError **)error {
    NSDictionary *credentials = [self runtimeSigningCredentials];
    if (!credentials) {
        // Setup stays usable before an identity exists; bootError already blocks
        // boot until one is imported, and the next setup signs everything.
        if (log) log(@"setup: no signing identity imported; runtime binaries are UNSIGNED. Import an identity (Signing) and run setup again.");
        return YES;
    }
    unsigned long long signedCount = 0, failed = 0;
    NSError *firstError = nil;
    NSDirectoryEnumerator *enumerator = [NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:prefix] includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLIsSymbolicLinkKey] options:0 errorHandler:nil];
    for (NSURL *url in enumerator) {
        NSNumber *regular = nil, *link = nil;
        [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        [url getResourceValue:&link forKey:NSURLIsSymbolicLinkKey error:nil];
        if (!regular.boolValue || link.boolValue) continue;
        NSFileHandle *file = [NSFileHandle fileHandleForReadingAtPath:url.path];
        NSData *header = [file readDataOfLength:4]; [file closeFile];
        uint32_t magic = 0; if (header.length == 4) memcpy(&magic, header.bytes, 4);
        if (magic != MH_MAGIC_64) continue;
        NSError *signError = nil;
        if ([KGCSigner signFileAt:url.path p12:credentials[@"p12"] pass:credentials[@"password"] identifier:KGLoadingProcessIdentifier() error:&signError]) {
            signedCount++;
        } else {
            failed++;
            if (!firstError) firstError = signError;
            if (log) log([NSString stringWithFormat:@"setup: sign failed: %@ (%@)", url.lastPathComponent, signError.localizedDescription ?: @""]);
        }
    }
    if (log) log([NSString stringWithFormat:@"setup: signed %llu Mach-O binaries with the imported identity", signedCount]);
    if (failed) return StoreError(error, [NSString stringWithFormat:@"Could not sign %llu runtime binaries%@.",
        failed, firstError.localizedDescription ? [NSString stringWithFormat:@" (%@)", firstError.localizedDescription] : @""]);
    return YES;
}
+ (BOOL)importFirmware:(NSURL *)url error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *release = NSUUID.UUID.UUIDString;
    NSURL *staging = [NSURL fileURLWithPath:[StoreRoot stringByAppendingPathComponent:[@"Staging/" stringByAppendingString:release]]];
    BOOL ok = [KGFirmwareArchive extractZIP:url toDirectory:staging error:error];
    if (ok) ok = [self validateFirmware:staging error:error];
    if (ok) {
        NSURL *releases = [NSURL fileURLWithPath:[StoreRoot stringByAppendingPathComponent:@"Firmware"]];
        ok = [fm createDirectoryAtURL:releases withIntermediateDirectories:YES attributes:nil error:error];
        NSURL *destination = [releases URLByAppendingPathComponent:release];
        if (ok) ok = [fm moveItemAtURL:staging toURL:destination error:error];
        if (ok) {
            ok = [self installRuntimeForRelease:release root:StoreRoot home:HostHome
                script:[HostBundle stringByAppendingPathComponent:@"Setup/setup.sh"] error:error];
            if (!ok) [fm removeItemAtURL:destination error:nil];
        }
    }
    [fm removeItemAtURL:staging error:nil];
    return ok;
}
+ (BOOL)validateFirmware:(NSURL *)directory error:(NSError **)error {
    // iOS commonly exposes the same container through /var and /private/var.
    // Enumerators may return the physical spelling even when their root URL did
    // not. Normalize before computing relative paths, not by string length alone.
    char *rootPath = realpath(directory.fileSystemRepresentation, NULL);
    if (!rootPath) return StoreError(error, @"Firmware directory is unavailable.");
    directory = [NSURL fileURLWithPath:@(rootPath) isDirectory:YES];
    free(rootPath);
    NSFileManager *fm = NSFileManager.defaultManager;
    NSData *raw = ReadRegularFile([directory.path stringByAppendingPathComponent:@"manifest.json"], 16 * 1024 * 1024);
    if (!raw || raw.length > 16 * 1024 * 1024) return StoreError(error, @"Missing or oversized manifest.json.");
    id json = [NSJSONSerialization JSONObjectWithData:raw options:0 error:error];
    if (![json isKindOfClass:NSDictionary.class]) return StoreError(error, @"Invalid manifest.json.");
    NSDictionary *manifest = json;
    if (![manifest[@"format"] isEqual:@"kagura-firmware"] || ![manifest[@"formatVersion"] isEqual:@1] ||
        ![manifest[@"version"] isKindOfClass:NSString.class] || ![manifest[@"version"] length] ||
        ![manifest[@"architecture"] isEqual:@"arm64"] ||
        ![manifest[@"files"] isKindOfClass:NSDictionary.class]) return StoreError(error, @"Unsupported firmware manifest.");
    NSOperatingSystemVersion os = NSProcessInfo.processInfo.operatingSystemVersion;
    NSString *osVersion = [NSString stringWithFormat:@"%ld.%ld.%ld", (long)os.majorVersion, (long)os.minorVersion, (long)os.patchVersion];
    NSDictionary *hostInfo = [NSDictionary dictionaryWithContentsOfFile:[HostBundle stringByAppendingPathComponent:@"Info.plist"]];
    NSDictionary *versions = @{@"minimumKaguraVersion":hostInfo[@"CFBundleShortVersionString"] ?: @"1.0", @"minimumIOSVersion":osVersion};
    for (NSString *key in versions) {
        id minimum = manifest[key];
        if (!minimum) continue;
        if (![minimum isKindOfClass:NSString.class] ||
            [minimum rangeOfString:@"^[0-9]+(\\.[0-9]+){0,2}$" options:NSRegularExpressionSearch].location == NSNotFound)
            return StoreError(error, @"Invalid minimum version in manifest.");
        if ([versions[key] compare:minimum options:NSNumericSearch] == NSOrderedAscending)
            return StoreError(error, [NSString stringWithFormat:@"Firmware requires %@ %@.", [key isEqual:@"minimumIOSVersion"] ? @"iOS" : @"KAGURA", minimum]);
    }
    NSDictionary *files = manifest[@"files"], *links = manifest[@"links"] ?: @{};
    if (![links isKindOfClass:NSDictionary.class]) return StoreError(error, @"Invalid firmware links.");
    NSMutableSet *names = [NSMutableSet set];
    for (NSString *path in files) {
        id expected = files[path];
        if (!SafePath(path) || [path isEqual:@"manifest.json"] || ![expected isKindOfClass:NSString.class] || [expected length] != 64)
            return StoreError(error, @"Invalid manifest file path or hash.");
        NSString *key = path.precomposedStringWithCanonicalMapping.lowercaseString;
        if ([names containsObject:key]) return StoreError(error, @"Duplicate manifest path.");
        [names addObject:key];
        BOOL verified;
        @autoreleasepool {
            NSData *data = ReadRegularFile([directory.path stringByAppendingPathComponent:path], 256 * 1024 * 1024);
            verified = data && [Digest(data) isEqual:expected];
        }
        if (!verified) return StoreError(error, @"Firmware SHA-256 verification failed.");
    }
    for (NSURL *url in [fm enumeratorAtURL:directory includingPropertiesForKeys:@[NSURLIsRegularFileKey] options:0 errorHandler:nil]) {
        NSNumber *regular = nil; [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        if (!regular.boolValue) continue;
        char *physical = realpath(url.fileSystemRepresentation, NULL);
        if (!physical) return StoreError(error, @"Firmware file is unavailable.");
        NSString *path = @(physical); free(physical);
        NSString *prefix = [directory.path stringByAppendingString:@"/"];
        if (![path hasPrefix:prefix]) return StoreError(error, @"Firmware file escapes its directory.");
        NSString *rel = [path substringFromIndex:prefix.length];
        if (![rel isEqual:@"manifest.json"] && !files[rel])
            return StoreError(error, [NSString stringWithFormat:@"ZIP contains an undeclared file: %@", rel]);
    }
    for (NSString *path in links) {
        id target = links[path];
        if (!SafePath(path) || ![target isKindOfClass:NSString.class] || ![target length] || [target hasPrefix:@"/"] ||
            [target containsString:@"\\"] || [target containsString:@":"] || [target rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound)
            return StoreError(error, @"Unsafe firmware link.");
        NSString *key = path.precomposedStringWithCanonicalMapping.lowercaseString;
        if ([names containsObject:key]) return StoreError(error, @"Duplicate firmware link.");
        [names addObject:key];
        NSString *resolved = [[path.stringByDeletingLastPathComponent stringByAppendingPathComponent:target] stringByStandardizingPath];
        NSString *component = path.pathComponents.firstObject;
        if (![@[@"ProcursusBootstrap", @"SileoPayload", @"APTPayload"] containsObject:component] ||
            ![resolved hasPrefix:[component stringByAppendingString:@"/"]]) return StoreError(error, @"Firmware link escapes its component.");
    }
    NSMutableSet *linkNames = [NSMutableSet set];
    for (NSString *path in links) [linkNames addObject:path.precomposedStringWithCanonicalMapping.lowercaseString];
    for (NSString *path in [[files allKeys] arrayByAddingObjectsFromArray:links.allKeys]) {
        NSString *parent = path.stringByDeletingLastPathComponent;
        while (parent.length) {
            if ([linkNames containsObject:parent.precomposedStringWithCanonicalMapping.lowercaseString])
                return StoreError(error, @"A firmware link cannot contain another entry.");
            parent = parent.stringByDeletingLastPathComponent;
        }
    }
    // All real files are written first. Never traverse a previously created link.
    for (NSString *path in links) {
        NSURL *dest = [directory URLByAppendingPathComponent:path];
        if (![fm createDirectoryAtURL:dest.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:error] ||
            ![fm createSymbolicLinkAtPath:dest.path withDestinationPath:links[path] error:error]) return NO;
    }
    for (NSString *path in links) {
        char *physical = realpath([directory.path stringByAppendingPathComponent:path].fileSystemRepresentation, NULL);
        if (!physical) return StoreError(error, @"Firmware has a broken or cyclic link.");
        NSString *resolved = @(physical); free(physical);
        char *base = realpath([directory.path stringByAppendingPathComponent:path.pathComponents.firstObject].fileSystemRepresentation, NULL);
        if (!base) return StoreError(error, @"Invalid firmware component.");
        NSString *component = @(base); free(base);
        if (![resolved hasPrefix:[component stringByAppendingString:@"/"]] || ![fm fileExistsAtPath:resolved])
            return StoreError(error, @"Firmware has a broken or cyclic link.");
    }
    NSArray *required = @[@"ProcursusBootstrap/usr/bin/dpkg", @"SileoPayload/Info.plist", @"SileoPayload/Sileo", @"APTPayload/apt-get"];
    for (NSString *path in required) if (![fm fileExistsAtPath:[directory.path stringByAppendingPathComponent:path]])
        return StoreError(error, [NSString stringWithFormat:@"Required file missing: %@", path]);
    NSDictionary *sileo = [NSDictionary dictionaryWithContentsOfFile:[directory.path stringByAppendingPathComponent:@"SileoPayload/Info.plist"]];
    if (![sileo[@"CFBundleExecutable"] isEqual:@"Sileo"]) return StoreError(error, @"Invalid Sileo payload.");
    return YES;
}
@end
