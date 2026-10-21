#import "KGIPAInstaller.h"
#import "KGFirmwareArchive.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"
#import <mach-o/loader.h>
#include <fcntl.h>
#include <unistd.h>
#include <TargetConditionals.h>

static BOOL IPAError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"KAGURA.IPA" code:1
                                            userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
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

static BOOL IPASignWithDevelopmentIdentity(NSString *directory, NSError **error) {
    NSString *p12Path = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"P12/devidentity.p12"];
    NSData *p12 = [NSData dataWithContentsOfFile:p12Path];
    if (!p12) return IPAError(error, @"Import a signing identity in Bootloader → Signing first.");
    NSDirectoryEnumerator *enumerator = [NSFileManager.defaultManager enumeratorAtURL:[NSURL fileURLWithPath:directory]
        includingPropertiesForKeys:@[NSURLIsRegularFileKey, NSURLIsSymbolicLinkKey] options:0 errorHandler:nil];
    for (NSURL *url in enumerator) {
        NSNumber *regular = nil, *link = nil;
        [url getResourceValue:&regular forKey:NSURLIsRegularFileKey error:nil];
        [url getResourceValue:&link forKey:NSURLIsSymbolicLinkKey error:nil];
        if (!regular.boolValue || link.boolValue) continue;
        NSFileHandle *file = [NSFileHandle fileHandleForReadingAtPath:url.path];
        NSData *header = [file readDataOfLength:4]; [file closeFile];
        uint32_t magic = 0; if (header.length == 4) memcpy(&magic, header.bytes, 4);
        if (magic != MH_MAGIC_64) continue;
        if (![KGCSigner signFileAt:url.path p12:p12 pass:@"7216" dynamicRequirements:YES error:error]) return NO;
    }
    return YES;
}

@implementation KGIPAInstaller
+ (BOOL)installIPAAtURL:(NSURL *)url error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *stage = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [@"kagura-ipa-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSURL *stageURL = [NSURL fileURLWithPath:stage isDirectory:YES];
    if (![KGFirmwareArchive extractZIP:url toDirectory:stageURL allowSymlinks:YES error:error]) {
        [fm removeItemAtPath:stage error:nil];
        return NO;
    }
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
    NSString *executablePath = [source stringByAppendingPathComponent:executable];
    struct mach_header_64 header;
    int fd = open(executablePath.fileSystemRepresentation, O_RDONLY);
    BOOL valid = fd >= 0 && read(fd, &header, sizeof(header)) == sizeof(header) && header.magic == MH_MAGIC_64;
    if (fd >= 0) close(fd);
    if (!valid) { [fm removeItemAtPath:stage error:nil]; return IPAError(error, @"The IPA executable is not an arm64 Mach-O."); }

    if ([KGEnvironmentStore hasImportedIdentity]) {
        if (![KGEnvironmentStore signMachOFilesAt:source error:error]) {
            [fm removeItemAtPath:stage error:nil]; return NO;
        }
    } else if (!IPASignWithDevelopmentIdentity(source, error)) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }

    NSString *apps = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Applications"];
    if (![fm createDirectoryAtPath:apps withIntermediateDirectories:YES attributes:nil error:error]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    // Remove an earlier installation with the same bundle identifier.
    for (NSString *entry in [fm contentsOfDirectoryAtPath:apps error:nil]) {
        if (![entry.pathExtension.lowercaseString isEqual:@"app"]) continue;
        NSString *candidate = [apps stringByAppendingPathComponent:entry];
        NSDictionary *candidateInfo = [NSDictionary dictionaryWithContentsOfFile:[candidate stringByAppendingPathComponent:@"Info.plist"]];
        if ([candidateInfo[@"CFBundleIdentifier"] isEqual:bundleID]) [fm removeItemAtPath:candidate error:nil];
    }
    NSString *destination = [apps stringByAppendingPathComponent:appName];
    if ([fm fileExistsAtPath:destination] && ![fm removeItemAtPath:destination error:error]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    if (![fm copyItemAtPath:source toPath:destination error:error]) {
        [fm removeItemAtPath:stage error:nil]; return NO;
    }
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSMutableDictionary *appInfo = [@{@"LCDataUUID": uuid,
                                     @"LCOrignalBundleIdentifier": bundleID} mutableCopy];
    uint32_t sdk = IPASDKVersion(executablePath);
    if (sdk) appInfo[@"spoofSDKVersion"] = @(sdk);
    [appInfo writeToFile:[destination stringByAppendingPathComponent:@"LCAppInfo.plist"] atomically:YES];
    NSString *container = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Data/Application"]
        stringByAppendingPathComponent:uuid];
    [fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Documents"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [fm removeItemAtPath:stage error:nil];
    return YES;
}
@end
