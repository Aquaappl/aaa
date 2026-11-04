//
//  KGGuestSigning.m
//  KAGURA
//
#import "KGGuestSigning.h"
#import "KGCSigner.h"
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/loader.h>
#import <sys/stat.h>

static NSError *GuestSigningError(NSString *what) {
    return [NSError errorWithDomain:@"KGGuestSigning" code:1 userInfo:@{NSLocalizedDescriptionKey: what}];
}

@implementation KGGuestSigning

+ (NSString *)machOFingerprintOfTreeAt:(NSString *)directory {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *rows = [NSMutableArray array];
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:directory];
    for (NSString *relative in enumerator) {
        NSString *full = [directory stringByAppendingPathComponent:relative];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4) continue;
        FILE *fp = fopen(full.fileSystemRepresentation, "rb");
        if (!fp) continue;
        uint32_t magic = 0; size_t got = fread(&magic, 1, 4, fp); fclose(fp);
        if (got < 4 || !(magic == MH_MAGIC_64 || magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_CIGAM_64 ||
                          magic == 0xbebafecau || magic == 0xcafebabeu)) continue;
        [rows addObject:[NSString stringWithFormat:@"%@|%lld|%lld.%09ld", relative, (long long)st.st_size,
                         (long long)st.st_mtimespec.tv_sec, (long)st.st_mtimespec.tv_nsec]];
    }
    [rows sortUsingSelector:@selector(compare:)];
    NSData *joined = [[rows componentsJoinedByString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(joined.bytes, (CC_LONG)joined.length, digest);
    NSMutableString *hex = [NSMutableString stringWithFormat:@"%lu:", (unsigned long)rows.count];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

+ (NSString *)wantedReceiptWithFingerprint:(NSString *)identityFingerprint expectedTeam:(NSString *)team tree:(NSString *)tree {
    return [NSString stringWithFormat:@"gen=%lu;id=%@;team=%@;tree=%@", (unsigned long)KGCSigner.signerGeneration,
            identityFingerprint.length ? identityFingerprint : @"none", team.length ? team : @"-", tree];
}

+ (BOOL)finalizeGuestAt:(NSString *)appPath stampPath:(NSString *)stampPath p12:(NSData *)p12 pass:(NSString *)pass
            processTeam:(NSString *)processTeam report:(NSString **)report error:(NSError **)error {
    return [self finalizeGuestAt:appPath stampPath:stampPath p12:p12 pass:pass processTeam:processTeam
                processIdentifier:nil report:report error:error];
}

+ (BOOL)finalizeGuestAt:(NSString *)appPath stampPath:(NSString *)stampPath p12:(NSData *)p12 pass:(NSString *)pass
            processTeam:(NSString *)processTeam processIdentifier:(NSString *)processIdentifier
                 report:(NSString **)report error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *executable = info[@"CFBundleExecutable"];
    NSString *mainPath = [executable isKindOfClass:NSString.class] && executable.length
        ? [appPath stringByAppendingPathComponent:executable] : nil;
    if (!mainPath || ![fm fileExistsAtPath:mainPath]) {
        if (error) *error = GuestSigningError(@"guest app is not staged (missing Info.plist or executable)");
        return NO;
    }

    NSString *identityTeam = nil, *identityFingerprint = nil;
    if (p12.length) {
        NSError *identityError = nil;
        NSDictionary *identity = [KGCSigner identityInfoForP12:p12 pass:pass ?: @"" error:&identityError];
        if (!identity) {
            if (error) *error = GuestSigningError([NSString stringWithFormat:@"signing identity unreadable (%@)",
                identityError.localizedDescription ?: @"-"]);
            return NO;
        }
        identityTeam = identity[@"team"];
        identityFingerprint = identity[@"fingerprint"];
        if (processTeam.length && identityTeam.length && ![processTeam isEqualToString:identityTeam]) {
            if (error) *error = GuestSigningError([NSString stringWithFormat:
                @"imported identity team %@ differs from this process's team %@; guests signed with it cannot be loaded",
                identityTeam, processTeam]);
            return NO;
        }
    }
    NSString *expectedTeam = processTeam.length ? processTeam : identityTeam;

    NSString *have = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    NSString *treeBefore = [self machOFingerprintOfTreeAt:appPath];
    NSString *wantBefore = [self wantedReceiptWithFingerprint:identityFingerprint expectedTeam:expectedTeam tree:treeBefore];
    if (have.length && [have isEqualToString:wantBefore]) {
        // Receipt is current; still prove the main executable is intact before loading it.
        NSError *mainError = nil;
        if ([KGCSigner ensureSignedFileAt:mainPath p12:p12 pass:pass expectedTeam:expectedTeam
                                           identifier:processIdentifier force:NO error:&mainError]) {
            if (report) *report = @"receipt current";
            return YES;
        }
    }

    [fm removeItemAtPath:stampPath error:nil];
    NSDictionary *summary = nil; NSError *treeError = nil;
    // With an identity every Mach-O is re-signed (the receipt did not vouch for them);
    // without one the tree can only be verified.
    if (![KGCSigner ensureSignedTreeAt:appPath p12:p12 pass:pass expectedTeam:expectedTeam
                               identifier:processIdentifier force:p12.length > 0
                               summary:&summary error:&treeError]) {
        if (error) *error = treeError ?: GuestSigningError(@"signing failed");
        return NO;
    }
    NSString *treeAfter = [self machOFingerprintOfTreeAt:appPath];
    NSString *wantAfter = [self wantedReceiptWithFingerprint:identityFingerprint expectedTeam:expectedTeam tree:treeAfter];
    NSError *writeError = nil;
    if (![wantAfter writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:&writeError]) {
        // Not fatal for loading, but without a receipt the next launch re-signs again.
        if (report) *report = [NSString stringWithFormat:@"signed %@ (receipt not written)", summary];
        return YES;
    }
    if (report) *report = [NSString stringWithFormat:@"signed %@", summary];
    return YES;
}

+ (NSString *)contentSignatureOfDirectoryAt:(NSString *)directory {
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDirectory = NO;
    if (![fm fileExistsAtPath:directory isDirectory:&isDirectory] || !isDirectory) return nil;
    NSMutableArray<NSString *> *entries = [NSMutableArray array];
    for (NSString *relative in [fm enumeratorAtPath:directory]) {
        NSDictionary *attributes = [fm attributesOfItemAtPath:
            [directory stringByAppendingPathComponent:relative] error:nil];
        [entries addObject:[NSString stringWithFormat:@"%@|%llu|%.3f", relative,
            [attributes[NSFileSize] unsignedLongLongValue],
            [attributes[NSFileModificationDate] timeIntervalSince1970]]];
    }
    [entries sortUsingSelector:@selector(compare:)];
    return [entries componentsJoinedByString:@"\n"];
}

@end
