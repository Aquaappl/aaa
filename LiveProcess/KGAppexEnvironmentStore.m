//
//  KGAppexEnvironmentStore.m
//  LiveProcess
//
//  Minimal stand-in for the host's KGEnvironmentStore. The appex ships its own copy of the
//  apt/tool payloads, so component lookup is relative to LiveProcess.appex; the extension is
//  already signed as part of the host app, so no extra re-signing is needed here.
//
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import "../Sources/Signing/KGCSigner.h"

extern NSData *g_sbhGuestSigningP12;
extern NSString *g_sbhGuestSigningPass;
extern NSString *KGAppexHostIdentifier;

@interface KGEnvironmentStore : NSObject
+ (NSString *)componentPath:(NSString *)name;
+ (NSDictionary *)signingInfo;
+ (BOOL)hasImportedIdentity;
+ (BOOL)signMachOFilesAt:(NSString *)path error:(NSError **)error;
+ (NSString *)bootError;
@end

@implementation KGEnvironmentStore

+ (NSString *)bundlePath {
    const char *exe = _dyld_get_image_name(0);
    if (exe) return [@(exe) stringByDeletingLastPathComponent];
    return NSBundle.mainBundle.bundlePath;
}

+ (NSString *)componentPath:(NSString *)name {
    NSString *path = [[self bundlePath] stringByAppendingPathComponent:name];
    if ([NSFileManager.defaultManager fileExistsAtPath:path]) return path;
    // Resources may have been copied to the appex root under a folder reference.
    NSString *fallback = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:name];
    if ([NSFileManager.defaultManager fileExistsAtPath:fallback]) return fallback;
    return path;
}

+ (NSDictionary *)signingInfo {
    if (!g_sbhGuestSigningP12.length) return @{};
    NSDictionary *identity = [KGCSigner identityInfoForP12:g_sbhGuestSigningP12
                                                      pass:g_sbhGuestSigningPass ?: @""
                                                     error:nil];
    NSString *fingerprint = identity[@"fingerprint"];
    return fingerprint.length ? @{@"fingerprint": fingerprint} : @{};
}

+ (BOOL)hasImportedIdentity {
    return g_sbhGuestSigningP12.length > 0;
}

// The appex ships the apt/tool payload itself, but the IPA signer does not sign
// arbitrary Resources binaries. Sign the staged copy under the containing app's
// identifier before gpgv/apt-get are dlopen'd; otherwise AMFI rejects them and
// repository verification ends in "Invalid GPG".
+ (BOOL)signMachOFilesAt:(NSString *)path error:(NSError **)error {
    NSData *p12 = g_sbhGuestSigningP12;
    if (!p12.length) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Appex" code:1 userInfo:@{
            NSLocalizedDescriptionKey: @"No signing identity was handed to the extension."}];
        return NO;
    }
    NSString *identifier = KGAppexHostIdentifier.length ? KGAppexHostIdentifier
                                                         : NSBundle.mainBundle.bundleIdentifier;
    NSString *team = [KGCSigner teamIDOfFileAt:NSBundle.mainBundle.executablePath];
    return [KGCSigner ensureSignedTreeAt:path p12:p12 pass:g_sbhGuestSigningPass ?: @""
                            expectedTeam:team identifier:identifier force:YES summary:nil error:error];
}

+ (NSString *)bootError {
    return nil;
}

@end
