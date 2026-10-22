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
    return @{};
}

+ (BOOL)hasImportedIdentity {
    return NO;
}

+ (BOOL)signMachOFilesAt:(NSString *)path error:(NSError **)error {
    (void)path;
    if (error) *error = nil;
    return YES;
}

+ (NSString *)bootError {
    return nil;
}

@end
