// Escapist — paths in the host's data container.
#import "EKPaths.h"
#include <stdlib.h>
#include <sys/stat.h>
#include <CommonCrypto/CommonDigest.h>

static NSString *EKCanonical(NSString *path)
{
    char buf[PATH_MAX];
    if (realpath(path.fileSystemRepresentation, buf)) return @(buf);
    return path;
}

@implementation EKPaths

+ (NSString *)home
{
    static NSString *home;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ home = EKCanonical(NSHomeDirectory()); });
    return home;
}

+ (NSString *)base
{
    static NSString *base;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        base = [self.home stringByAppendingPathComponent:@"Library/Escapist"];
        [NSFileManager.defaultManager createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:nil];
    });
    return base;
}

+ (NSString *)rootfs { return [self.base stringByAppendingPathComponent:@"rootfs"]; }
+ (NSString *)logs { return [self.base stringByAppendingPathComponent:@"Logs"]; }
+ (NSString *)state
{
    NSString *s = [self.base stringByAppendingPathComponent:@"State"];
    [NSFileManager.defaultManager createDirectoryAtPath:s withIntermediateDirectories:YES attributes:nil error:nil];
    return s;
}

+ (NSString *)jbroot
{
    for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:self.base error:nil]) {
        if ([name hasPrefix:@".jbroot-"] && name.length == 8 + 16) {
            return [self.base stringByAppendingPathComponent:name];
        }
    }
    return nil;
}

+ (NSString *)makeNewJBRoot
{
    uint64_t r = 0;
    arc4random_buf(&r, sizeof(r));
    r |= 1ull << 63;   // never zero, always 16 hex digits
    return [self.base stringByAppendingPathComponent:[NSString stringWithFormat:@".jbroot-%016llX", r]];
}

+ (void)forgetJBRoot
{
    NSString *jb = self.jbroot;
    if (jb) [NSFileManager.defaultManager removeItemAtPath:jb error:nil];
}

+ (NSString *)dataContainerForBundleID:(NSString *)bundleID
{
    // a stable UUID-shaped folder name per bundle id
    unsigned char md[CC_SHA256_DIGEST_LENGTH];
    NSData *d = [bundleID dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA256(d.bytes, (CC_LONG)d.length, md);
    NSString *uuid = [[[NSUUID alloc] initWithUUIDBytes:md] UUIDString];
    NSString *path = [self.rootfs stringByAppendingFormat:@"/var/mobile/Containers/Data/Application/%@", uuid];
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *sub in @[ @"Documents", @"Library/Caches", @"Library/Preferences", @"tmp", @"SystemData" ]) {
        [fm createDirectoryAtPath:[path stringByAppendingPathComponent:sub] withIntermediateDirectories:YES attributes:nil error:nil];
    }
    return path;
}

+ (NSString *)springBoardBundle
{
    return [self.rootfs stringByAppendingPathComponent:@"System/Library/CoreServices/SpringBoard.app"];
}

+ (NSString *)emulatedPathFor:(NSString *)path
{
    static NSArray<NSString *> *prefixes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        prefixes = @[ @"/var/mobile", @"/private/var/mobile", @"/var/root", @"/private/var/root",
                      @"/tmp", @"/private/tmp", @"/var/tmp", @"/private/var/tmp",
                      @"/var/run", @"/private/var/run", @"/var/log", @"/private/var/log" ];
    });
    for (NSString *p in prefixes) {
        if ([path isEqualToString:p] || [path hasPrefix:[p stringByAppendingString:@"/"]]) {
            NSString *rest = [path substringFromIndex:p.length];
            if ([p hasSuffix:@"mobile"] && [rest hasPrefix:@"/Containers"]) return nil;   // real app containers
            NSString *norm = [p hasPrefix:@"/private"] ? [p substringFromIndex:8] : p;
            if ([norm isEqualToString:@"/tmp"]) norm = @"/var/tmp";
            return [[self.rootfs stringByAppendingString:norm] stringByAppendingString:rest];
        }
    }
    return nil;
}

// A path of the jbroot's own namespace ("/usr/bin/sh"), resolved to a real path, following links.
// An absolute link target is read in the jbroot's namespace too (packages install links such as
// /usr/lib/TweakInject that only make sense there), else as a real path.
+ (NSString *)jbrootResolve:(NSString *)virtualPath depth:(int)depth
{
    NSString *jb = self.jbroot;
    if (jb == nil || depth > 16 || ![virtualPath hasPrefix:@"/"]) return nil;
    NSArray<NSString *> *comps = virtualPath.pathComponents;
    NSString *cur = jb;
    for (NSUInteger i = 1; i < comps.count; i++) {
        NSString *c = comps[i];
        if ([c isEqualToString:@"."] || [c isEqualToString:@"/"]) continue;
        if ([c isEqualToString:@".."]) {
            if (cur.length > jb.length) cur = cur.stringByDeletingLastPathComponent;
            continue;
        }
        NSString *next = [cur stringByAppendingPathComponent:c];
        struct stat st;
        if (lstat(next.fileSystemRepresentation, &st) != 0) return nil;
        if (!S_ISLNK(st.st_mode)) { cur = next; continue; }
        char buf[PATH_MAX];
        ssize_t n = readlink(next.fileSystemRepresentation, buf, sizeof(buf) - 1);
        if (n <= 0) return nil;
        buf[n] = '\0';
        NSString *target = @(buf);
        NSArray *restComps = [comps subarrayWithRange:NSMakeRange(i + 1, comps.count - i - 1)];
        NSString *rest = restComps.count ? [NSString pathWithComponents:restComps] : @"";
        if ([target hasPrefix:@"/"]) {
            if ([target hasPrefix:jb]) target = [target substringFromIndex:jb.length];
            else if ([target hasPrefix:self.home]) {
                NSString *real = rest.length ? [target stringByAppendingPathComponent:rest] : target;
                return [NSFileManager.defaultManager fileExistsAtPath:real] ? real : nil;
            }
            NSString *v = rest.length ? [target stringByAppendingPathComponent:rest] : target;
            NSString *r = [self jbrootResolve:v.stringByStandardizingPath depth:depth + 1];
            if (r) return r;
            return [NSFileManager.defaultManager fileExistsAtPath:v] ? v : nil;   // a system path
        }
        NSString *dirV = [cur substringFromIndex:jb.length];
        if (dirV.length == 0) dirV = @"/";
        NSString *v = [dirV stringByAppendingPathComponent:target];
        if (rest.length) v = [v stringByAppendingPathComponent:rest];
        return [self jbrootResolve:v.stringByStandardizingPath depth:depth + 1];
    }
    return cur;
}

+ (NSString *)resolveGuestPath:(NSString *)path
{
    if (path.length == 0 || ![path hasPrefix:@"/"]) return nil;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *jb = self.jbroot;
    BOOL rootfsPrefix = NO;
    if ([path hasPrefix:@"/rootfs/"]) { path = [path substringFromIndex:7]; rootfsPrefix = YES; }
    else if ([path isEqualToString:@"/rootfs"]) { path = @"/"; rootfsPrefix = YES; }
    if (jb && ([path isEqualToString:jb] || [path hasPrefix:[jb stringByAppendingString:@"/"]])) {
        NSString *v = [path substringFromIndex:jb.length];
        return [self jbrootResolve:v.length ? v : @"/" depth:0];
    }
    if ([path hasPrefix:self.home]) return [fm fileExistsAtPath:path] ? path : nil;
    if ([path hasPrefix:@"/var/mobile/Containers/Data/Application/"] || [path hasPrefix:@"/private/var/mobile/Containers/"]) {
        if ([fm fileExistsAtPath:path]) return path;
    }
    NSString *emu = [self emulatedPathFor:path];
    if (emu && [fm fileExistsAtPath:emu]) return emu;
    if (rootfsPrefix && [fm fileExistsAtPath:path]) return path;   // "/rootfs/X" means the real X
    if (jb) {
        NSString *inJB = [self jbrootResolve:path depth:0];
        if (inJB) return inJB;
    }
    NSString *inRootfs = [self.rootfs stringByAppendingString:path];
    if ([fm fileExistsAtPath:inRootfs]) return inRootfs;
    if ([fm fileExistsAtPath:path]) return path;
    return nil;
}

+ (NSUInteger)repairAbsoluteLinks
{
    NSString *jb = self.jbroot;
    if (jb == nil) return 0;
    NSUInteger fixed = 0;
    NSDirectoryEnumerator *en = [NSFileManager.defaultManager enumeratorAtPath:jb];
    for (NSString *rel in en) {
        if (![en.fileAttributes.fileType isEqualToString:NSFileTypeSymbolicLink]) continue;
        if ([rel.lastPathComponent isEqualToString:@".jbroot"]) continue;
        NSString *link = [jb stringByAppendingPathComponent:rel];
        char buf[PATH_MAX];
        ssize_t n = readlink(link.fileSystemRepresentation, buf, sizeof(buf) - 1);
        if (n <= 0 || buf[0] != '/') continue;
        buf[n] = '\0';
        NSString *target = @(buf);
        if ([target hasPrefix:self.home] || [target hasPrefix:jb]) continue;
        struct stat st;
        if (lstat(buf, &st) == 0) continue;   // a real path that exists: leave it
        NSString *inJB = [jb stringByAppendingString:target];
        if (lstat(inJB.fileSystemRepresentation, &st) != 0) continue;
        // a link to the same path outside the jbroot (iOS's own /bin/df) is not a link into the
        // jbroot: made relative it pointed at itself ("Too many levels of symbolic links")
        if ([inJB isEqualToString:link]) continue;
        NSUInteger depth = rel.stringByDeletingLastPathComponent.pathComponents.count;
        NSMutableString *relTarget = [NSMutableString string];
        for (NSUInteger i = 0; i < depth; i++) [relTarget appendString:@"../"];
        [relTarget appendString:[target substringFromIndex:1]];
        unlink(link.fileSystemRepresentation);
        if (symlink(relTarget.fileSystemRepresentation, link.fileSystemRepresentation) == 0) fixed++;
    }
    return fixed;
}

+ (NSUInteger)repairMovedContainerLinks
{
    NSString *jb = self.jbroot;
    NSString *current = self.home.lastPathComponent;
    if (jb == nil || current.length != 36) return 0;
    NSString *marker = [self.base stringByAppendingPathComponent:@".container"];
    NSString *last = [NSString stringWithContentsOfFile:marker encoding:NSUTF8StringEncoding error:nil];
    if ([last isEqualToString:current]) return 0;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"(Containers/Data/Application/)([0-9A-Fa-f-]{36})(/|$)" options:0 error:nil];
    NSUInteger fixed = 0;
    NSDirectoryEnumerator *en = [NSFileManager.defaultManager enumeratorAtPath:jb];
    for (NSString *rel in en) {
        if (![en.fileAttributes.fileType isEqualToString:NSFileTypeSymbolicLink]) continue;
        NSString *link = [jb stringByAppendingPathComponent:rel];
        char buf[PATH_MAX];
        ssize_t n = readlink(link.fileSystemRepresentation, buf, sizeof(buf) - 1);
        if (n <= 0) continue;
        buf[n] = '\0';
        NSString *target = @(buf);
        NSTextCheckingResult *m = [re firstMatchInString:target options:0 range:NSMakeRange(0, target.length)];
        if (!m || [[target substringWithRange:[m rangeAtIndex:2]] isEqualToString:current]) continue;
        NSString *moved = [target stringByReplacingCharactersInRange:[m rangeAtIndex:2] withString:current];
        unlink(link.fileSystemRepresentation);
        if (symlink(moved.fileSystemRepresentation, link.fileSystemRepresentation) == 0) fixed++;
        else symlink(buf, link.fileSystemRepresentation);
    }
    [current writeToFile:marker atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return fixed;
}

@end
