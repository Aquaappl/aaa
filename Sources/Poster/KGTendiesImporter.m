#import "KGTendiesImporter.h"
#import "KGFirmwareArchive.h"
#import <objc/runtime.h>
#import "KGLocalizedText.h"

// Community poster format (.tendies = zipped descriptor folders). The layout and
// the identifier files are documented by the poster-sharing community; this
// importer is an independent implementation for KAGURA.
//
// The store is KAGURA's own: descriptors land in
// `<home>/Documents/Library/KAGURA/Posters/descriptors/<uuid>/`, ready for the
// in-process PosterKit renderer (PRPosterDescriptor et al). The system poster
// store is not touched.

static NSString *const KGTendiesCollectionsPosterExtension = @"com.apple.WallpaperKit.CollectionsPoster";
static NSString *const KGTendiesPhotosPosterExtension = @"com.apple.PhotosUIPrivate.PhotosPosterProvider";

@implementation KGTendiesImporter

/// KAGURA-side poster store. Living inside the app container keeps the whole
/// pipeline sandbox-clean; rendering happens in-process with PosterKit.
+ (NSURL *)posterStoreDirectory {
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:
        @"Documents/Library/KAGURA/Posters/descriptors"];
    NSURL *url = [NSURL fileURLWithPath:path isDirectory:YES];
    if (![NSFileManager.defaultManager fileExistsAtPath:path]) {
        [NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:nil];
    }
    return url;
}

/// Maps the top level of an extracted .tendies to {extension: descriptor dirs}.
+ (nullable NSDictionary<NSString *, NSArray<NSURL *> *> *)descriptorExtensionsAtPath:(NSURL *)root {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *entries = [fm contentsOfDirectoryAtURL:root includingPropertiesForKeys:@[NSURLIsDirectoryKey] options:0 error:nil];
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    for (NSURL *entry in entries) {
        NSString *name = entry.lastPathComponent.lowercaseString;
        if ([name isEqualToString:@"container"]) {
            NSString *extensionsRoot = [entry.path stringByAppendingPathComponent:
                @"Library/Application Support/PRBPosterExtensionDataStore"];
            NSArray *versions = [fm contentsOfDirectoryAtPath:extensionsRoot error:nil];
            for (NSString *version in versions) {
                NSString *extensions = [[extensionsRoot stringByAppendingPathComponent:version]
                    stringByAppendingPathComponent:@"Extensions"];
                for (NSURL *ext in [fm contentsOfDirectoryAtURL:[NSURL fileURLWithPath:extensions]
                                      includingPropertiesForKeys:@[NSURLIsDirectoryKey] options:0 error:nil]) {
                    NSURL *descr = [ext URLByAppendingPathComponent:@"descriptors"];
                    if ([fm fileExistsAtPath:descr.path])
                        result[ext.lastPathComponent] = [result[ext.lastPathComponent] ?: @[] arrayByAddingObject:descr];
                }
            }
            return result;
        }
        if ([name isEqualToString:@"descriptor"] || [name isEqualToString:@"descriptors"] ||
            [name isEqualToString:@"ordered-descriptor"] || [name isEqualToString:@"ordered-descriptors"]) {
            result[KGTendiesCollectionsPosterExtension] = [result[KGTendiesCollectionsPosterExtension] ?: @[] arrayByAddingObject:entry];
            return result;
        }
        if ([name isEqualToString:@"video-descriptor"] || [name isEqualToString:@"video-descriptors"]) {
            result[KGTendiesPhotosPosterExtension] = [result[KGTendiesPhotosPosterExtension] ?: @[] arrayByAddingObject:entry];
            return result;
        }
    }
    return nil;
}

/// Descriptor identifiers must be unique per import or poster consumers merge
/// them into one entry. Three files carry the id.
+ (NSInteger)randomizeIdentifierInDescriptor:(NSURL *)descriptorDir {
    NSInteger identifier = 9999 + arc4random_uniform(90000);
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *files = [fm contentsOfDirectoryAtPath:descriptorDir.path error:nil];
    for (NSString *name in files) {
        NSString *path = [descriptorDir.path stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:path isDirectory:&isDir] || isDir) continue;
        if ([name isEqualToString:@"com.apple.posterkit.provider.descriptor.identifier"]) {
            NSString *text = [NSString stringWithFormat:@"%ld", (long)identifier];
            [text writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
    NSURL *rootURL = [NSURL fileURLWithPath:descriptorDir.path];
    NSDirectoryEnumerator *enumerator = [fm enumeratorAtURL:rootURL
                                 includingPropertiesForKeys:@[NSURLIsRegularFileKey]
                                                    options:0
                                               errorHandler:nil];
    for (NSURL *file in enumerator) {
        NSString *name = file.lastPathComponent;
        if ([name isEqualToString:@"com.apple.posterkit.provider.contents.userInfo"]) {
            NSMutableDictionary *plist = [[NSMutableDictionary alloc]
                initWithContentsOfFile:file.path] ?: [NSMutableDictionary dictionary];
            plist[@"wallpaperRepresentingIdentifier"] = @(identifier);
            [plist writeToFile:file.path atomically:YES];
        } else if ([name isEqualToString:@"Wallpaper.plist"]) {
            NSMutableDictionary *plist = [[NSMutableDictionary alloc]
                initWithContentsOfFile:file.path] ?: [NSMutableDictionary dictionary];
            plist[@"identifier"] = @(identifier);
            [plist writeToFile:file.path atomically:YES];
        }
    }
    return identifier;
}

+ (void)importTendiesAtURL:(NSURL *)url
                completion:(void (^)(NSString *_Nullable summary, NSString *_Nullable error))done {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *stage = [NSTemporaryDirectory() stringByAppendingPathComponent:
            [@"kagura-tendies-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        NSURL *stageURL = [NSURL fileURLWithPath:stage isDirectory:YES];
        NSError *error = nil;
        // Tolerate callers passing a security-scoped URL directly.
        BOOL scoped = [url startAccessingSecurityScopedResource];
        BOOL extracted = [KGFirmwareArchive extractZIP:url toDirectory:stageURL allowSymlinks:NO error:&error];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!extracted) {
            [fm removeItemAtPath:stage error:nil];
            done(nil, KGLocalizedText(@"Could not extract the archive: %@",
                       error.localizedDescription ?: KGLocalizedText(@"it may not be a zip file", nil)));
            return;
        }
        NSDictionary<NSString *, NSArray<NSURL *> *> *extensions = [self descriptorExtensionsAtPath:stageURL];
        if (!extensions.count) {
            [fm removeItemAtPath:stage error:nil];
            done(nil, KGLocalizedText(@"No descriptor folder was found. This file may not be a .tendies poster.", nil));
            return;
        }
        NSURL *store = [self posterStoreDirectory];
        NSUInteger imported = 0;
        for (NSString *extension in extensions) {
            for (NSURL *descriptorRoot in extensions[extension]) {
                for (NSURL *descriptor in [fm contentsOfDirectoryAtURL:descriptorRoot
                                             includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                     options:0
                                                       error:nil]) {
                    if ([descriptor.lastPathComponent hasPrefix:@"."] ||
                        [descriptor.lastPathComponent isEqualToString:@"__MACOSX"]) continue;
                    NSNumber *isDirectory = nil;
                    if (![descriptor getResourceValue:&isDirectory forKey:NSURLIsDirectoryKey error:nil] ||
                        !isDirectory.boolValue) continue;
                    // Keep the imported descriptor intact. KAGURA uses a unique
                    // directory name, so rewriting the poster's own identifiers
                    // is unnecessary and can corrupt its internal references.
                    NSString *target = [store.path stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
                    NSError *copyError = nil;
                    if ([fm copyItemAtURL:descriptor toURL:[NSURL fileURLWithPath:target] error:&copyError]) {
                        imported++;
                    } else {
                        NSLog(@"[tendies] copy failed %@: %@", descriptor.lastPathComponent, copyError);
                    }
                }
            }
        }
        [fm removeItemAtPath:stage error:nil];
        if (!imported) {
            done(nil, KGLocalizedText(@"No poster could be imported.", nil));
            return;
        }
        done(KGLocalizedText(@"Imported %lu poster(s) into KAGURA.", (unsigned long)imported), nil);
    });
}

@end
