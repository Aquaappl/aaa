// Wallpaper — KAGURA's built-in live-wallpaper app.
//
// The data model follows FrameApp (Zerui18/FrameApp): videos live in
// /var/mobile/Documents/com.zx02/frame/videos and the selected paths are stored
// in the com.Zerui.framepreferences suite. KAGURA hosts the actual AVPlayer on
// the home screen, so this app only imports, arranges and selects videos; it
// never runs AVAssetExportSession (the guest extension is killed if it does).

#import <UIKit/UIKit.h>
#import <PhotosUI/PhotosUI.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <AVFoundation/AVFoundation.h>
#import <CommonCrypto/CommonCrypto.h>
#include <zlib.h>
#include <sys/time.h>

static NSString *const KGWFrameDomain = @"com.Zerui.framepreferences";
static NSString *const KGWLastDomainKey = @"KAGURA.Wallpaper.LastDomain";
static NSString *const KGWVideoChangedNotification = @"com.zx02.frame.videoChanged";

typedef NS_ENUM(NSInteger, KGWVideoDomain) {
    KGWVideoDomainBoth = 0,
    KGWVideoDomainHome = 1,
    KGWVideoDomainLock = 2,
};

static void KGWLog(const char *format, ...) {
    char message[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    NSLog(@"[wallpaper] %s", message);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    NSData *data = [[NSString stringWithFormat:@"[wallpaper %ld.%03d] %s\n",
        (long)tv.tv_sec, (int)(tv.tv_usec / 1000), message] dataUsingEncoding:NSUTF8StringEncoding];
    NSString *path = @"/var/mobile/Documents/kagura-wallpaper.log";
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) [data writeToFile:path atomically:NO];
    else { @try { [handle seekToEndOfFile]; [handle writeData:data]; } @catch (__unused NSException *e) {} [handle closeFile]; }
}

static NSUserDefaults *KGWDefaults(void) {
    static NSUserDefaults *defaults;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ defaults = [[NSUserDefaults alloc] initWithSuiteName:KGWFrameDomain]; });
    return defaults;
}

static NSString *KGWPathKey(KGWVideoDomain domain) {
    switch (domain) {
        case KGWVideoDomainHome: return @"homescreen/videoPath";
        case KGWVideoDomainLock: return @"lockscreen/videoPath";
        default: return @"both/videoPath";
    }
}

static NSString *KGWVideoExtension(NSString *path) {
    NSString *extension = path.pathExtension.lowercaseString;
    if ([extension isEqualToString:@"mp4"] || [extension isEqualToString:@"mov"] ||
        [extension isEqualToString:@"m4v"]) return extension;
    return @"mp4";
}

#pragma mark - Video item

@interface KGWVideoItem : NSObject
@property(nonatomic, copy) NSString *name;
@property(nonatomic, copy) NSString *path;
@property(nonatomic, strong) NSDate *modified;
@property(nonatomic, assign) unsigned long long size;
@property(nonatomic, strong) UIImage *thumbnail;
@end
@implementation KGWVideoItem
@end

#pragma mark - Store

@interface KGWStore : NSObject
@property(nonatomic, strong) NSMutableArray<KGWVideoItem *> *videos;
+ (instancetype)shared;
- (void)ensureDirectories;
- (void)reloadLibrary;
- (NSString *)pathForDomain:(KGWVideoDomain)domain;
- (void)setPath:(NSString *)path forDomain:(KGWVideoDomain)domain;
- (KGWVideoItem *)importVideoAtURL:(NSURL *)url error:(NSError **)error;
- (UIImage *)cachedThumbnailForItem:(KGWVideoItem *)item;
- (UIImage *)thumbnailForItem:(KGWVideoItem *)item;
- (void)deleteItem:(KGWVideoItem *)item;
- (void)notifyTweakAndHostWithPath:(NSString *)path stay:(BOOL)stay;
- (BOOL)isSelectedPath:(NSString *)path;
@end

@implementation KGWStore
+ (instancetype)shared {
    static KGWStore *store;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ store = [KGWStore new]; });
    return store;
}
- (instancetype)init {
    self = [super init];
    if (self) _videos = [NSMutableArray array];
    return self;
}
- (NSString *)rootDirectory {
    return @"/var/mobile/Documents/com.zx02/frame";
}
- (NSString *)videosDirectory {
    return [[self rootDirectory] stringByAppendingPathComponent:@"videos"];
}
- (NSString *)thumbnailsDirectory {
    return [[self rootDirectory] stringByAppendingPathComponent:@"thumbnails"];
}
- (void)ensureDirectories {
    NSFileManager *manager = NSFileManager.defaultManager;
    [manager createDirectoryAtPath:self.videosDirectory withIntermediateDirectories:YES attributes:nil error:nil];
    [manager createDirectoryAtPath:self.thumbnailsDirectory withIntermediateDirectories:YES attributes:nil error:nil];
}
- (void)reloadLibrary {
    [self ensureDirectories];
    NSFileManager *manager = NSFileManager.defaultManager;
    NSArray *entries = [manager contentsOfDirectoryAtPath:self.videosDirectory error:nil];
    NSMutableArray<KGWVideoItem *> *items = [NSMutableArray array];
    for (NSString *entry in entries) {
        NSString *extension = entry.pathExtension.lowercaseString;
        if (![extension isEqualToString:@"mp4"] && ![extension isEqualToString:@"mov"] &&
            ![extension isEqualToString:@"m4v"]) continue;
        NSString *path = [self.videosDirectory stringByAppendingPathComponent:entry];
        NSDictionary *attributes = [manager attributesOfItemAtPath:path error:nil];
        if (!attributes) continue;
        KGWVideoItem *item = [KGWVideoItem new];
        item.name = entry.stringByDeletingPathExtension;
        item.path = path;
        item.modified = attributes[NSFileModificationDate] ?: [NSDate distantPast];
        item.size = [attributes[NSFileSize] unsignedLongLongValue];
        [items addObject:item];
    }
    [items sortUsingComparator:^NSComparisonResult(KGWVideoItem *a, KGWVideoItem *b) {
        return [b.modified compare:a.modified];
    }];
    self.videos = items;
}
- (NSString *)pathForDomain:(KGWVideoDomain)domain {
    NSUserDefaults *defaults = KGWDefaults();
    NSString *path = [defaults stringForKey:KGWPathKey(domain)];
    if (!path.length && domain != KGWVideoDomainBoth)
        path = [defaults stringForKey:KGWPathKey(KGWVideoDomainBoth)];
    if (path.length && ![NSFileManager.defaultManager fileExistsAtPath:path]) return nil;
    return path;
}
- (void)setPath:(NSString *)path forDomain:(KGWVideoDomain)domain {
    NSUserDefaults *defaults = KGWDefaults();
    NSString *bothKey = KGWPathKey(KGWVideoDomainBoth);
    NSString *homeKey = KGWPathKey(KGWVideoDomainHome);
    NSString *lockKey = KGWPathKey(KGWVideoDomainLock);
    NSString *shared = [defaults stringForKey:bothKey];
    switch (domain) {
        case KGWVideoDomainBoth:
            [defaults removeObjectForKey:homeKey];
            [defaults removeObjectForKey:lockKey];
            if (path.length) [defaults setObject:path forKey:bothKey];
            else [defaults removeObjectForKey:bothKey];
            break;
        case KGWVideoDomainHome:
            if (shared.length) {
                [defaults setObject:shared forKey:lockKey];
                [defaults removeObjectForKey:bothKey];
            }
            if (path.length) [defaults setObject:path forKey:homeKey];
            else [defaults removeObjectForKey:homeKey];
            break;
        case KGWVideoDomainLock:
            if (shared.length) {
                [defaults setObject:shared forKey:homeKey];
                [defaults removeObjectForKey:bothKey];
            }
            if (path.length) [defaults setObject:path forKey:lockKey];
            else [defaults removeObjectForKey:lockKey];
            break;
    }
    if (path.length) {
        [defaults setBool:YES forKey:@"isEnabled"];
        [defaults setBool:YES forKey:@"fadeEnabled"];
    }
    [defaults synchronize];
    KGWLog("set domain=%ld path=%s", (long)domain, path.UTF8String ?: "(nil)");
}
- (BOOL)isSelectedPath:(NSString *)path {
    if (!path.length) return NO;
    NSUserDefaults *defaults = KGWDefaults();
    for (NSString *key in @[KGWPathKey(KGWVideoDomainBoth), KGWPathKey(KGWVideoDomainHome), KGWPathKey(KGWVideoDomainLock)])
        if ([[defaults stringForKey:key] isEqualToString:path]) return YES;
    return NO;
}
- (KGWVideoItem *)importVideoAtURL:(NSURL *)url error:(NSError **)error {
    if (!url.path.length) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Wallpaper" code:1
            userInfo:@{NSLocalizedDescriptionKey: @"The picker returned no video file."}];
        return nil;
    }
    [self ensureDirectories];
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.dateFormat = @"yyyyMMdd-HHmmss";
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    NSString *name = [NSString stringWithFormat:@"video-%@-%@", [formatter stringFromDate:NSDate.date],
        [[NSUUID UUID].UUIDString substringToIndex:6]];
    NSString *destination = [self.videosDirectory stringByAppendingPathComponent:
        [name stringByAppendingPathExtension:KGWVideoExtension(url.path)]];
    NSFileManager *manager = NSFileManager.defaultManager;
    [manager removeItemAtPath:destination error:nil];
    NSError *copyError = nil;
    if (![manager copyItemAtPath:url.path toPath:destination error:&copyError]) {
        if (error) *error = copyError ?: [NSError errorWithDomain:@"KAGURA.Wallpaper" code:2
            userInfo:@{NSLocalizedDescriptionKey: @"Could not copy the selected video."}];
        return nil;
    }
    KGWLog("imported %s", destination.UTF8String);
    [self reloadLibrary];
    for (KGWVideoItem *item in self.videos) if ([item.path isEqualToString:destination]) return item;
    return nil;
}
- (NSString *)thumbnailPathForItem:(KGWVideoItem *)item {
    return [self.thumbnailsDirectory stringByAppendingPathComponent:
        [item.name stringByAppendingPathExtension:@"png"]];
}
- (UIImage *)cachedThumbnailForItem:(KGWVideoItem *)item {
    if (item.thumbnail) return item.thumbnail;
    UIImage *image = [UIImage imageWithContentsOfFile:[self thumbnailPathForItem:item]];
    if (image) item.thumbnail = image;
    return image;
}
- (UIImage *)thumbnailForItem:(KGWVideoItem *)item {
    UIImage *cached = [self cachedThumbnailForItem:item];
    if (cached) return cached;
    @try {
        AVURLAsset *asset = [AVURLAsset URLAssetWithURL:[NSURL fileURLWithPath:item.path] options:nil];
        AVAssetImageGenerator *generator = [AVAssetImageGenerator assetImageGeneratorWithAsset:asset];
        generator.appliesPreferredTrackTransform = YES;
        generator.maximumSize = CGSizeMake(360, 640);
        NSError *error = nil;
        CMTime actual = kCMTimeZero;
        CGImageRef image = [generator copyCGImageAtTime:CMTimeMakeWithSeconds(0.4, 600)
                                             actualTime:&actual error:&error];
        if (!image) {
            KGWLog("thumbnail failed %s: %s", item.name.UTF8String,
                (error.localizedDescription ?: @"unknown").UTF8String);
            return [UIImage systemImageNamed:@"film"];
        }
        UIImage *result = [UIImage imageWithCGImage:image];
        CGImageRelease(image);
        NSData *png = UIImagePNGRepresentation(result);
        if (png) [png writeToFile:[self thumbnailPathForItem:item] atomically:YES];
        item.thumbnail = result;
        return result;
    } @catch (NSException *exception) {
        KGWLog("thumbnail exception %s: %s", item.name.UTF8String, exception.reason.UTF8String);
        return [UIImage systemImageNamed:@"film"];
    }
}
// AVFoundation's media stack does not follow KAGURA's /var hooks inside the
// guest, so a file that stat() sees can still look unplayable to AVPlayer. Copy
// the selected file into the extension's own temporary directory for previews.
- (NSString *)previewPathForPath:(NSString *)path {
    if (!path.length) return nil;
    NSFileManager *manager = NSFileManager.defaultManager;
    if (![manager fileExistsAtPath:path]) return path;
    NSString *preview = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-wallpaper-preview.mp4"];
    NSDictionary *source = [manager attributesOfItemAtPath:path error:nil];
    NSDictionary *destination = [manager attributesOfItemAtPath:preview error:nil];
    if (source && destination &&
        [source[NSFileSize] isEqual:destination[NSFileSize]] &&
        [source[NSFileModificationDate] compare:destination[NSFileModificationDate]] != NSOrderedDescending)
        return preview;
    [manager removeItemAtPath:preview error:nil];
    NSError *error = nil;
    if ([manager copyItemAtPath:path toPath:preview error:&error]) return preview;
    KGWLog("preview copy failed %s: %s", path.UTF8String, error.localizedDescription.UTF8String);
    return path;
}
- (void)deleteItem:(KGWVideoItem *)item {
    if (!item) return;
    BOOL selected = [self isSelectedPath:item.path];
    NSFileManager *manager = NSFileManager.defaultManager;
    [manager removeItemAtPath:item.path error:nil];
    [manager removeItemAtPath:[self thumbnailPathForItem:item] error:nil];
    if (selected) {
        for (NSNumber *number in @[@(KGWVideoDomainBoth), @(KGWVideoDomainHome), @(KGWVideoDomainLock)])
            [self setPath:nil forDomain:(KGWVideoDomain)number.integerValue];
        [self notifyTweakAndHostWithPath:nil stay:NO];
    }
    [self reloadLibrary];
}
- (void)notifyTweakAndHostWithPath:(NSString *)path stay:(BOOL)stay {
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge CFStringRef)KGWVideoChangedNotification, NULL, NULL, true);
    NSUserDefaults *defaults = KGWDefaults();
    BOOL enabled = [defaults objectForKey:@"isEnabled"] ? [defaults boolForKey:@"isEnabled"] : YES;
    BOOL lpm = [defaults objectForKey:@"disabledOnLPM"] ? [defaults boolForKey:@"disabledOnLPM"] : YES;
    BOOL pause = [defaults objectForKey:@"pauseInApps"] ? [defaults boolForKey:@"pauseInApps"] : YES;
    BOOL mute = [defaults objectForKey:@"homescreen/isMuted"] ? [defaults boolForKey:@"homescreen/isMuted"] : YES;
    double volume = [defaults objectForKey:@"homescreen/videoVolume"] ? [defaults doubleForKey:@"homescreen/videoVolume"] : 0.0;
    NSMutableArray<NSString *> *parameters = [NSMutableArray array];
    if (path.length) {
        NSString *encoded = [path stringByAddingPercentEncodingWithAllowedCharacters:
            NSCharacterSet.URLQueryAllowedCharacterSet];
        if (encoded.length) [parameters addObject:[NSString stringWithFormat:@"source=%@", encoded]];
    }
    [parameters addObject:[NSString stringWithFormat:@"enabled=%d", enabled ? 1 : 0]];
    [parameters addObject:[NSString stringWithFormat:@"lpm=%d", lpm ? 1 : 0]];
    [parameters addObject:[NSString stringWithFormat:@"pause=%d", pause ? 1 : 0]];
    [parameters addObject:[NSString stringWithFormat:@"mute=%d", mute ? 1 : 0]];
    [parameters addObject:[NSString stringWithFormat:@"volume=%.3f", volume]];
    if (stay) [parameters addObject:@"stay=1"];
    NSString *urlString = [@"kagura://settings/wallpaper-refresh?"
        stringByAppendingString:[parameters componentsJoinedByString:@"&"]];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) return;
    KGWLog("open host refresh path=%s enabled=%d lpm=%d pause=%d mute=%d volume=%.2f",
        path.UTF8String ?: "(nil)", enabled, lpm, pause, mute, volume);
    [UIApplication.sharedApplication openURL:url options:@{} completionHandler:nil];
}
@end


#pragma mark - Frame catalogue (XKAPI)

// FrameApp's catalogue is an encrypted + gzipped JSON API. The wire format is
// base64(AES-256-CBC(base64(gzip(JSON)))) with a fixed zero IV and a key derived
// from the published passphrase. Reproduce it natively; no WebP/CoreData stack
// is needed for downloading or selecting a video.
static NSData *KGWXKKey(void) {
    static NSData *key;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *passphrase = "9i98X0OxViK1oJhyHnOAUKRMAdHy8jy2Ik8Xv6xJ5A4oRDLD";
        unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(passphrase, (CC_LONG)strlen(passphrase), digest);
        key = [NSData dataWithBytes:digest length:sizeof(digest)];
    });
    return key;
}

static NSData *KGWGunzip(NSData *data) {
    if (!data.length) return nil;
    z_stream stream = {0};
    if (inflateInit2(&stream, 16 + MAX_WBITS) != Z_OK) return nil;
    stream.next_in = (Bytef *)data.bytes;
    stream.avail_in = (uInt)data.length;
    NSMutableData *output = [NSMutableData data];
    unsigned char buffer[16384];
    int status = Z_OK;
    while (status == Z_OK) {
        stream.next_out = buffer;
        stream.avail_out = sizeof(buffer);
        status = inflate(&stream, Z_NO_FLUSH);
        if (status != Z_OK && status != Z_STREAM_END) break;
        [output appendBytes:buffer length:sizeof(buffer) - stream.avail_out];
        if (status == Z_STREAM_END) break;
        if (stream.avail_in == 0 && stream.avail_out == sizeof(buffer)) break;
    }
    inflateEnd(&stream);
    return status == Z_STREAM_END ? output : nil;
}

static NSData *KGWXKDecryptPayload(NSData *raw, NSError **error) {
    NSData *outer = [[NSData alloc] initWithBase64EncodedData:raw options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!outer.length) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Catalogue" code:1
            userInfo:@{NSLocalizedDescriptionKey: @"Catalogue response was not base64."}];
        return nil;
    }
    NSData *key = KGWXKKey();
    NSData *iv = [NSMutableData dataWithLength:kCCBlockSizeAES128];
    NSMutableData *decrypted = [NSMutableData dataWithLength:outer.length + kCCBlockSizeAES128];
    size_t moved = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
        key.bytes, key.length, iv.bytes, outer.bytes, outer.length,
        decrypted.mutableBytes, decrypted.length, &moved);
    if (status != kCCSuccess) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Catalogue" code:2
            userInfo:@{NSLocalizedDescriptionKey: @"Catalogue AES decryption failed."}];
        return nil;
    }
    decrypted.length = moved;
    NSData *inner = [[NSData alloc] initWithBase64EncodedData:decrypted options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!inner.length) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Catalogue" code:3
            userInfo:@{NSLocalizedDescriptionKey: @"Catalogue payload was not base64."}];
        return nil;
    }
    NSData *json = KGWGunzip(inner);
    if (!json.length) {
        if (error) *error = [NSError errorWithDomain:@"KAGURA.Catalogue" code:4
            userInfo:@{NSLocalizedDescriptionKey: @"Catalogue gzip decompression failed."}];
    }
    return json;
}

static NSString *KGWXKEnglishName(NSString *name) {
    NSDictionary *names = @{@"首页": @"Home", @"最新": @"New", @"推荐": @"Hot",
        @"景观": @"Landscapes", @"动漫": @"Anime", @"游戏": @"Games", @"其它": @"Abstract"};
    return names[name] ?: name;
}

static NSURL *KGWURL(NSString *string) {
    if (![string isKindOfClass:NSString.class] || !string.length) return nil;
    NSURL *url = [NSURL URLWithString:string];
    if (url) return url;
    NSString *encoded = [string stringByAddingPercentEncodingWithAllowedCharacters:
        NSCharacterSet.URLQueryAllowedCharacterSet];
    return encoded.length ? [NSURL URLWithString:encoded] : nil;
}

@interface KGWXKClient : NSObject
+ (void)fetchIndex:(void (^)(NSArray<NSDictionary *> *categories, NSError *error))completion;
+ (void)fetchListingForPath:(NSString *)path completion:(void (^)(NSArray<NSDictionary *> *items, NSError *error))completion;
@end
@implementation KGWXKClient
+ (void)fetchJSONFromURL:(NSURL *)url completion:(void (^)(id json, NSError *error))completion {
    KGWLog("catalogue fetch %s", url.absoluteString.UTF8String);
    NSURLSessionDataTask *task = [NSURLSession.sharedSession dataTaskWithURL:url
        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            if (!data.length) {
                KGWLog("catalogue fetch failed code=%ld domain=%s desc=%s", (long)error.code,
                    error.domain.UTF8String ?: "-", error.localizedDescription.UTF8String ?: "-");
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(nil, error ?: [NSError errorWithDomain:@"KAGURA.Catalogue" code:10
                        userInfo:@{NSLocalizedDescriptionKey: @"The catalogue server returned no data."}]);
                });
                return;
            }
            KGWLog("catalogue fetch bytes=%lu status=%ld", (unsigned long)data.length,
                (long)[(NSHTTPURLResponse *)response statusCode]);
            NSError *decodeError = nil;
            NSData *jsonData = KGWXKDecryptPayload(data, &decodeError);
            id json = jsonData ? [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:&decodeError] : nil;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!json) completion(nil, decodeError ?: [NSError errorWithDomain:@"KAGURA.Catalogue" code:11
                    userInfo:@{NSLocalizedDescriptionKey: @"Could not read the catalogue response."}]);
                else completion(json, nil);
            });
        }];
    [task resume];
}
+ (void)fetchIndex:(void (^)(NSArray<NSDictionary *> *, NSError *))completion {
    NSURL *url = [NSURL URLWithString:@"http://api-20200527.xkspbz.com/admin-n.json"];
    [self fetchJSONFromURL:url completion:^(id json, NSError *error) {
        if (![json isKindOfClass:NSDictionary.class]) { completion(nil, error); return; }
        NSMutableArray *categories = [NSMutableArray array];
        NSSet *filtered = [NSSet setWithArray:@[@"小姐姐", @"再淘一下", @"公告", @"随机"]];
        for (NSDictionary *entry in json[@"item"]) {
            if (![entry isKindOfClass:NSDictionary.class]) continue;
            NSString *name = entry[@"name"], *path = entry[@"path"];
            if (![name isKindOfClass:NSString.class] || ![path isKindOfClass:NSString.class]) continue;
            if ([filtered containsObject:name]) continue;
            [categories addObject:@{@"name": KGWXKEnglishName(name), @"path": path}];
        }
        completion(categories, nil);
    }];
}
+ (void)fetchListingForPath:(NSString *)path completion:(void (^)(NSArray<NSDictionary *> *, NSError *))completion {
    NSURL *url = KGWURL(path);
    if (!url) {
        completion(@[], [NSError errorWithDomain:@"KAGURA.Catalogue" code:12
            userInfo:@{NSLocalizedDescriptionKey: @"The category URL is invalid."}]);
        return;
    }
    [self fetchJSONFromURL:url completion:^(id json, NSError *error) {
        if (![json isKindOfClass:NSDictionary.class]) { completion(nil, error); return; }
        NSMutableArray *items = [NSMutableArray array];
        for (NSDictionary *entry in json[@"wdata"]) {
            if (![entry isKindOfClass:NSDictionary.class]) continue;
            NSString *name = entry[@"name"], *vpath = entry[@"vpath"], *ipath = entry[@"ipath"], *size = entry[@"size"];
            if (![name isKindOfClass:NSString.class] || ![vpath isKindOfClass:NSString.class]) continue;
            // FrameApp hides entries without a name and one stale sentinel.
            if (!name.length || [size isEqualToString:@"32.78MB"]) continue;
            NSString *sizeString = size.length ? [size componentsSeparatedByString:@"\n"].lastObject : @"";
            [items addObject:@{@"name": name, @"vpath": vpath,
                @"ipath": [ipath isKindOfClass:NSString.class] ? ipath : @"",
                @"size": sizeString ?: @""}];
        }
        completion(items, nil);
    }];
}
@end

#pragma mark - Download manager

static NSString *KGWDownloadName(NSString *name) {
    NSString *safe = name ?: @"video";
    safe = [safe stringByReplacingOccurrencesOfString:@"/" withString:@"-"];
    safe = [safe stringByReplacingOccurrencesOfString:@":" withString:@"-"];
    safe = [safe stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return safe.length ? safe : @"video";
}

@interface KGWDownloadManager : NSObject <NSURLSessionDownloadDelegate>
+ (instancetype)shared;
- (NSString *)localPathForName:(NSString *)name;
- (BOOL)isDownloadingName:(NSString *)name;
- (void)downloadURL:(NSURL *)url name:(NSString *)name
           progress:(void (^)(double progress))progress
         completion:(void (^)(NSString *path, NSError *error))completion;
@end
@implementation KGWDownloadManager {
    NSURLSession *_session;
    NSMutableDictionary<NSNumber *, void (^)(double)> *_progressBlocks;
    NSMutableDictionary<NSNumber *, void (^)(NSString *, NSError *)> *_completionBlocks;
    NSMutableDictionary<NSNumber *, NSString *> *_destinations;
    NSMutableSet<NSString *> *_activeNames;
}
+ (instancetype)shared {
    static KGWDownloadManager *manager;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ manager = [KGWDownloadManager new]; });
    return manager;
}
- (instancetype)init {
    self = [super init];
    if (!self) return nil;
    _progressBlocks = [NSMutableDictionary dictionary];
    _completionBlocks = [NSMutableDictionary dictionary];
    _destinations = [NSMutableDictionary dictionary];
    _activeNames = [NSMutableSet set];
    _session = [NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.defaultSessionConfiguration
        delegate:self delegateQueue:NSOperationQueue.mainQueue];
    return self;
}
- (NSString *)localPathForName:(NSString *)name {
    NSString *file = [KGWDownloadName(name) stringByAppendingPathExtension:@"mp4"];
    return [[KGWStore shared].videosDirectory stringByAppendingPathComponent:file];
}
- (BOOL)isDownloadingName:(NSString *)name {
    return [_activeNames containsObject:KGWDownloadName(name)];
}
- (void)downloadURL:(NSURL *)url name:(NSString *)name
           progress:(void (^)(double))progress
         completion:(void (^)(NSString *, NSError *))completion {
    if (!url) {
        if (completion) completion(nil, [NSError errorWithDomain:@"KAGURA.Catalogue" code:20
            userInfo:@{NSLocalizedDescriptionKey: @"The video URL is invalid."}]);
        return;
    }
    NSString *safeName = KGWDownloadName(name);
    NSString *destination = [self localPathForName:safeName];
    if ([NSFileManager.defaultManager fileExistsAtPath:destination]) {
        if (completion) completion(destination, nil);
        return;
    }
    if ([_activeNames containsObject:safeName]) return;
    [_activeNames addObject:safeName];
    [[KGWStore shared] ensureDirectories];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    [request setValue:@"okhttp/3.10.0" forHTTPHeaderField:@"User-Agent"];
    NSURLSessionDownloadTask *task = [_session downloadTaskWithRequest:request];
    NSNumber *identifier = @(task.taskIdentifier);
    _destinations[identifier] = destination;
    if (progress) _progressBlocks[identifier] = [progress copy];
    if (completion) _completionBlocks[identifier] = [completion copy];
    [task resume];
    KGWLog("download start %s -> %s", url.absoluteString.UTF8String, destination.UTF8String);
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    void (^block)(double) = _progressBlocks[@(downloadTask.taskIdentifier)];
    if (!block) return;
    double progress = totalBytesExpectedToWrite > 0 ? (double)totalBytesWritten / (double)totalBytesExpectedToWrite : 0;
    block(progress);
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    NSNumber *identifier = @(downloadTask.taskIdentifier);
    NSString *destination = _destinations[identifier];
    NSError *error = nil;
    if (destination.length) {
        [NSFileManager.defaultManager removeItemAtPath:destination error:nil];
        if (![NSFileManager.defaultManager moveItemAtURL:location toURL:[NSURL fileURLWithPath:destination] error:&error])
            destination = nil;
    }
    void (^completion)(NSString *, NSError *) = _completionBlocks[identifier];
    if (completion) completion(destination, error);
    [self finishTask:identifier name:destination.lastPathComponent.stringByDeletingPathExtension];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    NSNumber *identifier = @(task.taskIdentifier);
    if (!_completionBlocks[identifier]) return;
    if (error) {
        void (^completion)(NSString *, NSError *) = _completionBlocks[identifier];
        if (completion) completion(nil, error);
        [self finishTask:identifier name:nil];
    }
}
- (void)finishTask:(NSNumber *)identifier name:(NSString *)name {
    if (name.length) [_activeNames removeObject:name];
    [_progressBlocks removeObjectForKey:identifier];
    [_completionBlocks removeObjectForKey:identifier];
    [_destinations removeObjectForKey:identifier];
    [[KGWStore shared] reloadLibrary];
    [[NSNotificationCenter defaultCenter] postNotificationName:@"KGWDownloadsChangedNotification" object:nil];
}
@end

#pragma mark - Catalogue image cache

@interface KGWImageCache : NSObject
+ (instancetype)shared;
- (UIImage *)cachedImageForURL:(NSString *)url;
- (void)imageForURL:(NSString *)url completion:(void (^)(UIImage *image))completion;
@end
@implementation KGWImageCache {
    NSCache<NSString *, UIImage *> *_cache;
    NSMutableSet<NSString *> *_loading;
}
+ (instancetype)shared {
    static KGWImageCache *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [KGWImageCache new]; });
    return cache;
}
- (instancetype)init {
    self = [super init];
    if (!self) return nil;
    _cache = [NSCache new];
    _cache.countLimit = 120;
    _loading = [NSMutableSet set];
    return self;
}
- (UIImage *)cachedImageForURL:(NSString *)url { return url.length ? [_cache objectForKey:url] : nil; }
- (void)imageForURL:(NSString *)url completion:(void (^)(UIImage *))completion {
    if (!url.length) { completion(nil); return; }
    UIImage *cached = [_cache objectForKey:url];
    if (cached) { completion(cached); return; }
    if ([_loading containsObject:url]) return;
    [_loading addObject:url];
    NSURL *imageURL = KGWURL(url);
    if (!imageURL) { [_loading removeObject:url]; completion(nil); return; }
    KGWLog("image fetch %s", imageURL.absoluteString.UTF8String);
    [[NSURLSession.sharedSession dataTaskWithURL:imageURL completionHandler:^(NSData *data, __unused NSURLResponse *response, NSError *error) {
        UIImage *image = data.length ? [UIImage imageWithData:data] : nil;
        if (!image) KGWLog("image failed code=%ld desc=%s", (long)error.code,
            error.localizedDescription.UTF8String ?: "-");
        dispatch_async(dispatch_get_main_queue(), ^{
            [self->_loading removeObject:url];
            if (image) [self->_cache setObject:image forKey:url];
            completion(image);
        });
    }] resume];
}
@end

#pragma mark - Player view

@interface KGWPlayerView : UIView
@property(nonatomic, strong) AVPlayer *player;
@property(nonatomic, strong) id endObserver;
- (void)setVideoPath:(NSString *)path;
- (void)setVideoURL:(NSURL *)url;
- (void)stop;
@end
@implementation KGWPlayerView
+ (Class)layerClass { return AVPlayerLayer.class; }
- (void)setVideoPath:(NSString *)path {
    if (!path.length) { [self stop]; return; }
    [self setVideoURL:[NSURL fileURLWithPath:path]];
}
- (void)setVideoURL:(NSURL *)url {
    [self stop];
    if (!url) {
        ((AVPlayerLayer *)self.layer).player = nil;
        return;
    }
    AVPlayerItem *item = [AVPlayerItem playerItemWithURL:url];
    self.player = [AVPlayer playerWithPlayerItem:item];
    self.player.muted = YES;
    self.player.actionAtItemEnd = AVPlayerActionAtItemEndNone;
    AVPlayerLayer *layer = (AVPlayerLayer *)self.layer;
    layer.player = self.player;
    layer.videoGravity = AVLayerVideoGravityResizeAspectFill;
    __weak typeof(self) weakSelf = self;
    self.endObserver = [NSNotificationCenter.defaultCenter
        addObserverForName:AVPlayerItemDidPlayToEndTimeNotification object:item queue:NSOperationQueue.mainQueue
        usingBlock:^(__unused NSNotification *note) {
            [weakSelf.player seekToTime:kCMTimeZero];
            [weakSelf.player play];
        }];
    [self.player play];
}
- (void)stop {
    [self.player pause];
    if (self.endObserver) {
        [NSNotificationCenter.defaultCenter removeObserver:self.endObserver];
        self.endObserver = nil;
    }
    self.player = nil;
    ((AVPlayerLayer *)self.layer).player = nil;
}
- (void)dealloc { [self stop]; }
@end

#pragma mark - Helpers

static UIButton *KGWButton(NSString *title, UIColor *color, id target, SEL action) {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *configuration = [UIButtonConfiguration filledButtonConfiguration];
    configuration.title = title;
    configuration.baseBackgroundColor = color;
    configuration.baseForegroundColor = UIColor.whiteColor;
    configuration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    configuration.contentInsets = NSDirectionalEdgeInsetsMake(14, 20, 14, 20);
    button.configuration = configuration;
    button.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleHeadline];
    [button addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

static UILabel *KGWLabel(NSString *text, UIFont *font, UIColor *color) {
    UILabel *label = [UILabel new];
    label.text = text;
    label.font = font;
    label.textColor = color;
    label.numberOfLines = 0;
    return label;
}

static UIView *KGWCard(NSString *title, NSArray<UIView *> *rows) {
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:rows];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    UIView *card = [UIView new];
    card.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    card.layer.cornerRadius = 18;
    card.layer.cornerCurve = kCACornerCurveContinuous;
    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
    ]];
    if (!title.length) return card;
    UIStackView *outer = [[UIStackView alloc] initWithArrangedSubviews:@[
        KGWLabel(title.uppercaseString, [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1],
            UIColor.secondaryLabelColor), card]];
    outer.axis = UILayoutConstraintAxisVertical;
    outer.spacing = 7;
    return outer;
}

#pragma mark - Frame controller

@interface KGWFrameController : UIViewController <PHPickerViewControllerDelegate>
@property(nonatomic, strong) KGWPlayerView *preview;
@property(nonatomic, strong) UILabel *statusLabel;
@property(nonatomic, strong) UISegmentedControl *domainControl;
@property(nonatomic, strong) UIButton *unsetButton;
@end

@implementation KGWFrameController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Wallpaper";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    UIScrollView *scroll = [UIScrollView new];
    scroll.alwaysBounceVertical = YES;
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 16;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];

    self.domainControl = [[UISegmentedControl alloc] initWithItems:@[@"Both", @"Home", @"Lock"]];
    NSInteger last = [NSUserDefaults.standardUserDefaults integerForKey:KGWLastDomainKey];
    self.domainControl.selectedSegmentIndex = (last >= 0 && last <= 2) ? last : KGWVideoDomainHome;
    [self.domainControl addTarget:self action:@selector(domainChanged) forControlEvents:UIControlEventValueChanged];

    self.preview = [KGWPlayerView new];
    self.preview.backgroundColor = UIColor.blackColor;
    self.preview.layer.cornerRadius = 22;
    self.preview.layer.cornerCurve = kCACornerCurveContinuous;
    self.preview.clipsToBounds = YES;
    [self.preview.heightAnchor constraintEqualToAnchor:self.preview.widthAnchor multiplier:1.25].active = YES;

    self.statusLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline],
        UIColor.secondaryLabelColor);

    UIButton *choose = KGWButton(@"Choose Video", UIColor.systemBlueColor, self, @selector(chooseVideo));
    self.unsetButton = KGWButton(@"Remove Wallpaper", UIColor.systemGrayColor, self, @selector(unsetVideo));

    [stack addArrangedSubview:self.domainControl];
    [stack addArrangedSubview:self.preview];
    [stack addArrangedSubview:self.statusLabel];
    [stack addArrangedSubview:choose];
    [stack addArrangedSubview:self.unsetButton];
    [stack addArrangedSubview:KGWLabel(
        @"Videos are stored in Documents/com.zx02/frame/videos and selected in the Frame-compatible preferences. "
        @"The built-in player applies the Home Screen choice immediately.",
        [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote], UIColor.secondaryLabelColor)];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-40],
    ]];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refresh];
}
- (KGWVideoDomain)domain {
    return (KGWVideoDomain)MAX(0, MIN(2, self.domainControl.selectedSegmentIndex));
}
- (void)domainChanged {
    [NSUserDefaults.standardUserDefaults setInteger:self.domain forKey:KGWLastDomainKey];
    [self refresh];
}
- (void)refresh {
    KGWVideoDomain domain = self.domain;
    NSString *path = [[KGWStore shared] pathForDomain:domain];
    self.preview.hidden = path.length == 0;
    [self.preview setVideoPath:[[KGWStore shared] previewPathForPath:path]];
    self.unsetButton.enabled = path.length > 0;
    self.unsetButton.alpha = path.length > 0 ? 1.0 : 0.45;
    NSString *label = @[@"Both screens", @"Home Screen", @"Lock Screen"][domain];
    self.statusLabel.text = path.length
        ? [NSString stringWithFormat:@"%@  ·  %@", label, path.lastPathComponent]
        : [NSString stringWithFormat:@"%@  ·  No video selected", label];
}
- (void)chooseVideo {
    PHPickerConfiguration *configuration = [[PHPickerConfiguration alloc] init];
    configuration.filter = [PHPickerFilter videosFilter];
    configuration.selectionLimit = 1;
    PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:configuration];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *result = results.firstObject;
    if (!result) return;
    NSItemProvider *provider = result.itemProvider;
    NSString *type = UTTypeMovie.identifier;
    if (![provider hasItemConformingToTypeIdentifier:type]) {
        [self alert:@"The selected item is not a video."];
        return;
    }
    KGWVideoDomain domain = self.domain;
    [provider loadFileRepresentationForTypeIdentifier:type completionHandler:^(NSURL *url, NSError *error) {
        NSError *importError = nil;
        KGWVideoItem *item = url ? [[KGWStore shared] importVideoAtURL:url error:&importError] : nil;
        if (!item) {
            NSString *reason = importError.localizedDescription ?: error.localizedDescription ?: @"Could not import the video.";
            dispatch_async(dispatch_get_main_queue(), ^{ [self alert:reason]; });
            return;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [[KGWStore shared] setPath:item.path forDomain:domain];
            [[KGWStore shared] notifyTweakAndHostWithPath:item.path stay:NO];
            [self refresh];
        });
    }];
}
- (void)unsetVideo {
    KGWVideoDomain domain = self.domain;
    [[KGWStore shared] setPath:nil forDomain:domain];
    [[KGWStore shared] notifyTweakAndHostWithPath:nil stay:NO];
    [self refresh];
}
- (void)alert:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Wallpaper"
        message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}
@end

#pragma mark - Library

@interface KGWVideoCell : UICollectionViewCell
@property(nonatomic, strong) UIImageView *thumbnail;
@property(nonatomic, strong) UILabel *nameLabel;
@property(nonatomic, strong) UILabel *sizeLabel;
@end
@implementation KGWVideoCell
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (!self) return nil;
    self.contentView.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    self.contentView.layer.cornerRadius = 16;
    self.contentView.layer.cornerCurve = kCACornerCurveContinuous;
    self.contentView.clipsToBounds = YES;
    _thumbnail = [UIImageView new];
    _thumbnail.contentMode = UIViewContentModeScaleAspectFill;
    _thumbnail.clipsToBounds = YES;
    _thumbnail.backgroundColor = UIColor.tertiarySystemFillColor;
    _thumbnail.translatesAutoresizingMaskIntoConstraints = NO;
    _nameLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote],
        UIColor.labelColor);
    _nameLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    _sizeLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleCaption2],
        UIColor.secondaryLabelColor);
    UIStackView *labels = [[UIStackView alloc] initWithArrangedSubviews:@[_nameLabel, _sizeLabel]];
    labels.axis = UILayoutConstraintAxisVertical;
    labels.spacing = 1;
    labels.translatesAutoresizingMaskIntoConstraints = NO;
    [self.contentView addSubview:_thumbnail];
    [self.contentView addSubview:labels];
    [NSLayoutConstraint activateConstraints:@[
        [_thumbnail.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor],
        [_thumbnail.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor],
        [_thumbnail.topAnchor constraintEqualToAnchor:self.contentView.topAnchor],
        [_thumbnail.heightAnchor constraintEqualToAnchor:self.contentView.heightAnchor multiplier:0.72],
        [labels.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:10],
        [labels.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-10],
        [labels.topAnchor constraintEqualToAnchor:_thumbnail.bottomAnchor constant:7],
    ]];
    return self;
}
@end

@interface KGWPreviewController : UIViewController
@property(nonatomic, copy) NSString *videoPath;
@property(nonatomic, strong) NSURL *videoURL;
@property(nonatomic, strong) KGWPlayerView *playerView;
@end

@interface KGWLibraryController : UICollectionViewController <PHPickerViewControllerDelegate>
@end
@implementation KGWLibraryController
- (instancetype)init {
    UICollectionViewFlowLayout *layout = [UICollectionViewFlowLayout new];
    layout.minimumInteritemSpacing = 12;
    layout.minimumLineSpacing = 12;
    layout.sectionInset = UIEdgeInsetsMake(16, 16, 24, 16);
    return [super initWithCollectionViewLayout:layout];
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Library";
    self.collectionView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    [self.collectionView registerClass:KGWVideoCell.class forCellWithReuseIdentifier:@"cell"];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemAdd target:self action:@selector(addVideo)];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reload];
}
- (void)viewWillLayoutSubviews {
    [super viewWillLayoutSubviews];
    UICollectionViewFlowLayout *layout = (UICollectionViewFlowLayout *)self.collectionViewLayout;
    CGFloat width = (self.collectionView.bounds.size.width - 44) / 2.0;
    layout.itemSize = CGSizeMake(floor(width), floor(width * 1.18));
}
- (void)reload {
    [[KGWStore shared] reloadLibrary];
    [self.collectionView reloadData];
    NSInteger count = KGWStore.shared.videos.count;
    if (!count) {
        UILabel *empty = KGWLabel(@"No videos yet.\nTap + to add one from Photos.",
            [UIFont preferredFontForTextStyle:UIFontTextStyleBody], UIColor.secondaryLabelColor);
        empty.textAlignment = NSTextAlignmentCenter;
        self.collectionView.backgroundView = empty;
    } else {
        self.collectionView.backgroundView = nil;
    }
}
- (NSInteger)collectionView:(UICollectionView *)collectionView numberOfItemsInSection:(NSInteger)section {
    return KGWStore.shared.videos.count;
}
- (UICollectionViewCell *)collectionView:(UICollectionView *)collectionView cellForItemAtIndexPath:(NSIndexPath *)indexPath {
    KGWVideoCell *cell = [collectionView dequeueReusableCellWithReuseIdentifier:@"cell" forIndexPath:indexPath];
    KGWVideoItem *item = KGWStore.shared.videos[indexPath.item];
    cell.nameLabel.text = item.name;
    cell.sizeLabel.text = [NSByteCountFormatter stringFromByteCount:(long long)item.size
        countStyle:NSByteCountFormatterCountStyleFile];
    UIImage *cached = [[KGWStore shared] cachedThumbnailForItem:item];
    cell.thumbnail.image = cached ?: [UIImage systemImageNamed:@"film"];
    if (!cached) {
        NSString *path = item.path;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            UIImage *image = [[KGWStore shared] thumbnailForItem:item];
            dispatch_async(dispatch_get_main_queue(), ^{
                NSIndexPath *current = [collectionView indexPathForCell:cell];
                if (current && [KGWStore.shared.videos[current.item].path isEqualToString:path])
                    cell.thumbnail.image = image;
            });
        });
    }
    return cell;
}
- (void)collectionView:(UICollectionView *)collectionView didSelectItemAtIndexPath:(NSIndexPath *)indexPath {
    [collectionView deselectItemAtIndexPath:indexPath animated:YES];
    KGWVideoItem *item = KGWStore.shared.videos[indexPath.item];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:item.name
        message:nil preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Home Screen" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self apply:item domain:KGWVideoDomainHome]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Lock Screen" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self apply:item domain:KGWVideoDomainLock]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Both" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self apply:item domain:KGWVideoDomainBoth]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Preview" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self preview:item]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive
        handler:^(__unused UIAlertAction *action) {
            [[KGWStore shared] deleteItem:item];
            [self reload];
        }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = collectionView;
    sheet.popoverPresentationController.sourceRect = [collectionView layoutAttributesForItemAtIndexPath:indexPath].frame;
    [self presentViewController:sheet animated:YES completion:nil];
}
- (void)apply:(KGWVideoItem *)item domain:(KGWVideoDomain)domain {
    [[KGWStore shared] setPath:item.path forDomain:domain];
    [[KGWStore shared] notifyTweakAndHostWithPath:item.path stay:NO];
    [self reload];
}
- (void)preview:(KGWVideoItem *)item {
    KGWPreviewController *preview = [KGWPreviewController new];
    preview.videoPath = item.path;
    preview.title = item.name;
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:preview];
    navigation.modalPresentationStyle = UIModalPresentationFullScreen;
    [self presentViewController:navigation animated:YES completion:nil];
}
- (void)addVideo {
    PHPickerConfiguration *configuration = [[PHPickerConfiguration alloc] init];
    configuration.filter = [PHPickerFilter videosFilter];
    configuration.selectionLimit = 1;
    PHPickerViewController *picker = [[PHPickerViewController alloc] initWithConfiguration:configuration];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *result = results.firstObject;
    if (!result) return;
    NSItemProvider *provider = result.itemProvider;
    NSString *type = UTTypeMovie.identifier;
    if (![provider hasItemConformingToTypeIdentifier:type]) return;
    [provider loadFileRepresentationForTypeIdentifier:type completionHandler:^(NSURL *url, NSError *error) {
        NSError *importError = nil;
        KGWVideoItem *item = url ? [[KGWStore shared] importVideoAtURL:url error:&importError] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!item) {
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Library"
                    message:importError.localizedDescription ?: error.localizedDescription ?: @"Could not import the video."
                    preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
                return;
            }
            [self reload];
        });
    }];
}
@end

#pragma mark - Preview

@implementation KGWPreviewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.playerView = [KGWPlayerView new];
    self.playerView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.playerView];
    [NSLayoutConstraint activateConstraints:@[
        [self.playerView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.playerView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.playerView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.playerView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self action:@selector(close)];
    if (self.videoURL) [self.playerView setVideoURL:self.videoURL];
    else [self.playerView setVideoPath:[[KGWStore shared] previewPathForPath:self.videoPath]];
}
- (void)close { [self dismissViewControllerAnimated:YES completion:nil]; }
- (void)viewWillDisappear:(BOOL)animated { [super viewWillDisappear:animated]; [self.playerView stop]; }
@end


#pragma mark - Catalogue UI

static UIImage *KGWPlaceholderImage(NSString *name) {
    CGSize size = CGSizeMake(360, 480);
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:size];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        CGContextRef cg = context.CGContext;
        CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
        CGFloat colors[8] = {0.16, 0.18, 0.35, 1.0, 0.0, 0.55, 0.58, 1.0};
        CGGradientRef gradient = CGGradientCreateWithColorComponents(space, colors, NULL, 2);
        CGContextDrawLinearGradient(cg, gradient, CGPointZero, CGPointMake(size.width, size.height), 0);
        CGGradientRelease(gradient);
        CGColorSpaceRelease(space);
        NSString *initial = name.length ? [name substringToIndex:1] : @"▶";
        NSDictionary *attributes = @{NSFontAttributeName: [UIFont systemFontOfSize:120 weight:UIFontWeightBold],
            NSForegroundColorAttributeName: [UIColor colorWithWhite:1 alpha:0.85]};
        CGSize textSize = [initial sizeWithAttributes:attributes];
        [initial drawAtPoint:CGPointMake((size.width - textSize.width) / 2, (size.height - textSize.height) / 2)
            withAttributes:attributes];
    }];
}

@interface KGWCatalogCell : UICollectionViewCell
@property(nonatomic, strong) UIImageView *imageView;
@property(nonatomic, strong) UILabel *nameLabel;
@property(nonatomic, strong) UILabel *sizeLabel;
@property(nonatomic, strong) UIButton *downloadButton;
@property(nonatomic, strong) UIProgressView *progressView;
@property(nonatomic, strong) UIActivityIndicatorView *spinner;
@property(nonatomic, copy) void (^downloadHandler)(void);
- (void)setDownloaded:(BOOL)downloaded;
- (void)setDownloading:(BOOL)downloading progress:(double)progress;
@end
@implementation KGWCatalogCell
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (!self) return nil;
    self.contentView.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    self.contentView.layer.cornerRadius = 16;
    self.contentView.layer.cornerCurve = kCACornerCurveContinuous;
    self.contentView.clipsToBounds = YES;
    _imageView = [UIImageView new];
    _imageView.contentMode = UIViewContentModeScaleAspectFill;
    _imageView.clipsToBounds = YES;
    _imageView.backgroundColor = UIColor.tertiarySystemFillColor;
    _imageView.translatesAutoresizingMaskIntoConstraints = NO;
    _nameLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote], UIColor.labelColor);
    _nameLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    _sizeLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleCaption2], UIColor.secondaryLabelColor);
    _downloadButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _downloadButton.translatesAutoresizingMaskIntoConstraints = NO;
    _downloadButton.tintColor = UIColor.whiteColor;
    [_downloadButton addTarget:self action:@selector(downloadTapped) forControlEvents:UIControlEventTouchUpInside];
    _progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleBar];
    _progressView.translatesAutoresizingMaskIntoConstraints = NO;
    _progressView.hidden = YES;
    _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _spinner.translatesAutoresizingMaskIntoConstraints = NO;
    _spinner.hidesWhenStopped = YES;
    _spinner.color = UIColor.whiteColor;
    UIStackView *labels = [[UIStackView alloc] initWithArrangedSubviews:@[_nameLabel, _sizeLabel]];
    labels.axis = UILayoutConstraintAxisVertical;
    labels.spacing = 1;
    labels.translatesAutoresizingMaskIntoConstraints = NO;
    [self.contentView addSubview:_imageView];
    [self.contentView addSubview:labels];
    [self.contentView addSubview:_downloadButton];
    [self.contentView addSubview:_progressView];
    [self.contentView addSubview:_spinner];
    [NSLayoutConstraint activateConstraints:@[
        [_imageView.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor],
        [_imageView.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor],
        [_imageView.topAnchor constraintEqualToAnchor:self.contentView.topAnchor],
        [_imageView.heightAnchor constraintEqualToAnchor:self.contentView.heightAnchor multiplier:0.70],
        [labels.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:10],
        [labels.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-10],
        [labels.topAnchor constraintEqualToAnchor:_imageView.bottomAnchor constant:7],
        [_downloadButton.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-8],
        [_downloadButton.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:8],
        [_downloadButton.widthAnchor constraintEqualToConstant:36],
        [_downloadButton.heightAnchor constraintEqualToConstant:36],
        [_progressView.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor],
        [_progressView.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor],
        [_progressView.bottomAnchor constraintEqualToAnchor:_imageView.bottomAnchor],
        [_spinner.centerXAnchor constraintEqualToAnchor:_imageView.centerXAnchor],
        [_spinner.centerYAnchor constraintEqualToAnchor:_imageView.centerYAnchor],
    ]];
    [self setDownloaded:NO];
    return self;
}
- (void)downloadTapped { if (self.downloadHandler) self.downloadHandler(); }
- (void)setDownloaded:(BOOL)downloaded {
    [self.spinner stopAnimating];
    self.progressView.hidden = YES;
    NSString *symbol = downloaded ? @"checkmark.circle.fill" : @"arrow.down.circle.fill";
    [self.downloadButton setImage:[UIImage systemImageNamed:symbol] forState:UIControlStateNormal];
    self.downloadButton.tintColor = downloaded ? UIColor.systemGreenColor : UIColor.whiteColor;
}
- (void)setDownloading:(BOOL)downloading progress:(double)progress {
    if (!downloading) { [self setDownloaded:NO]; return; }
    [self.spinner startAnimating];
    self.progressView.hidden = NO;
    self.progressView.progress = progress;
    [self.downloadButton setImage:[UIImage systemImageNamed:@"arrow.down.circle"] forState:UIControlStateNormal];
}
@end

@interface KGWCatalogueController : UIViewController <UICollectionViewDataSource, UICollectionViewDelegateFlowLayout>
@property(nonatomic, strong) UIScrollView *categoryScroll;
@property(nonatomic, strong) UIStackView *categoryStack;
@property(nonatomic, strong) UICollectionView *collectionView;
@property(nonatomic, strong) UIActivityIndicatorView *spinner;
@property(nonatomic, strong) UILabel *statusLabel;
@property(nonatomic, copy) NSArray<NSDictionary *> *categories;
@property(nonatomic, copy) NSArray<NSDictionary *> *items;
@property(nonatomic, assign) NSInteger selectedCategory;
@end
@implementation KGWCatalogueController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Catalogue";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.categoryScroll = [UIScrollView new];
    self.categoryScroll.showsHorizontalScrollIndicator = NO;
    self.categoryScroll.translatesAutoresizingMaskIntoConstraints = NO;
    self.categoryStack = [UIStackView new];
    self.categoryStack.axis = UILayoutConstraintAxisHorizontal;
    self.categoryStack.spacing = 8;
    self.categoryStack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.categoryScroll addSubview:self.categoryStack];
    [self.view addSubview:self.categoryScroll];
    UICollectionViewFlowLayout *layout = [UICollectionViewFlowLayout new];
    layout.minimumInteritemSpacing = 12;
    layout.minimumLineSpacing = 12;
    layout.sectionInset = UIEdgeInsetsMake(8, 16, 24, 16);
    self.collectionView = [[UICollectionView alloc] initWithFrame:CGRectZero collectionViewLayout:layout];
    self.collectionView.backgroundColor = UIColor.clearColor;
    self.collectionView.dataSource = self;
    self.collectionView.delegate = self;
    self.collectionView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.collectionView registerClass:KGWCatalogCell.class forCellWithReuseIdentifier:@"catalog"];
    [self.view addSubview:self.collectionView];
    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
    self.spinner.hidesWhenStopped = YES;
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.spinner];
    self.statusLabel = KGWLabel(@"", [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote], UIColor.secondaryLabelColor);
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.statusLabel];
    [NSLayoutConstraint activateConstraints:@[
        [self.categoryScroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [self.categoryScroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
        [self.categoryScroll.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:8],
        [self.categoryScroll.heightAnchor constraintEqualToConstant:40],
        [self.categoryStack.leadingAnchor constraintEqualToAnchor:self.categoryScroll.contentLayoutGuide.leadingAnchor],
        [self.categoryStack.trailingAnchor constraintEqualToAnchor:self.categoryScroll.contentLayoutGuide.trailingAnchor],
        [self.categoryStack.topAnchor constraintEqualToAnchor:self.categoryScroll.contentLayoutGuide.topAnchor],
        [self.categoryStack.bottomAnchor constraintEqualToAnchor:self.categoryScroll.contentLayoutGuide.bottomAnchor],
        [self.categoryStack.heightAnchor constraintEqualToAnchor:self.categoryScroll.frameLayoutGuide.heightAnchor],
        [self.collectionView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.collectionView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.collectionView.topAnchor constraintEqualToAnchor:self.categoryScroll.bottomAnchor constant:8],
        [self.collectionView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [self.spinner.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [self.spinner.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [self.statusLabel.topAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:36],
    ]];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(downloadsChanged)
        name:@"KGWDownloadsChangedNotification" object:nil];
    [self loadIndex];
}
- (void)dealloc { [[NSNotificationCenter defaultCenter] removeObserver:self]; }
- (void)viewWillLayoutSubviews {
    [super viewWillLayoutSubviews];
    UICollectionViewFlowLayout *layout = (UICollectionViewFlowLayout *)self.collectionView.collectionViewLayout;
    CGFloat width = (self.collectionView.bounds.size.width - 44) / 2.0;
    layout.itemSize = CGSizeMake(floor(width), floor(width * 1.22));
}
- (void)loadIndex {
    [self.spinner startAnimating];
    self.statusLabel.text = @"Loading catalogue…";
    __weak typeof(self) weakSelf = self;
    [KGWXKClient fetchIndex:^(NSArray<NSDictionary *> *categories, NSError *error) {
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self.spinner stopAnimating];
        if (!categories.count) {
            self.statusLabel.text = error.localizedDescription ?: @"Could not load the catalogue.";
            return;
        }
        self.categories = categories;
        [self buildCategoryChips];
        [self selectCategory:0];
    }];
}
- (void)buildCategoryChips {
    for (UIView *view in self.categoryStack.arrangedSubviews) {
        [self.categoryStack removeArrangedSubview:view];
        [view removeFromSuperview];
    }
    for (NSUInteger index = 0; index < self.categories.count; index++) {
        UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
        [button setTitle:self.categories[index][@"name"] forState:UIControlStateNormal];
        button.titleLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
        button.tag = index;
        button.contentEdgeInsets = UIEdgeInsetsMake(8, 14, 8, 14);
        button.layer.cornerRadius = 9;
        button.layer.cornerCurve = kCACornerCurveContinuous;
        [button addTarget:self action:@selector(categoryTapped:) forControlEvents:UIControlEventTouchUpInside];
        [self.categoryStack addArrangedSubview:button];
    }
    [self updateCategoryChips];
}
- (void)updateCategoryChips {
    for (UIButton *button in self.categoryStack.arrangedSubviews) {
        BOOL selected = button.tag == self.selectedCategory;
        button.backgroundColor = selected ? UIColor.secondarySystemFillColor : UIColor.clearColor;
        [button setTitleColor:selected ? UIColor.labelColor : UIColor.secondaryLabelColor forState:UIControlStateNormal];
    }
}
- (void)categoryTapped:(UIButton *)sender { [self selectCategory:sender.tag]; }
- (void)selectCategory:(NSInteger)index {
    if (index < 0 || index >= (NSInteger)self.categories.count) return;
    self.selectedCategory = index;
    [self updateCategoryChips];
    [self loadListing];
}
- (void)loadListing {
    if (self.categories.count <= (NSUInteger)self.selectedCategory) return;
    NSDictionary *category = self.categories[self.selectedCategory];
    [self.spinner startAnimating];
    self.statusLabel.text = @"Loading videos…";
    self.items = @[];
    [self.collectionView reloadData];
    __weak typeof(self) weakSelf = self;
    [KGWXKClient fetchListingForPath:category[@"path"] completion:^(NSArray<NSDictionary *> *items, NSError *error) {
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        [self.spinner stopAnimating];
        if (!items) {
            self.statusLabel.text = error.localizedDescription ?: @"Could not load this category.";
            return;
        }
        self.items = items;
        self.statusLabel.text = [NSString stringWithFormat:@"%lu videos · %@", (unsigned long)items.count, category[@"name"]];
        [self.collectionView reloadData];
        self.collectionView.backgroundView = items.count ? nil : KGWLabel(@"No videos in this category.",
            [UIFont preferredFontForTextStyle:UIFontTextStyleBody], UIColor.secondaryLabelColor);
    }];
}
- (void)downloadsChanged {
    [self.collectionView reloadData];
}
- (NSInteger)collectionView:(UICollectionView *)collectionView numberOfItemsInSection:(NSInteger)section {
    return self.items.count;
}
- (UICollectionViewCell *)collectionView:(UICollectionView *)collectionView cellForItemAtIndexPath:(NSIndexPath *)indexPath {
    KGWCatalogCell *cell = [collectionView dequeueReusableCellWithReuseIdentifier:@"catalog" forIndexPath:indexPath];
    NSDictionary *item = self.items[indexPath.item];
    NSString *name = item[@"name"];
    cell.nameLabel.text = name;
    cell.sizeLabel.text = item[@"size"];
    NSString *local = [[KGWDownloadManager shared] localPathForName:name];
    BOOL downloaded = [NSFileManager.defaultManager fileExistsAtPath:local];
    [cell setDownloaded:downloaded];
    BOOL downloading = [[KGWDownloadManager shared] isDownloadingName:name];
    [cell setDownloading:downloading progress:0];
    NSString *imageURL = item[@"ipath"];
    UIImage *cached = [[KGWImageCache shared] cachedImageForURL:imageURL];
    cell.imageView.image = cached ?: KGWPlaceholderImage(name);
    if (!cached && imageURL.length) {
        [[KGWImageCache shared] imageForURL:imageURL completion:^(UIImage *image) {
            if (!image) return;
            NSIndexPath *current = [collectionView indexPathForCell:cell];
            if (current && [self.items[current.item][@"name"] isEqualToString:name]) cell.imageView.image = image;
        }];
    }
    __weak typeof(self) weakSelf = self;
    cell.downloadHandler = ^{ [weakSelf downloadItemAtIndex:indexPath.item]; };
    return cell;
}
- (void)collectionView:(UICollectionView *)collectionView didSelectItemAtIndexPath:(NSIndexPath *)indexPath {
    [collectionView deselectItemAtIndexPath:indexPath animated:YES];
    NSDictionary *item = self.items[indexPath.item];
    NSString *name = item[@"name"];
    NSString *local = [[KGWDownloadManager shared] localPathForName:name];
    if ([NSFileManager.defaultManager fileExistsAtPath:local]) {
        [self presentSetActionsForName:name path:local];
    } else {
        [self downloadItemAtIndex:indexPath.item];
    }
}
- (void)downloadItemAtIndex:(NSInteger)index {
    if (index < 0 || index >= (NSInteger)self.items.count) return;
    NSDictionary *item = self.items[index];
    NSString *name = item[@"name"];
    NSString *local = [[KGWDownloadManager shared] localPathForName:name];
    if ([NSFileManager.defaultManager fileExistsAtPath:local]) {
        [self presentSetActionsForName:name path:local];
        return;
    }
    NSURL *url = KGWURL(item[@"vpath"]);
    if (!url) return;
    NSIndexPath *indexPath = [NSIndexPath indexPathForItem:index inSection:0];
    KGWCatalogCell *cell = (KGWCatalogCell *)[self.collectionView cellForItemAtIndexPath:indexPath];
    [cell setDownloading:YES progress:0];
    __weak typeof(self) weakSelf = self;
    [[KGWDownloadManager shared] downloadURL:url name:name progress:^(double progress) {
        __strong typeof(weakSelf) self = weakSelf;
        KGWCatalogCell *visible = (KGWCatalogCell *)[self.collectionView cellForItemAtIndexPath:indexPath];
        [visible setDownloading:YES progress:progress];
    } completion:^(NSString *path, NSError *error) {
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        if (!path.length) {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Download"
                message:error.localizedDescription ?: @"Could not download the video."
                preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:alert animated:YES completion:nil];
        }
        [self.collectionView reloadData];
        [[KGWStore shared] reloadLibrary];
    }];
}
- (void)presentSetActionsForName:(NSString *)name path:(NSString *)path {
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:name message:nil
        preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Home Screen" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self applyPath:path domain:KGWVideoDomainHome]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Lock Screen" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self applyPath:path domain:KGWVideoDomainLock]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Set Both" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) { [self applyPath:path domain:KGWVideoDomainBoth]; }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Preview" style:UIAlertActionStyleDefault
        handler:^(__unused UIAlertAction *action) {
            KGWPreviewController *preview = [KGWPreviewController new];
            preview.videoPath = path;
            preview.title = name;
            UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:preview];
            navigation.modalPresentationStyle = UIModalPresentationFullScreen;
            [self presentViewController:navigation animated:YES completion:nil];
        }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = self.view;
    sheet.popoverPresentationController.sourceRect = CGRectMake(self.view.bounds.size.width / 2, self.view.bounds.size.height / 2, 1, 1);
    [self presentViewController:sheet animated:YES completion:nil];
}
- (void)applyPath:(NSString *)path domain:(KGWVideoDomain)domain {
    [[KGWStore shared] setPath:path forDomain:domain];
    [[KGWStore shared] notifyTweakAndHostWithPath:path stay:NO];
}
@end

#pragma mark - Options

@interface KGWSettingSwitch : UISwitch
@property(nonatomic, copy) NSString *defaultsKey;
@property(nonatomic, assign) BOOL defaultValue;
@end
@implementation KGWSettingSwitch
@end

@interface KGWSettingSlider : UISlider
@property(nonatomic, copy) NSString *defaultsKey;
@property(nonatomic, assign) double defaultValue;
@property(nonatomic, strong) UILabel *valueLabel;
@property(nonatomic, copy) NSString *format;
@end
@implementation KGWSettingSlider
@end

@interface KGWOptionsController : UIViewController
@end
@implementation KGWOptionsController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Options";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    UIScrollView *scroll = [UIScrollView new];
    scroll.alwaysBounceVertical = YES;
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    UIStackView *stack = [UIStackView new];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 22;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:stack];

    [stack addArrangedSubview:KGWCard(@"Master", @[
        [self switchRow:@"Enabled" key:@"isEnabled" defaultValue:YES],
        [self switchRow:@"Disable on Low Power Mode" key:@"disabledOnLPM" defaultValue:YES],
    ])];
    [stack addArrangedSubview:KGWCard(@"Playback", @[
        [self switchRow:@"Pause in Apps" key:@"pauseInApps" defaultValue:YES],
        [self switchRow:@"Mute" key:@"homescreen/isMuted" defaultValue:YES],
        [self sliderRow:@"Volume" key:@"homescreen/videoVolume" defaultValue:0.0 min:0.0 max:1.0 format:@"%.2f"],
    ])];
    UIButton *refresh = KGWButton(@"Refresh Wallpaper", UIColor.systemBlueColor, self, @selector(refreshWallpaper));
    [stack addArrangedSubview:refresh];
    [stack addArrangedSubview:KGWLabel(
        @"Master and Playback are applied by KAGURA's built-in player immediately. The same values are written to the Frame-compatible preference domain.",
        [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote], UIColor.secondaryLabelColor)];

    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:20],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-28],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-40],
    ]];
}
- (UIView *)rowWithTitle:(NSString *)title control:(UIView *)control {
    UILabel *label = KGWLabel(title, [UIFont preferredFontForTextStyle:UIFontTextStyleBody], UIColor.labelColor);
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[label, control]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 12;
    [label setContentHuggingPriority:UILayoutPriorityDefaultLow forAxis:UILayoutConstraintAxisHorizontal];
    return row;
}
- (UIView *)switchRow:(NSString *)title key:(NSString *)key defaultValue:(BOOL)defaultValue {
    KGWSettingSwitch *toggle = [KGWSettingSwitch new];
    toggle.defaultsKey = key;
    toggle.defaultValue = defaultValue;
    toggle.on = [KGWDefaults() objectForKey:key] ? [KGWDefaults() boolForKey:key] : defaultValue;
    [toggle addTarget:self action:@selector(switchChanged:) forControlEvents:UIControlEventValueChanged];
    return [self rowWithTitle:title control:toggle];
}
- (UIView *)sliderRow:(NSString *)title key:(NSString *)key defaultValue:(double)defaultValue
                 min:(double)min max:(double)max format:(NSString *)format {
    KGWSettingSlider *slider = [KGWSettingSlider new];
    slider.defaultsKey = key;
    slider.defaultValue = defaultValue;
    slider.minimumValue = min;
    slider.maximumValue = max;
    slider.value = [KGWDefaults() objectForKey:key] ? [KGWDefaults() doubleForKey:key] : defaultValue;
    slider.format = format;
    slider.translatesAutoresizingMaskIntoConstraints = NO;
    UILabel *value = KGWLabel(@"", [UIFont monospacedDigitSystemFontOfSize:13 weight:UIFontWeightRegular],
        UIColor.secondaryLabelColor);
    slider.valueLabel = value;
    value.text = [NSString stringWithFormat:format, slider.value];
    [slider addTarget:self action:@selector(sliderChanged:) forControlEvents:UIControlEventValueChanged];
    [slider addTarget:self action:@selector(sliderEnded:) forControlEvents:
        UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    UIStackView *control = [[UIStackView alloc] initWithArrangedSubviews:@[slider, value]];
    control.axis = UILayoutConstraintAxisHorizontal;
    control.spacing = 10;
    control.alignment = UIStackViewAlignmentCenter;
    [value setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [slider.widthAnchor constraintGreaterThanOrEqualToConstant:120].active = YES;
    UILabel *label = KGWLabel(title, [UIFont preferredFontForTextStyle:UIFontTextStyleBody], UIColor.labelColor);
    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[label, control]];
    row.axis = UILayoutConstraintAxisVertical;
    row.spacing = 8;
    return row;
}
- (void)switchChanged:(KGWSettingSwitch *)toggle {
    [KGWDefaults() setBool:toggle.on forKey:toggle.defaultsKey];
    [KGWDefaults() synchronize];
    [self notifyTweak];
    [self refreshHost];
}
- (void)sliderChanged:(KGWSettingSlider *)slider {
    [KGWDefaults() setDouble:slider.value forKey:slider.defaultsKey];
    [KGWDefaults() synchronize];
    slider.valueLabel.text = [NSString stringWithFormat:slider.format, slider.value];
    [self notifyTweak];
}
- (void)sliderEnded:(KGWSettingSlider *)slider {
    [self refreshHost];
}
- (void)refreshHost {
    // Recreate the host player so mute/volume and the enabled/LPM gates take
    // effect immediately. Passing the current path also keeps the selection.
    NSString *path = [[KGWStore shared] pathForDomain:KGWVideoDomainHome];
    [[KGWStore shared] notifyTweakAndHostWithPath:path stay:YES];
}
- (void)notifyTweak {
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge CFStringRef)KGWVideoChangedNotification, NULL, NULL, true);
}
- (void)refreshWallpaper {
    [self refreshHost];
}
@end

#pragma mark - Root

@interface KGWRootController : UITabBarController
@end
@implementation KGWRootController
- (void)viewDidLoad {
    [super viewDidLoad];
    UINavigationController *frame = [[UINavigationController alloc]
        initWithRootViewController:[KGWFrameController new]];
    frame.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Wallpaper"
        image:[UIImage systemImageNamed:@"rectangle.inset.filled.and.person.filled"]
        selectedImage:nil];
    UINavigationController *catalogue = [[UINavigationController alloc]
        initWithRootViewController:[KGWCatalogueController new]];
    catalogue.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Catalogue"
        image:[UIImage systemImageNamed:@"square.grid.2x2"] selectedImage:nil];
    UINavigationController *library = [[UINavigationController alloc]
        initWithRootViewController:[KGWLibraryController new]];
    library.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Library"
        image:[UIImage systemImageNamed:@"film.stack"] selectedImage:nil];
    UINavigationController *options = [[UINavigationController alloc]
        initWithRootViewController:[KGWOptionsController new]];
    options.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Options"
        image:[UIImage systemImageNamed:@"gearshape"] selectedImage:nil];
    self.viewControllers = @[frame, catalogue, library, options];
    self.tabBar.tintColor = UIColor.systemTealColor;
}
@end

#pragma mark - App

@interface KGWAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation KGWAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    [[KGWStore shared] ensureDirectories];
    [[KGWStore shared] reloadLibrary];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [KGWRootController new];
    [self.window makeKeyAndVisible];
    KGWLog("launched videos=%lu", (unsigned long)KGWStore.shared.videos.count);
    [KGWXKClient fetchIndex:^(NSArray<NSDictionary *> *categories, NSError *error) {
        KGWLog("netprobe categories=%lu err=%s", (unsigned long)categories.count,
            error.localizedDescription.UTF8String ?: "-");
    }];
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool { return UIApplicationMain(argc, argv, nil, NSStringFromClass(KGWAppDelegate.class)); }
}
