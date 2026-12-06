// Escapist — the app list (see EKApps.h).
#import "EKApps.h"
#import "EKKernelInternal.h"
#import "EKPaths.h"
#import "EKLog.h"
#include "../../Shared/EKProtocol.h"
#include <sys/event.h>
#include <fcntl.h>
#include <unistd.h>
#include <os/lock.h>

@implementation EKApp
- (NSDictionary *)plist
{
    NSMutableDictionary *d = [@{ @"id": self.bundleID, @"name": self.name, @"path": self.path ?: @"", @"hidden": @(self.hidden),
                                 @"data": self.dataPath ?: @"" } mutableCopy];
    if (self.badge) d[@"badge"] = self.badge;
    if ([self.bundleID isEqualToString:@EK_LOADER_BUNDLE_ID]) d[@"iconBundle"] = NSBundle.mainBundle.bundlePath;   // Escapist's own icon
    return d;
}
@end

@implementation EKApps {
    os_unfair_lock _lock;
    NSArray<EKApp *> *_apps;
    NSInteger _generation;
    NSMutableArray<EKRequest *> *_waiting;     // kernel queue
    dispatch_source_t _watch;
    int _watchFD;
    NSString *_watchedPath;
    dispatch_block_t _pendingRescan;
    NSMutableDictionary<NSString *, id> *_badges;   // under _lock
}

+ (EKApps *)shared
{
    static EKApps *a;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ a = [EKApps new]; [a rescan]; });
    return a;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _lock = OS_UNFAIR_LOCK_INIT;
        _apps = @[];
        _waiting = [NSMutableArray array];
        _watchFD = -1;
        NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:[EKApps badgesPath]];
        _badges = [saved isKindOfClass:NSDictionary.class] ? [saved mutableCopy] : [NSMutableDictionary dictionary];
    }
    return self;
}

+ (NSString *)badgesPath { return [EKPaths.state stringByAppendingPathComponent:@"badges.plist"]; }

static id EKCleanBadge(id value)
{
    if ([value isKindOfClass:NSNumber.class]) return [value integerValue] > 0 ? @([value integerValue]) : nil;
    if ([value isKindOfClass:NSString.class]) return [value length] ? [value substringToIndex:MIN([value length], 16U)] : nil;
    return nil;
}

- (void)setBadge:(id)value forBundleID:(NSString *)bundleID
{
    id clean = EKCleanBadge(value);
    os_unfair_lock_lock(&_lock);
    id old = _badges[bundleID];
    BOOL same = (old == nil && clean == nil) || [old isEqual:clean];
    if (!same) {
        if (clean) _badges[bundleID] = clean; else [_badges removeObjectForKey:bundleID];
    }
    NSDictionary *copy = [_badges copy];
    os_unfair_lock_unlock(&_lock);
    if (same) return;
    [copy writeToFile:[EKApps badgesPath] atomically:YES];
    EKLog(@"badge: %@ → %@", bundleID, clean ?: @"none");
    [self rescan];
}

- (id)badgeForBundleID:(NSString *)bundleID
{
    os_unfair_lock_lock(&_lock);
    id v = _badges[bundleID];
    os_unfair_lock_unlock(&_lock);
    return v;
}

- (NSArray<EKApp *> *)apps
{
    os_unfair_lock_lock(&_lock);
    NSArray *a = _apps;
    os_unfair_lock_unlock(&_lock);
    return a;
}

- (NSInteger)generation
{
    os_unfair_lock_lock(&_lock);
    NSInteger g = _generation;
    os_unfair_lock_unlock(&_lock);
    return g;
}

- (EKApp *)appWithID:(NSString *)bundleID
{
    for (EKApp *a in self.apps) if ([a.bundleID isEqualToString:bundleID]) return a;
    return nil;
}

- (NSString *)bundleIDForURL:(NSString *)url
{
    NSString *scheme = [NSURL URLWithString:url].scheme.lowercaseString;
    if (scheme.length == 0) return nil;
    for (EKApp *a in self.apps) for (NSString *s in a.urlSchemes) if ([s.lowercaseString isEqualToString:scheme]) return a.bundleID;
    return nil;
}

static EKApp *EKReadApp(NSString *bundle)
{
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[bundle stringByAppendingPathComponent:@"Info.plist"]];
    NSString *bid = info[@"CFBundleIdentifier"];
    if (![bid isKindOfClass:NSString.class] || bid.length == 0) return nil;
    EKApp *a = [EKApp new];
    a.bundleID = bid;
    a.path = bundle;
    a.dataPath = [EKPaths dataContainerForBundleID:bid];
    NSString *name = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"] ?: bundle.lastPathComponent.stringByDeletingPathExtension;
    NSString *localized = [[NSBundle bundleWithPath:bundle] localizedInfoDictionary][@"CFBundleDisplayName"];
    a.name = [localized isKindOfClass:NSString.class] && localized.length ? localized : [name description];
    NSString *exe = info[@"CFBundleExecutable"];
    if ([exe isKindOfClass:NSString.class]) a.executablePath = [bundle stringByAppendingPathComponent:exe];
    NSMutableArray *schemes = [NSMutableArray array];
    for (NSDictionary *t in [info[@"CFBundleURLTypes"] isKindOfClass:NSArray.class] ? info[@"CFBundleURLTypes"] : @[]) {
        if (![t isKindOfClass:NSDictionary.class]) continue;
        for (NSString *s in [t[@"CFBundleURLSchemes"] isKindOfClass:NSArray.class] ? t[@"CFBundleURLSchemes"] : @[])
            if ([s isKindOfClass:NSString.class]) [schemes addObject:s];
    }
    a.urlSchemes = schemes;
    NSArray *tags = info[@"SBAppTags"];
    a.hidden = [tags isKindOfClass:NSArray.class] && [tags containsObject:@"hidden"];
    return a;
}

- (void)rescan
{
    NSMutableArray<EKApp *> *apps = [NSMutableArray array];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *jb = EKPaths.jbroot;
    NSMutableSet *seen = [NSMutableSet set];
    if (jb) {
        NSString *dir = [jb stringByAppendingPathComponent:@"Applications"];
        for (NSString *n in [[fm contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
            if (![n.pathExtension isEqualToString:@"app"]) continue;
            EKApp *a = EKReadApp([dir stringByAppendingPathComponent:n]);
            if (a == nil || [seen containsObject:a.bundleID] || [a.bundleID isEqualToString:@EK_SPRINGBOARD_ID]) continue;
            [seen addObject:a.bundleID];
            [apps addObject:a];
        }
    }
    EKApp *loader = [EKApp new];
    loader.bundleID = @EK_LOADER_BUNDLE_ID;
    loader.name = @"Escapist";
    loader.path = @"";
    loader.urlSchemes = @[];
    [apps addObject:loader];

    BOOL changed = NO;
    os_unfair_lock_lock(&_lock);
    for (EKApp *a in apps) a.badge = _badges[a.bundleID];
    NSArray *oldIDs = [_apps valueForKey:@"plist"];
    NSArray *newIDs = [apps valueForKey:@"plist"];
    if (![oldIDs isEqualToArray:newIDs]) {
        _apps = apps;
        _generation += 1;
        changed = YES;
    }
    NSInteger gen = _generation;
    os_unfair_lock_unlock(&_lock);
    if (!changed) return;
    EKLog(@"apps: %lu apps (generation %ld)", (unsigned long)apps.count, (long)gen);
    dispatch_async(EKKernel.shared.queue, ^{
        NSArray *waiting = [self->_waiting copy];
        [self->_waiting removeAllObjects];
        for (EKRequest *r in waiting) [self reply:r];
    });
    [self startWatching];
}

- (void)reply:(EKRequest *)r
{
    os_unfair_lock_lock(&_lock);
    NSArray *apps = _apps;
    NSInteger gen = _generation;
    os_unfair_lock_unlock(&_lock);
    [r reply:@{ @"generation": @(gen), @"apps": [apps valueForKey:@"plist"] }];
}

- (void)answer:(EKRequest *)request newerThan:(NSInteger)generation
{
    if (self.generation != generation) { [self reply:request]; return; }
    [_waiting addObject:request];
}

#pragma mark Watching /Applications

- (void)startWatching
{
    NSString *jb = EKPaths.jbroot;
    if (jb == nil) return;
    NSString *dir = [jb stringByAppendingPathComponent:@"Applications"];
    @synchronized (self) {
        if ([_watchedPath isEqualToString:dir] && _watch) return;
        if (_watch) { dispatch_source_cancel(_watch); _watch = nil; }
        int fd = open(dir.fileSystemRepresentation, O_EVTONLY);
        if (fd < 0) return;
        _watchedPath = dir;
        _watch = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)fd,
                                        DISPATCH_VNODE_WRITE | DISPATCH_VNODE_DELETE | DISPATCH_VNODE_RENAME | DISPATCH_VNODE_LINK,
                                        dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        __weak EKApps *weakSelf = self;
        dispatch_source_set_event_handler(_watch, ^{
            EKApps *s = weakSelf;
            unsigned long flags = dispatch_source_get_data(s->_watch);
            if (flags & (DISPATCH_VNODE_DELETE | DISPATCH_VNODE_RENAME)) {
                @synchronized (s) { dispatch_source_cancel(s->_watch); s->_watch = nil; s->_watchedPath = nil; }
            }
            [s scheduleRescan];
        });
        dispatch_source_set_cancel_handler(_watch, ^{ close(fd); });
        dispatch_resume(_watch);
    }
}

- (void)scheduleRescan
{
    @synchronized (self) {
        if (_pendingRescan) dispatch_block_cancel(_pendingRescan);
        __weak EKApps *weakSelf = self;
        _pendingRescan = dispatch_block_create(0, ^{ [weakSelf rescan]; });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), _pendingRescan);
    }
}

@end
