// Escapist — now playing (guest side). iOS's media daemons never hear from a guest app (it is an
// extension of Escapist's, and Escapist does not speak for it to iOS), so what the app tells
// MPNowPlayingInfoCenter goes to the kernel instead, for SpringBoard's Now Playing widget. The
// widget's buttons come back as commands, run through the handlers the app gave
// MPRemoteCommandCenter. See Escapist/Kernel/EKNowPlaying.m.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include "EKGuest.h"

static dispatch_queue_t gQueue;
static NSDictionary *gInfo;           // last nowPlayingInfo
static NSInteger gState;              // last MPNowPlayingPlaybackState
static id gArtworkSent;               // the MPMediaItemArtwork whose image went out last
static BOOL gPending, gCommandsStarted, gHooked;
static NSMapTable *gTargets;          // MPRemoteCommand → NSMutableArray of handlers / @[target, action]

static NSString *EKNPKey(const char *symbol, NSString *fallback)
{
    NSString *__unsafe_unretained *p = (NSString *__unsafe_unretained *)dlsym(RTLD_DEFAULT, symbol);
    return (p && *p) ? *p : fallback;
}

static void EKNPSendNow(void)
{
    gPending = NO;
    NSDictionary *info = gInfo;
    CFMutableDictionaryRef req = ek_req();
    NSMutableDictionary *r = (__bridge NSMutableDictionary *)req;
    if (info.count == 0) {
        r[@"req"] = @EK_NP_CLEAR;
        gArtworkSent = nil;
    } else {
        r[@"req"] = @EK_NP_SET;
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        NSDictionary<NSString *, NSString *> *keys = @{
            @"title": EKNPKey("MPMediaItemPropertyTitle", @"title"),
            @"artist": EKNPKey("MPMediaItemPropertyArtist", @"artist"),
            @"album": EKNPKey("MPMediaItemPropertyAlbumTitle", @"albumTitle"),
            @"duration": EKNPKey("MPMediaItemPropertyPlaybackDuration", @"playbackDuration"),
            @"elapsed": EKNPKey("MPNowPlayingInfoPropertyElapsedPlaybackTime", @"MPNowPlayingInfoPropertyElapsedPlaybackTime"),
            @"rate": EKNPKey("MPNowPlayingInfoPropertyPlaybackRate", @"MPNowPlayingInfoPropertyPlaybackRate"),
        };
        [keys enumerateKeysAndObjectsUsingBlock:^(NSString *mine, NSString *theirs, BOOL *stop) {
            id v = info[theirs];
            if ([v isKindOfClass:NSString.class] || [v isKindOfClass:NSNumber.class]) out[mine] = v;
        }];
        out[@"reported"] = @(NSDate.date.timeIntervalSince1970);
        r[@"info"] = out;
        r[@"state"] = @(gState);
        id artwork = info[EKNPKey("MPMediaItemPropertyArtwork", @"artwork")];
        if (artwork == nil) {
            if (gArtworkSent) r[@"artworkCleared"] = @YES;
            gArtworkSent = nil;
        } else if (artwork != gArtworkSent && [artwork respondsToSelector:NSSelectorFromString(@"imageWithSize:")]) {
            __block UIImage *img = nil;
            // the app's artwork block may expect the main thread
            void (^get)(void) = ^{
                @try {
                    img = ((id (*)(id, SEL, CGSize))objc_msgSend)(artwork, NSSelectorFromString(@"imageWithSize:"), CGSizeMake(240, 240));
                } @catch (__unused id e) {}
            };
            if (NSThread.isMainThread) get(); else dispatch_sync(dispatch_get_main_queue(), get);
            if ([img isKindOfClass:UIImage.class]) {
                CGFloat side = 240;
                UIGraphicsImageRendererFormat *f = [UIGraphicsImageRendererFormat preferredFormat];
                f.scale = 1;
                UIImage *small = [[[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(side, side) format:f] imageWithActions:^(UIGraphicsImageRendererContext *c) {
                    [img drawInRect:CGRectMake(0, 0, side, side)];
                }];
                NSData *jpg = UIImageJPEGRepresentation(small, 0.8);
                if (jpg) r[@"artwork"] = jpg;
            }
            gArtworkSent = artwork;
        }
    }
    int err = ek_call0(EK_OP_NOW_PLAYING, req, NULL);
    CFRelease(req);
    static BOOL logged;
    if (!logged) { logged = YES; ek_log("now playing: reported to SpringBoard (%d)", err); }
}

static void EKNPSchedule(void)
{
    if (gPending) return;
    gPending = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC), gQueue, ^{ EKNPSendNow(); });
}

#pragma mark Commands

static void EKNPRun(NSString *command)
{
    Class Center = objc_lookUpClass("MPRemoteCommandCenter");
    id center = ((id (*)(id, SEL))objc_msgSend)(Center, NSSelectorFromString(@"sharedCommandCenter"));
    BOOL playing = gState == 1 || (gState == 0 && [gInfo[EKNPKey("MPNowPlayingInfoPropertyPlaybackRate", @"MPNowPlayingInfoPropertyPlaybackRate")] doubleValue] > 0);
    NSArray<NSArray *> *tries;   // command getter, MediaRemote command number
    if ([command isEqualToString:@"toggle"])
        tries = @[ @[ @"togglePlayPauseCommand", @2 ], playing ? @[ @"pauseCommand", @1 ] : @[ @"playCommand", @0 ] ];
    else if ([command isEqualToString:@"play"]) tries = @[ @[ @"playCommand", @0 ], @[ @"togglePlayPauseCommand", @2 ] ];
    else if ([command isEqualToString:@"pause"]) tries = @[ @[ @"pauseCommand", @1 ], @[ @"togglePlayPauseCommand", @2 ] ];
    else if ([command isEqualToString:@"next"]) tries = @[ @[ @"nextTrackCommand", @4 ] ];
    else if ([command isEqualToString:@"previous"]) tries = @[ @[ @"previousTrackCommand", @5 ] ];
    for (NSArray *t in tries) {
        id cmd = [center respondsToSelector:NSSelectorFromString(t[0])] ? ((id (*)(id, SEL))objc_msgSend)(center, NSSelectorFromString(t[0])) : nil;
        NSArray *targets = cmd ? [[gTargets objectForKey:cmd] copy] : nil;
        if (targets.count == 0) continue;
        Class Event = objc_lookUpClass("MPRemoteCommandEvent");
        id event = nil;
        SEL init = NSSelectorFromString(@"initWithCommand:mediaRemoteType:options:");
        if ([Event instancesRespondToSelector:init])
            event = ((id (*)(id, SEL, id, unsigned, id))objc_msgSend)([Event alloc], init, cmd, [t[1] unsignedIntValue], @{});
        if (event == nil) event = [[Event alloc] init];
        for (id target in targets) {
            @try {
                if ([target isKindOfClass:NSArray.class]) {
                    id obj = [(NSArray *)target firstObject];
                    SEL action = NSSelectorFromString([(NSArray *)target lastObject]);
                    if ([obj respondsToSelector:action]) ((id (*)(id, SEL, id))objc_msgSend)(obj, action, event);
                } else {
                    ((NSInteger (^)(id))target)(event);
                }
            } @catch (NSException *e) {
                ek_log("now playing: %s handler threw %s", [t[0] UTF8String], e.reason.UTF8String);
            }
        }
        ek_log("now playing: %s → %s (%lu handlers)", command.UTF8String, [t[0] UTF8String], (unsigned long)targets.count);
        return;
    }
    ek_log("now playing: no handler for %s", command.UTF8String);
}

static void *EKNPCommandLoop(void *unused)
{
    pthread_setname_np("escapist.nowplaying");
    for (;;) {
        CFMutableDictionaryRef req = ek_req();
        ((__bridge NSMutableDictionary *)req)[@"req"] = @EK_NP_COMMANDS;
        CFDictionaryRef reply = NULL;
        int err = ek_call0(EK_OP_NOW_PLAYING, req, &reply);
        CFRelease(req);
        NSDictionary *r = CFBridgingRelease(reply);
        NSString *command = [r[@"command"] isKindOfClass:NSString.class] ? r[@"command"] : nil;
        if (err || command == nil) { sleep(1); continue; }
        dispatch_async(dispatch_get_main_queue(), ^{ EKNPRun(command); });
    }
    return NULL;
}

static void EKNPStartCommands(void)
{
    if (gCommandsStarted) return;
    gCommandsStarted = YES;
    pthread_t t;
    if (pthread_create(&t, NULL, EKNPCommandLoop, NULL) == 0) pthread_detach(t);
}

#pragma mark Hooks

static void EKNPReplace(Class cls, NSString *name, id block, IMP *orig)
{
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(name));
    if (m == NULL) return;
    *orig = method_setImplementation(m, imp_implementationWithBlock(block));
}

static IMP oSetInfo, oSetState, oAddHandler, oAddTarget, oRemoveTarget;

static void EKNPRemember(id command, id target)
{
    if (command == nil || target == nil) return;
    @synchronized (gTargets) {
        NSMutableArray *a = [gTargets objectForKey:command];
        if (a == nil) { a = [NSMutableArray array]; [gTargets setObject:a forKey:command]; }
        [a addObject:target];
    }
}

static void EKNPHook(void)
{
    Class Center = objc_lookUpClass("MPNowPlayingInfoCenter"), Command = objc_lookUpClass("MPRemoteCommand");
    if (Center == nil || Command == nil || gHooked) return;
    gHooked = YES;
    gQueue = dispatch_queue_create("escapist.nowplaying", DISPATCH_QUEUE_SERIAL);
    gTargets = [NSMapTable weakToStrongObjectsMapTable];
    EKNPReplace(Center, @"setNowPlayingInfo:", ^(id self_, NSDictionary *info) {
        ((void (*)(id, SEL, id))oSetInfo)(self_, NSSelectorFromString(@"setNowPlayingInfo:"), info);
        NSDictionary *copy = [info isKindOfClass:NSDictionary.class] ? [info copy] : nil;
        dispatch_async(gQueue, ^{ gInfo = copy; EKNPSchedule(); });
        if (copy.count) EKNPStartCommands();
    }, &oSetInfo);
    EKNPReplace(Center, @"setPlaybackState:", ^(id self_, NSInteger state) {
        ((void (*)(id, SEL, NSInteger))oSetState)(self_, NSSelectorFromString(@"setPlaybackState:"), state);
        dispatch_async(gQueue, ^{ gState = state; if (gInfo.count) EKNPSchedule(); });
    }, &oSetState);
    EKNPReplace(Command, @"addTargetWithHandler:", ^id(id self_, id handler) {
        id token = ((id (*)(id, SEL, id))oAddHandler)(self_, NSSelectorFromString(@"addTargetWithHandler:"), handler);
        EKNPRemember(self_, [handler copy]);
        return token;
    }, &oAddHandler);
    EKNPReplace(Command, @"addTarget:action:", ^(id self_, id target, SEL action) {
        ((void (*)(id, SEL, id, SEL))oAddTarget)(self_, NSSelectorFromString(@"addTarget:action:"), target, action);
        if (target && action) EKNPRemember(self_, @[ target, NSStringFromSelector(action) ]);
    }, &oAddTarget);
    EKNPReplace(Command, @"removeTarget:", ^(id self_, id target) {
        ((void (*)(id, SEL, id))oRemoveTarget)(self_, NSSelectorFromString(@"removeTarget:"), target);
        @synchronized (gTargets) {
            if (target == nil) [gTargets removeObjectForKey:self_];
            // removing by the token addTargetWithHandler: returned is not tracked; keep the handlers
        }
    }, &oRemoveTarget);
    ek_log("now playing: MediaPlayer hooked");
}

static void EKNPImageAdded(const struct mach_header *mh, intptr_t slide)
{
    if (!gHooked && objc_lookUpClass("MPNowPlayingInfoCenter")) EKNPHook();
}

void ek_now_playing_install(void)
{
    _dyld_register_func_for_add_image(EKNPImageAdded);
}
