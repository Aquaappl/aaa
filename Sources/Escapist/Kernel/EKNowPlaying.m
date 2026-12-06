// Escapist — now playing. A guest app that tells MPNowPlayingInfoCenter what it plays reports it
// here (LiveProcess/EKNowPlaying.m); SpringBoard's Now Playing widget long-polls for the newest
// report and sends play/pause/next/previous back, which the app picks up with its own long-poll and
// hands to the handlers it gave MPRemoteCommandCenter. Everything runs on the kernel queue.
#import "EKKernelInternal.h"
#import "EKLog.h"
#import <AVFoundation/AVFoundation.h>
#import <UIKit/UIKit.h>
#include "../../Shared/EKProtocol.h"

// Background playback. A guest app lives in an extension process that runs only while Escapist
// runs; when Escapist leaves the screen (another app, the lock button) iOS suspends Escapist and
// every guest with it, so the music stopped. While a guest reports that it plays (now playing,
// state playing or rate > 0) and Escapist is in the background, Escapist keeps its own audio
// session going with silence (mixed with others, so it takes nothing from the guest's sound), which
// is what keeps an audio app running in the background on iOS.
@interface EKBackgroundAudio : NSObject
+ (void)setGuestPlaying:(BOOL)playing;
@end

@implementation EKBackgroundAudio
static BOOL gGuestPlaying, gInBackground, gObserving;
static AVAudioPlayer *gSilence;

+ (NSData *)silentWAV
{
    // 1 s of 8 kHz 16-bit mono silence
    uint32_t rate = 8000, samples = rate, dataLen = samples * 2;
    NSMutableData *d = [NSMutableData dataWithLength:44 + dataLen];
    uint8_t *b = d.mutableBytes;
    uint32_t riff = 36 + dataLen, fmtLen = 16, byteRate = rate * 2;
    uint16_t pcm = 1, ch = 1, align = 2, bits = 16;
    memcpy(b, "RIFF", 4); memcpy(b + 4, &riff, 4); memcpy(b + 8, "WAVEfmt ", 8);
    memcpy(b + 16, &fmtLen, 4); memcpy(b + 20, &pcm, 2); memcpy(b + 22, &ch, 2); memcpy(b + 24, &rate, 4);
    memcpy(b + 28, &byteRate, 4); memcpy(b + 32, &align, 2); memcpy(b + 34, &bits, 2);
    memcpy(b + 36, "data", 4); memcpy(b + 40, &dataLen, 4);
    return d;
}

+ (void)update
{
    BOOL want = gGuestPlaying && gInBackground;
    if (want && gSilence == nil) {
        NSError *err = nil;
        AVAudioSession *session = AVAudioSession.sharedInstance;
        [session setCategory:AVAudioSessionCategoryPlayback mode:AVAudioSessionModeDefault
                     options:AVAudioSessionCategoryOptionMixWithOthers error:&err];
        if (!err) [session setActive:YES error:&err];
        AVAudioPlayer *p = err ? nil : [[AVAudioPlayer alloc] initWithData:[self silentWAV] error:&err];
        p.numberOfLoops = -1;
        p.volume = 0;
        BOOL ok = [p play];
        gSilence = ok ? p : nil;
        EKLog(@"background audio: a guest is playing; Escapist keeps running in the background %@",
              ok ? @"(silent audio session)" : [NSString stringWithFormat:@"— failed: %@", err.localizedDescription ?: @"play"]);
    } else if (!want && gSilence) {
        [gSilence stop];
        gSilence = nil;
        [AVAudioSession.sharedInstance setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:NULL];
        EKLog(@"background audio: %@; the silent session is off", gInBackground ? @"nothing plays any more" : @"Escapist is in front");
    }
}

+ (void)setGuestPlaying:(BOOL)playing
{
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gObserving) {
            gObserving = YES;
            gInBackground = UIApplication.sharedApplication.applicationState == UIApplicationStateBackground;
            NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
            [nc addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *n) { gInBackground = YES; [self update]; }];
            [nc addObserverForName:UIApplicationWillEnterForegroundNotification object:nil queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *n) { gInBackground = NO; [self update]; }];
        }
        if (gGuestPlaying == playing) return;
        gGuestPlaying = playing;
        [self update];
    });
}
@end

@implementation EKNowPlaying {
    NSInteger _generation;
    NSMutableDictionary<NSNumber *, NSDictionary *> *_reports;      // pid → report
    NSMutableArray<NSNumber *> *_order;                             // pids, most recent last
    NSMutableArray<EKRequest *> *_watchers;                         // SpringBoard's "get"
    NSMutableDictionary<NSNumber *, EKRequest *> *_commandWaiters;  // pid → the app's "commands"
    NSMutableDictionary<NSNumber *, NSMutableArray<NSString *> *> *_queued;
}

+ (EKNowPlaying *)shared
{
    static EKNowPlaying *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [self new]; });
    return s;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _reports = [NSMutableDictionary dictionary];
        _order = [NSMutableArray array];
        _watchers = [NSMutableArray array];
        _commandWaiters = [NSMutableDictionary dictionary];
        _queued = [NSMutableDictionary dictionary];
    }
    return self;
}

- (NSDictionary *)current
{
    NSMutableDictionary *d = [@{ @"generation": @(_generation) } mutableCopy];
    NSNumber *pid = _order.lastObject;
    if (pid && _reports[pid]) [d addEntriesFromDictionary:_reports[pid]];
    return d;
}

- (BOOL)anyPlaying
{
    for (NSDictionary *r in _reports.allValues) {
        NSInteger state = [r[@"state"] integerValue];   // MPNowPlayingPlaybackState: 1 playing, 2 paused, 3 stopped
        double rate = [r[@"info"][@"rate"] doubleValue];
        if (state == 1 || (state == 0 && rate > 0)) return YES;
    }
    return NO;
}

- (void)changed
{
    [EKBackgroundAudio setGuestPlaying:[self anyPlaying]];
    _generation += 1;
    NSArray *w = [_watchers copy];
    [_watchers removeAllObjects];
    NSDictionary *now = [self current];
    for (EKRequest *r in w) [r reply:now];
}

- (void)handle:(EKRequest *)req
{
    NSDictionary *b = req.body ?: @{};
    NSString *what = [b[@"req"] isKindOfClass:NSString.class] ? b[@"req"] : @"";
    EKProcess *caller = req.caller;
    if ([what isEqualToString:@EK_NP_SET] || [what isEqualToString:@EK_NP_CLEAR]) {
        if (caller == nil) { [req fail:ESRCH]; return; }
        NSNumber *pid = @(caller.pid);
        [_order removeObject:pid];
        if ([what isEqualToString:@EK_NP_SET]) {
            NSMutableDictionary *r = [NSMutableDictionary dictionary];
            r[@"pid"] = pid;
            if (caller.bundleID) r[@"bundleId"] = caller.bundleID;
            if ([b[@"info"] isKindOfClass:NSDictionary.class]) r[@"info"] = b[@"info"];
            if ([b[@"state"] isKindOfClass:NSNumber.class]) r[@"state"] = b[@"state"];
            id art = b[@"artwork"];
            if ([art isKindOfClass:NSData.class]) r[@"artwork"] = art;
            else if (art == nil && _reports[pid][@"artwork"] && ![b[@"artworkCleared"] boolValue]) r[@"artwork"] = _reports[pid][@"artwork"];
            _reports[pid] = r;
            [_order addObject:pid];
        } else {
            [_reports removeObjectForKey:pid];
        }
        [req reply:nil];
        [self changed];
    } else if ([what isEqualToString:@EK_NP_GET]) {
        NSInteger have = [b[@"generation"] isKindOfClass:NSNumber.class] ? [b[@"generation"] integerValue] : -1;
        if (have != _generation) [req reply:[self current]];
        else [_watchers addObject:req];
    } else if ([what isEqualToString:@EK_NP_COMMAND]) {
        NSNumber *pid = [b[@"pid"] isKindOfClass:NSNumber.class] ? b[@"pid"] : _order.lastObject;
        NSString *cmd = [b[@"command"] isKindOfClass:NSString.class] ? b[@"command"] : nil;
        if (pid == nil || cmd == nil || _reports[pid] == nil) { [req fail:ESRCH]; return; }
        [req reply:nil];
        EKRequest *w = _commandWaiters[pid];
        if (w) {
            [_commandWaiters removeObjectForKey:pid];
            [w reply:@{ @"command": cmd }];
        } else {
            NSMutableArray *q = _queued[pid] ?: (_queued[pid] = [NSMutableArray array]);
            if (q.count < 8) [q addObject:cmd];
        }
        EKLog(@"now playing: %@ → pid %@", cmd, pid);
    } else if ([what isEqualToString:@EK_NP_COMMANDS]) {
        if (caller == nil) { [req fail:ESRCH]; return; }
        NSNumber *pid = @(caller.pid);
        NSMutableArray *q = _queued[pid];
        if (q.count) {
            NSString *cmd = q.firstObject;
            [q removeObjectAtIndex:0];
            [req reply:@{ @"command": cmd }];
            return;
        }
        EKRequest *old = _commandWaiters[pid];
        _commandWaiters[pid] = req;
        if (old) [old fail:ECANCELED];
    } else {
        [req fail:EINVAL];
    }
}

- (void)processExited:(EKProcess *)p
{
    NSNumber *pid = @(p.pid);
    [_queued removeObjectForKey:pid];
    EKRequest *w = _commandWaiters[pid];
    [_commandWaiters removeObjectForKey:pid];
    if (w) [w fail:ESRCH];
    if (_reports[pid]) {
        [_reports removeObjectForKey:pid];
        [_order removeObject:pid];
        [self changed];
    }
}

@end
