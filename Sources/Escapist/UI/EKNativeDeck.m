#import "EKNativeDeck.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKPaths.h"
#import "../Kernel/EKKernel.h"
#import "../../Shared/EKDeckSamples.h"
#include <sys/wait.h>

@implementation EKNativeDeck {
    NSUInteger _count;
    NSArray<NSArray<NSNumber *> *> *_samples;
}

// Reject the whole table before presenting any of it. Partial results would
// mix coordinate systems during a swipe.
+ (instancetype)decode:(NSString *)json size:(CGSize)size count:(NSUInteger)n
{
    if (!json.length || json.length > 512*1024) return nil;
    NSArray *rows = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    if (![rows isKindOfClass:NSArray.class] || rows.count != n*((n-1)*EKDeckSteps+1)) return nil;
    for (NSUInteger j = 0; j < rows.count; j++) {
        NSArray *row = rows[j];
        if (![row isKindOfClass:NSArray.class] || row.count != 3) return nil;
        for (id value in row) if (![value isKindOfClass:NSNumber.class]) return nil;
        // Identical centers make cards unreachable, even with finite values.
        if (j%n && fabs([row[0] doubleValue] - [rows[j-1][0] doubleValue]) < 1 &&
            (j/n == (j%n)*EKDeckSteps || j/n == (j%n-1)*EKDeckSteps)) return nil;
        double focus = (double)(j/n)/EKDeckSteps;
        if (!EKDeckValid(size.width, focus, j%n, [row[0] doubleValue], [row[1] doubleValue], [row[2] doubleValue])) return nil;
    }
    EKNativeDeck *deck = [self new];
    deck->_samples = rows;
    deck->_count = n;
    return deck;
}

+ (void)requestSize:(CGSize)size count:(NSUInteger)n ready:(void (^)(EKNativeDeck *))ready
{
    NSAssert(NSThread.isMainThread, @"deck requests belong to the UI");
    static NSCache *cache;
    static BOOL running;
    if (!EKDeckInput(size.width, size.height, n)) {
        EKLog(@"switcher: local cards, unsupported size or count=%lu", (unsigned long)n);
        return;
    }
    NSString *build = [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev";
    NSString *key = [NSString stringWithFormat:@"DeckCrash-%@-%@", build, UIDevice.currentDevice.systemVersion];
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSInteger previous = [defaults integerForKey:key];
    if (previous) {
        EKLog(@"switcher: local cards, guest crashed signal=%ld build=%@", (long)previous, build);
        return;
    }
    if (!cache) { cache = [NSCache new]; cache.countLimit = EKDeckLimit; }
    NSString *shape = [NSString stringWithFormat:@"%@/%lu", NSStringFromCGSize(size), (unsigned long)n];
    EKNativeDeck *cached = [cache objectForKey:shape];
    if (cached) { ready(cached); return; }
    // Never block a gesture or queue multiple extension launches.
    if (running) { EKLog(@"switcher: local cards, guest busy"); return; }
    running = YES;
    EKLog(@"switcher: local cards while starting guest count=%lu", (unsigned long)n);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *exe = [EKPaths.springBoardBundle stringByAppendingPathComponent:@"WidgetHost/EscapistWidgetHost"];
        NSArray *args = @[exe, @"--deck-samples", @(size.width).stringValue, @(size.height).stringValue, @(n).stringValue];
        NSString *output = nil;
        int status = [EKKernel.shared runCommand:args timeout:5 output:&output];
        NSString *json = nil, *reason = @"missing or invalid samples";
        int crash = 0;
        for (NSString *line in [output componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"deck-data:"]) json = [line substringFromIndex:10];
            if ([line hasPrefix:@"deck-error:"]) reason = line;
            if ([line hasPrefix:@"*** ["]) {
                NSRange r = [line rangeOfString:@" EscapistWidgetHost] crashed: signal "];
                if (r.location != NSNotFound) crash = [[line substringFromIndex:NSMaxRange(r)] intValue];
            }
        }
        int sig = status >= 0 && WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        int code = status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        EKLog(@"switcher: guest exit=%d signal=%d", code, sig);
        // Missing extension callbacks default to SIGKILL, including real crashes.
        // Only a fatal report or an unambiguous fault status trips the guard.
        int fault = crash ?: sig;
        switch (fault) {
            case SIGABRT: case SIGBUS: case SIGILL: case SIGSEGV:
            case SIGFPE: case SIGTRAP: case SIGSYS:
                [defaults setInteger:fault forKey:key];
                EKLog(@"switcher: guest crash signal=%d build=%@", fault, build);
                break;
            default: fault = 0; break;
        }
        if (sig && !fault) reason = @"guest stopped or timed out";
        if (code == 126 || code == 127 || status < 0) reason = @"guest launch failed";
        if (fault) reason = @"guest crashed";
        EKNativeDeck *deck = !fault && code == 0 ? [self decode:json size:size count:n] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            running = NO;
            if (!deck) { EKLog(@"switcher: local cards, %@", reason); return; }
            [cache setObject:deck forKey:shape];
            ready(deck);
        });
    });
}

- (BOOL)placeIndex:(NSUInteger)i count:(NSUInteger)n focus:(CGFloat)focus
            center:(CGFloat *)x scale:(CGFloat *)scale titleAlpha:(CGFloat *)alpha
{
    if (n != _count || i >= n || !isfinite(focus)) return NO;
    double sample = MIN(MAX(focus, 0), n-1)*EKDeckSteps;
    NSUInteger a = (NSUInteger)sample, b = MIN(a+1, (n-1)*EKDeckSteps);
    NSArray *left = _samples[a*n+i], *right = _samples[b*n+i];
    CGFloat *out[] = {x, scale, alpha};
    for (NSUInteger j = 0; j < 3; j++) {
        double u = [left[j] doubleValue], v = [right[j] doubleValue];
        *out[j] = j == 2 && (u < 0 || v < 0) ? -1 : u + (v-u)*(sample-a);
    }
    return YES;
}
@end
