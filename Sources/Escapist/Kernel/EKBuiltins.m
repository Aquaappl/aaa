// Escapist — commands the kernel answers itself.
//
// launchctl, uicache, sbreload and killall exist to talk to iOS's launchd, LaunchServices and
// SpringBoard. A guest's own copy cannot reach those from inside the app sandbox (and must not:
// Escapist never touches iOS outside its container), so when a guest runs one of them the kernel
// does what the command means for Escapist's own launchd, app list and SpringBoard instead.
#import "EKKernelInternal.h"
#import "EKApps.h"
#import "EKLog.h"
#include <signal.h>

static int EKSignalNamed(NSString *s)
{
    static NSDictionary *names;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        names = @{ @"HUP": @(SIGHUP), @"INT": @(SIGINT), @"QUIT": @(SIGQUIT), @"KILL": @(SIGKILL), @"TERM": @(SIGTERM),
                   @"USR1": @(SIGUSR1), @"USR2": @(SIGUSR2), @"STOP": @(SIGSTOP), @"CONT": @(SIGCONT), @"ALRM": @(SIGALRM) };
    });
    NSString *u = s.uppercaseString;
    if ([u hasPrefix:@"SIG"]) u = [u substringFromIndex:3];
    if (u.intValue > 0) return u.intValue;
    return [names[u] intValue];
}

static void EKShellAction(NSString *action)
{
    void (^h)(NSString *, NSDictionary *) = EKKernel.shared.shellActionHandler;
    if (h) dispatch_async(dispatch_get_main_queue(), ^{ h(action, @{}); });
}

static int EKKillall(NSArray<NSString *> *args, NSMutableString *out)
{
    int sig = SIGTERM;
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (NSString *a in args) {
        if ([a hasPrefix:@"-"] && a.length > 1) {
            NSString *f = [a substringFromIndex:1];
            int s = EKSignalNamed(f);
            if (s > 0) sig = s;
            continue;
        }
        [names addObject:a];
    }
    __block int found = 0;
    EKKernel *k = EKKernel.shared;
    for (NSString *name in names) {
        if ([name isEqualToString:@"SpringBoard"] || [name isEqualToString:@"backboardd"] || [name isEqualToString:@"FrontBoard"]) {
            EKShellAction(@"respring");
            found++;
            continue;
        }
        [k sync:^{
            for (EKProcess *p in k.procs.allValues) {
                if (p == k.launchdProcess || p.state == EKProcZombie) continue;
                if ([p.name isEqualToString:name] || [p.path.lastPathComponent isEqualToString:name] ||
                    (p.bundleID && [p.path.stringByDeletingLastPathComponent.lastPathComponent isEqualToString:[name stringByAppendingString:@".app"]])) {
                    [k deliverSignal:sig to:p];
                    found++;
                }
            }
        }];
    }
    if (found == 0) {
        [out appendFormat:@"No matching processes belonging to you were found\n"];
        return 1;
    }
    return 0;
}

BOOL EKRunBuiltin(NSString *resolvedPath, NSArray<NSString *> *argv, NSMutableString *output, int *status)
{
    NSString *name = resolvedPath.lastPathComponent;
    NSArray *args = argv.count > 1 ? [argv subarrayWithRange:NSMakeRange(1, argv.count - 1)] : @[];
    if ([name isEqualToString:@"launchctl"]) {
        *status = [EKLaunchd.shared launchctl:args output:output];
        return YES;
    }
    if ([name isEqualToString:@"uicache"]) {
        [EKApps.shared rescan];
        if ([args containsObject:@"-l"] || [args containsObject:@"--list"]) {
            for (EKApp *a in EKApps.shared.apps) [output appendFormat:@"%@ : %@\n", a.bundleID, a.path];
        }
        if ([args containsObject:@"-r"] || [args containsObject:@"--respring"]) EKShellAction(@"respring");
        *status = 0;
        return YES;
    }
    if ([name isEqualToString:@"sbreload"] || [name isEqualToString:@"respring"]) {
        EKShellAction(@"respring");
        *status = 0;
        return YES;
    }
    // reboot: the device is not Escapist's to restart; restarting every program is the nearest thing
    if ([name isEqualToString:@"ldrestart"] || [name isEqualToString:@"reboot"]) {
        [EKLaunchd.shared launchctl:@[ @"reboot", @"userspace" ] output:output];
        *status = 0;
        return YES;
    }
    if ([name isEqualToString:@"killall"]) {
        *status = EKKillall(args, output);
        return YES;
    }
    return NO;
}
