// Escapist — see DOJailbreaker.h.
#import "DOJailbreaker.h"
#import "DOUIManager.h"
#import "DOSceneDelegate.h"
#import "../EKShellViewController.h"
#import "../../Install/EKInstaller.h"

// The install's phases, in order, and the localized headline of each (Escapist_Phase_* in Localizable.strings).
static NSArray<NSString *> *EKInstallPhaseKeys(void)
{
    return @[ @"Escapist_Phase_Download", @"Escapist_Phase_Unpack", @"Escapist_Phase_Sign", @"Escapist_Phase_Setup",
              @"Escapist_Phase_Sources", @"Escapist_Phase_Dependencies", @"Escapist_Phase_Finish" ];
}

// Which phase an EKInstaller line starts (-1: it belongs to the current one). Only the first line of each step matters.
static NSInteger EKInstallPhaseFor(NSString *line)
{
    static NSArray *rules;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        rules = @[ @[ @"Downloading the bootstrap", @0 ], @[ @"Using the bootstrap downloaded", @0 ],
                   @[ @"Unpacking", @1 ], @[ @"Signing programs", @2 ], @[ @"Running the bootstrap", @3 ],
                   @[ @"Adding package sources", @4 ], @[ @"apt-get update", @4 ],
                   @[ @"Downloading ", @5 ], @[ @"dpkg -i", @5 ], @[ @"Signing what was installed", @6 ] ];
    });
    for (NSArray *r in rules)
        if ([line hasPrefix:r[0]]) return [r[1] integerValue];
    return -1;
}

@implementation DOJailbreaker

- (void)runWithError:(NSError **)errOut didRemoveJailbreak:(BOOL *)didRemove showLogs:(BOOL *)showLogs
{
    *didRemove = NO;
    *showLogs = YES;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    __block NSString *summary = nil;
    __block NSInteger phase = -1;
    __block NSString *last = nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        [UIApplication.sharedApplication setIdleTimerDisabled:YES];
        [EKInstaller installWithProgress:^(NSString *line) {
            // The lyrics view shows one line per phase (Downloading bootstrap, Unpacking bootstrap, …); every line
            // EKInstaller says goes to the detailed view (Verbose Logs) and to the shared log.
            NSInteger next = EKInstallPhaseFor(line);
            if (next > phase) {
                phase = next;
                [[DOUIManager sharedInstance] sendLog:DOLocalizedString(EKInstallPhaseKeys()[phase]) debug:NO update:NO];
            }
            NSString *trimmed = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if (trimmed.length) {
                last = trimmed;
                [[DOUIManager sharedInstance] sendLog:trimmed debug:YES update:NO];
            }
        } completion:^(BOOL success, NSString *text) {
            [UIApplication.sharedApplication setIdleTimerDisabled:NO];
            ok = success;
            summary = text;
            dispatch_semaphore_signal(done);
        }];
    });
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    if (!ok) {
        // the line that says what went wrong, then the summary, in the lyrics view too
        if (last) [[DOUIManager sharedInstance] sendLog:[last componentsSeparatedByString:@"\n"].firstObject debug:NO];
        [[DOUIManager sharedInstance] sendLog:summary ?: @"" debug:NO];
    }
    if (!ok && errOut) *errOut = [NSError errorWithDomain:@"Escapist" code:1 userInfo:@{ NSLocalizedDescriptionKey : summary ?: @"The installation failed." }];
}

- (void)finalize
{
    [EKShellViewController.shared respring];
    [EKShellViewController.shared showHomeAnimated:NO];
    [DOSceneDelegate relaunch];
}

@end
