// Escapist — everything needed to see what happened, collected in one go (the Logs screen).
//
// The report is read to find bugs, so it is made to be read quickly:
//   - "problems" at the top: crashes, signals and Escapist's own failure lines from every log;
//   - the long data-container paths are written as $JB (the jbroot), $E (Library/Escapist) and
//     ~ (the app's data container), with the legend at the top;
//   - what is in a log twice is left out once (an app's NSLog is in guest.log and in its stderr),
//     repeated lines are counted instead of repeated, and objc's duplicate-class warnings are
//     summed up per pair of images;
//   - the checks run inside the jbroot run with EK_LOG_QUIET=1, so collecting the logs does not
//     fill kernel.log and guest.log with its own commands.
#include <sys/stat.h>
#import "EKDiagnostics.h"
#import <UIKit/UIKit.h>
#import "../Kernel/EKKernel.h"
#import "../Kernel/EKKernelInternal.h"
#import "../Kernel/EKPaths.h"
#import "../Kernel/EKSigner.h"
#import "../Kernel/EKLog.h"
#import "../Kernel/EKApps.h"
#import "../Install/EKInstaller.h"
#include <sys/utsname.h>

@implementation EKDiagnostics

static void EKSection(NSMutableString *out, NSString *title, NSString *body)
{
    [out appendFormat:@"\n===== %@ =====\n%@%@", title, body ?: @"(none)\n", [body hasSuffix:@"\n"] ? @"" : @"\n"];
}

#pragma mark Cleaning up a log

static NSRegularExpression *EKRegex(NSString *pattern)
{
    return [NSRegularExpression regularExpressionWithPattern:pattern options:NSRegularExpressionAnchorsMatchLines error:nil];
}

static BOOL EKMatches(NSRegularExpression *re, NSString *line)
{
    return [re firstMatchInString:line options:0 range:NSMakeRange(0, line.length)] != nil;
}

/// Consecutive lines that are the same apart from their time stamp are written once, with a count.
static NSString *EKCollapseRepeats(NSString *text)
{
    if (text.length == 0) return text;
    static NSRegularExpression *stamp;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // "18:13:21.077 ", "[   12.345] ", "2026-12-05 18:13:21.077 LiveProcess[1588:63487] "
        stamp = EKRegex(@"^(\\d{4}-\\d\\d-\\d\\d )?(\\d\\d:\\d\\d:\\d\\d\\.\\d+ |\\[ *\\d+\\.\\d+\\] )(LiveProcess\\[\\d+:\\d+\\] )?");
    });
    NSMutableString *out = [NSMutableString string];
    NSString *lastKey = nil;
    NSUInteger repeats = 0;
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        NSString *key = [stamp stringByReplacingMatchesInString:line options:0 range:NSMakeRange(0, line.length) withTemplate:@""];
        if (lastKey && key.length && [key isEqualToString:lastKey]) { repeats++; continue; }
        if (repeats) [out appendFormat:@"    (the line above %lu more time%@)\n", (unsigned long)repeats, repeats == 1 ? @"" : @"s"];
        repeats = 0;
        lastKey = key;
        [out appendFormat:@"%@\n", line];
    }
    if (repeats) [out appendFormat:@"    (the line above %lu more time%@)\n", (unsigned long)repeats, repeats == 1 ? @"" : @"s"];
    return out;
}

/// An app's stderr without its NSLog lines (guest.log has every NSLog already, with the pid).
static NSString *EKWithoutNSLogCopies(NSString *text)
{
    static NSRegularExpression *nslog, *continuation;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        nslog = EKRegex(@"^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d+ LiveProcess\\[\\d+:\\d+\\] ");
        continuation = EKRegex(@"^(\\s|[\\]\\)\\}<]|$)");
    });
    NSMutableString *out = [NSMutableString string];
    NSUInteger dropped = 0;
    BOOL inDropped = NO;
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        if (EKMatches(nslog, line)) { inDropped = YES; dropped++; continue; }
        if (inDropped && EKMatches(continuation, line)) continue;   // the rest of a multi-line NSLog
        inDropped = NO;
        if (line.length) [out appendFormat:@"%@\n", line];
    }
    if (dropped) [out appendFormat:@"(%lu NSLog line%@ left out: they are in guest.log)\n", (unsigned long)dropped, dropped == 1 ? @"" : @"s"];
    return out;
}

/// objc's "Class X is implemented in both A and B" warnings, one line per pair of images.
static NSString *EKSummarizeDuplicateClasses(NSString *text)
{
    if (text.length == 0) return text;
    NSRegularExpression *re = EKRegex(@"^objc\\[\\d+\\]: Class (\\S+) is implemented in both (\\S+) \\(0x[0-9a-f]+\\) and (\\S+) \\(0x[0-9a-f]+\\)");
    NSMutableDictionary<NSString *, NSMutableArray *> *pairs = [NSMutableDictionary dictionary];
    NSMutableArray *order = [NSMutableArray array];
    NSMutableString *rest = [NSMutableString string];
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        NSTextCheckingResult *m = [re firstMatchInString:line options:0 range:NSMakeRange(0, line.length)];
        if (m == nil) { if (line.length) [rest appendFormat:@"%@\n", line]; continue; }
        NSString *key = [NSString stringWithFormat:@"%@ and %@", [line substringWithRange:[m rangeAtIndex:2]], [line substringWithRange:[m rangeAtIndex:3]]];
        if (pairs[key] == nil) { pairs[key] = [NSMutableArray array]; [order addObject:key]; }
        [pairs[key] addObject:[line substringWithRange:[m rangeAtIndex:1]]];
    }
    NSMutableString *out = [NSMutableString string];
    for (NSString *key in order) {
        NSArray *classes = pairs[key];
        [out appendFormat:@"objc: %lu classes are in both %@ (%@%@)\n", (unsigned long)classes.count, key,
                          [[classes subarrayWithRange:NSMakeRange(0, MIN(4, classes.count))] componentsJoinedByString:@", "], classes.count > 4 ? @", …" : @""];
    }
    [out appendString:rest];
    return out;
}

#pragma mark Problems

/// Lines that say something went wrong, from every log, in the order of the report — of the
/// latest launch only: kernel.log and guest.log keep several launches, and the crashes of an
/// earlier one were taken for new ones. ("==== Escapist <build> starting" starts a launch in both.)
static NSString *EKProblems(NSString *report)
{
    NSArray<NSRegularExpression *> *patterns = @[
        EKRegex(@"\\*\\*\\* \\[\\d+[^\\]]*\\] (crashed|uncaught exception)"),   // guest crash
        EKRegex(@"^!! \\["),                                                      // widget host crash
        EKRegex(@"killed by signal (4|5|6|7|8|10|11|12)\\b"),                    // a crash seen from the kernel
        EKRegex(@"\\] launch failed|kernel: (cannot|no )|refused|FAILED|could not|cannot be|not given|ended while showing|Drawing is stopped|crashed .* twice|left out this time|rows [0-9.]+ closer|does not answer|exception while|message: "),
    ];
    NSMutableArray *lines = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSString *section = @"";
    NSMutableDictionary<NSString *, NSNumber *> *sectionStart = [NSMutableDictionary dictionary];   // section → index into lines
    for (NSString *line in [report componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"===== "]) { section = line; sectionStart[section] = @(lines.count); continue; }
        // (runtime.txt starts each SpringBoard launch with "==== Escapist widgets")
        if ([line containsString:@"==== Escapist "] && ([line containsString:@" starting ("] || [line containsString:@"==== Escapist widgets"])) {
            // a new launch: what this section had collected was of an earlier one
            NSUInteger from = sectionStart[section].unsignedIntegerValue;
            if (from < lines.count) [lines removeObjectsInRange:NSMakeRange(from, lines.count - from)];
            continue;
        }
        if (line.length == 0 || line.length > 600) continue;
        BOOL hit = NO;
        for (NSRegularExpression *re in patterns) if (EKMatches(re, line)) { hit = YES; break; }
        if (!hit) continue;
        [lines addObject:[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]];
    }
    NSMutableArray *unique = [NSMutableArray array];
    for (NSString *l in lines) if (![seen containsObject:l]) { [seen addObject:l]; [unique addObject:l]; }
    lines = unique;
    if (lines.count == 0) return @"(nothing found)\n";
    NSUInteger max = 80;
    NSArray *shown = lines.count > max ? [lines subarrayWithRange:NSMakeRange(lines.count - max, max)] : lines;
    NSString *body = [[shown componentsJoinedByString:@"\n"] stringByAppendingString:@"\n"];
    if (lines.count > max) body = [NSString stringWithFormat:@"(%lu earlier ones left out)\n%@", (unsigned long)(lines.count - max), body];
    return body;
}

#pragma mark Short paths

/// Each long path as its short name, longest first; both /private/var and /var spellings.
static NSArray<NSArray<NSString *> *> *EKPathNames(void)
{
    NSMutableArray *names = [NSMutableArray array];
    void (^add)(NSString *, NSString *) = ^(NSString *path, NSString *name) {
        if (path.length < 8) return;
        [names addObject:@[ path, name ]];
        if ([path hasPrefix:@"/private/"]) [names addObject:@[ [path substringFromIndex:8], name ]];
        else if ([path hasPrefix:@"/var/"]) [names addObject:@[ [@"/private" stringByAppendingString:path], name ]];
    };
    if (EKPaths.jbroot) add(EKPaths.jbroot, @"$JB");
    add(EKPaths.base, @"$E");
    add(EKPaths.home, @"~");
    [names sortUsingComparator:^NSComparisonResult(NSArray *a, NSArray *b) {
        return [@([b[0] length]) compare:@([a[0] length])];
    }];
    return names;
}

static NSString *EKShortPaths(NSString *text)
{
    NSMutableString *s = [text mutableCopy];
    for (NSArray *pair in EKPathNames()) [s replaceOccurrencesOfString:pair[0] withString:pair[1] options:0 range:NSMakeRange(0, s.length)];
    return s;
}

#pragma mark Sections

+ (NSString *)tailsOf:(NSString *)prefix each:(NSUInteger)bytes
{
    NSMutableString *s = [NSMutableString string];
    NSArray *names = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:EKPaths.logs error:nil] sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *n in names) {
        if (![n hasPrefix:prefix]) continue;
        NSString *t = EKTail([EKPaths.logs stringByAppendingPathComponent:n], bytes);
        if ([prefix isEqualToString:@"app-"]) t = EKWithoutNSLogCopies(t ?: @"");
        [s appendFormat:@"--- %@\n%@\n", n, t.length ? EKCollapseRepeats(t) : @"(empty)"];
    }
    return s.length ? s : nil;
}

// Tweak settings written to the shared preferences (rootfs/var/mobile/Library/Preferences): whether a
// tweak's settings app wrote what SpringBoard should read.
+ (NSString *)sharedPreferences
{
    NSString *dir = [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile/Library/Preferences"];
    NSMutableString *out = [NSMutableString string];
    for (NSString *name in [[NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)]) {
        if (![name.pathExtension isEqualToString:@"plist"] || [name hasPrefix:@"com.apple."]) continue;
        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:name]];
        NSString *text = d ? d.description : @"(not a dictionary)";
        if (text.length > 1500) text = [[text substringToIndex:1500] stringByAppendingString:@" …"];
        [out appendFormat:@"--- %@\n%@\n", name, text];
    }
    return out.length ? out : @"(none)\n";
}

+ (NSString *)guestChecks
{
    // EK_LOG_QUIET: its own processes stay out of kernel.log / guest.log (they used to be most of
    // both). The virtual packages (gsc.*, cy+*: the device's capabilities, ~300 of them) and the
    // listing of every app bundle's files are left out: they never told anything.
    NSString *script =
        @"export EK_LOG_QUIET=1; "
         "echo '--- id'; id; echo '--- uname'; uname -a; echo \"--- PATH=$PATH HOME=$HOME pwd=$(pwd)\"; "
         "echo '--- pipes and subshells'; echo hi | cat; echo \"sub: $(echo inner)\"; (echo grouped) | tr a-z A-Z; "
         "for i in 1 2 3; do printf '%s ' \"$(basename /x/y$i)\"; done; echo; "
         "ls /usr/bin | head -3 | while read f; do echo \"loop: $(basename \"$f\")\"; done; "
         "sh -c 'exit 3'; echo \"exit status: $?\"; "
         "echo '--- ls /'; ls -la / 2>&1 | head -40; "
         "echo '--- /Applications'; ls /Applications 2>&1; "
         "echo '--- dpkg --audit (virtual packages left out)'; dpkg --audit 2>&1 | grep -v -e ' virtual ' -e '^ firmware ' | head -20; "
         "echo '--- packages (gsc.* and cy+* left out)'; dpkg-query -W -f='${Package} ${Version}\\n' 2>&1 | grep -v -e '^gsc\\.' -e '^cy+' | tr '\\n' ' '; echo; "
         "echo '--- apt sources'; ls /etc/apt/sources.list.d 2>&1; "
         "echo '--- launchctl list'; launchctl list 2>&1; "
         "echo '--- tweaks'; ls /usr/lib/TweakInject 2>&1 | head -40; "
         "echo '--- login'; ls -la /usr/bin/login /usr/bin/sudo 2>&1; ls /etc/pam.d 2>&1 | tr '\\n' ' '; echo; "
         "echo '--- alternatives (awk/vi) and links that lead nowhere'; ls -la /usr/bin/awk /etc/alternatives/awk 2>&1; "
         "for f in /usr/bin/awk /usr/bin/nawk /usr/bin/vi /usr/bin/editor /etc/alternatives/*; do [ -e \"$f\" ] || echo \"leads nowhere: $f -> $(readlink \"$f\")\"; done; "
         "echo '--- df'; df -h / 2>&1 | tail -2; ls -la /bin/df /usr/bin/df /bin/sh /usr/bin/zsh /usr/bin/apt-key 2>&1; "
         "echo '--- apps'; ls -la /Applications 2>&1 | head -20; "
         "echo '--- LaunchDaemons'; ls -la /Library/LaunchDaemons 2>&1; "
         "echo '--- newest maintainer scripts'; for f in $(ls -t /Library/dpkg/info/*.postinst /Library/dpkg/info/*.preinst /Library/dpkg/info/*.extrainst_ 2>/dev/null | head -6); do echo \"== $f\"; head -60 \"$f\"; done";
    return [EKKernel.shared runCommand:@[ @"/bin/sh", @"-c", script ] timeout:45];
}

// What of iOS's own SpringBoard code loads in a guest (the plan in CLAUDE.md §4.9): one framework per
// process (EscapistWidgetHost --probe-framework), so a crash takes only that process down.
+ (NSString *)frameworkProbes
{
    NSString *exe = [EKPaths.springBoardBundle stringByAppendingPathComponent:@"WidgetHost/EscapistWidgetHost"];
    // X_OK is denied in the container. Like WGHostConnection, let the guest loader decide.
    struct stat st = {0};
    int err = stat(exe.fileSystemRepresentation, &st) ? errno : 0;
    NSString *state = [NSString stringWithFormat:@"widget host: %@ stat=%d exists=%@ mode=%06o\n",
                       exe, err, err ? (err == ENOENT ? @"no" : @"unknown") : @"yes", st.st_mode];
    if (err || !S_ISREG(st.st_mode)) return state;
    NSString *pf = @"/System/Library/PrivateFrameworks";
    NSArray<NSArray<NSString *> *> *probes = @[
        @[ [pf stringByAppendingPathComponent:@"SpringBoardFoundation.framework/SpringBoardFoundation"], @"SBFWallpaperView", @"SBFStaticWallpaperView" ],
        @[ [pf stringByAppendingPathComponent:@"FrontBoard.framework/FrontBoard"], @"FBSceneManager", @"FBProcessManager", @"FBSystemApp" ],
        @[ [pf stringByAppendingPathComponent:@"SpringBoardUI.framework/SpringBoardUI"] ],
        @[ [pf stringByAppendingPathComponent:@"SpringBoard.framework/SpringBoard"], @"SpringBoard", @"SBApplicationController",
           @"SBIconController", @"SBHomeScreenViewController", @"SBFluidSwitcherViewController", @"SBMainSwitcherControllerCoordinator",
           @"SBWallpaperController", @"SBTodayViewController", @"SBSpotlightMultiplexingViewController" ],
    ];
    NSMutableString *out = [state mutableCopy];
    for (NSArray<NSString *> *probe in probes) {
        NSMutableArray *argv = [NSMutableArray arrayWithObjects:exe, @"--probe-framework", nil];
        [argv addObjectsFromArray:probe];
        [out appendString:[EKKernel.shared runCommand:argv timeout:30]];
    }
    return out;
}

// Disk use in Escapist's container ("Documents & Data" in iOS's storage settings), largest first:
// the container's folders, then the jbroot's, var's and the guest apps' data containers.
static unsigned long long EKAllocated(NSURL *url)
{
    unsigned long long total = 0;
    NSNumber *v = nil;
    if ([url getResourceValue:&v forKey:NSURLTotalFileAllocatedSizeKey error:nil] && v) total += v.unsignedLongLongValue;
    NSNumber *isDir = nil;
    [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
    if (!isDir.boolValue) return total;
    NSDirectoryEnumerator *e = [NSFileManager.defaultManager enumeratorAtURL:url includingPropertiesForKeys:@[ NSURLTotalFileAllocatedSizeKey ]
                                                                     options:0 errorHandler:nil];
    for (NSURL *u in e) {
        if ([u getResourceValue:&v forKey:NSURLTotalFileAllocatedSizeKey error:nil] && v) total += v.unsignedLongLongValue;
    }
    return total;
}

static void EKSizesOf(NSMutableString *out, NSString *title, NSString *dir, NSUInteger max)
{
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSArray *> *rows = [NSMutableArray array];
    unsigned long long total = 0;
    for (NSString *n in [fm contentsOfDirectoryAtPath:dir error:nil]) {
        NSString *p = [dir stringByAppendingPathComponent:n];
        NSDictionary *a = [fm attributesOfItemAtPath:p error:nil];
        if ([a.fileType isEqualToString:NSFileTypeSymbolicLink]) continue;
        unsigned long long size = EKAllocated([NSURL fileURLWithPath:p]);
        total += size;
        NSString *name = n;
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:[p stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"]];
        if ([meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class]) name = meta[@"MCMMetadataIdentifier"];
        [rows addObject:@[ @(size), name ]];
    }
    [rows sortUsingComparator:^NSComparisonResult(NSArray *a, NSArray *b) { return [b[0] compare:a[0]]; }];
    [out appendFormat:@"%@: %.1f MB\n", title, total / 1048576.0];
    NSUInteger shown = 0;
    for (NSArray *r in rows) {
        if (shown++ >= max || [r[0] unsignedLongLongValue] < 1024 * 1024) break;
        [out appendFormat:@"  %8.1f MB  %@\n", [r[0] unsignedLongLongValue] / 1048576.0, r[1]];
    }
}

+ (NSString *)storage
{
    NSMutableString *out = [NSMutableString string];
    EKSizesOf(out, @"Library/Escapist", EKPaths.base, 10);
    NSString *jb = EKPaths.jbroot;
    if (jb) {
        EKSizesOf(out, @"jbroot", jb, 10);
        EKSizesOf(out, @"jbroot/var", [jb stringByAppendingPathComponent:@"var"], 8);
        EKSizesOf(out, @"jbroot/var/mobile/Library", [jb stringByAppendingPathComponent:@"var/mobile/Library"], 8);
        EKSizesOf(out, @"jbroot/Library", [jb stringByAppendingPathComponent:@"Library"], 8);
        EKSizesOf(out, @"jbroot/Applications", [jb stringByAppendingPathComponent:@"Applications"], 12);
    }
    EKSizesOf(out, @"apps' data", [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile/Containers/Data/Application"], 12);
    return out;
}

+ (NSString *)collect
{
    NSMutableString *body = [NSMutableString string];
    EKSection(body, @"certificate", EKSigner.shared.hasCertificate ? EKSigner.shared.certificateSummary : @"not imported");
    NSDictionary *info = EKInstaller.installInfo;
    EKSection(body, @"bootstrap", info ? info.description : (EKPaths.jbroot ? [@"jbroot without install record: " stringByAppendingString:EKPaths.jbroot] : @"not installed"));
    EKSection(body, @"storage", [self storage]);
    EKSection(body, @"processes", EKKernel.shared.processTable);
    EKSection(body, @"launchd", EKLaunchd.shared.status);
    EKSection(body, @"terminals", EKTTYs.shared.status);
    NSMutableString *apps = [NSMutableString string];
    for (EKApp *a in EKApps.shared.apps) [apps appendFormat:@"%@  %@  %@\n", a.bundleID, a.name, a.path.lastPathComponent];
    EKSection(body, @"apps", apps);
    EKSection(body, @"tweak settings (shared preferences)", [self sharedPreferences]);
    if (EKInstaller.isInstalled && EKSigner.shared.hasCertificate) EKSection(body, @"inside the jbroot", [self guestChecks]);
    if (EKInstaller.isInstalled && EKSigner.shared.hasCertificate) EKSection(body, @"iOS's SpringBoard code in a process of its own", [self frameworkProbes]);
    EKSection(body, @"kernel.log", EKCollapseRepeats(EKTail([EKPaths.logs stringByAppendingPathComponent:@"kernel.log"], 160 * 1024)));
    EKSection(body, @"guest.log", EKCollapseRepeats(EKTail([EKPaths.logs stringByAppendingPathComponent:@"guest.log"], 160 * 1024)));
    EKSection(body, @"install.log", EKTail(EKInstaller.installLogPath, 64 * 1024));
    EKSection(body, @"daemons", [self tailsOf:@"daemon-" each:12 * 1024]);
    EKSection(body, @"apps' output (stdout/stderr, without NSLog)", [self tailsOf:@"app-" each:12 * 1024]);
    NSString *widgets = [EKPaths.rootfs stringByAppendingPathComponent:@"var/mobile/Library/Caches/Widgets"];
    EKSection(body, @"widgets (runtime.txt)", EKCollapseRepeats(EKTail([widgets stringByAppendingPathComponent:@"runtime.txt"], 96 * 1024)));
    EKSection(body, @"widget hosts' stderr", EKSummarizeDuplicateClasses(EKTail([widgets stringByAppendingPathComponent:@"hosts-stderr.txt"], 32 * 1024)));

    NSString *shortBody = EKShortPaths(body);
    NSMutableString *out = [NSMutableString string];
    struct utsname u;
    uname(&u);
    NSString *build = [NSBundle.mainBundle objectForInfoDictionaryKey:@"EKBuildID"] ?: @"dev";
    [out appendFormat:@"Escapist build %@\n%@\n%s %s, iOS %@\n", build, [NSDate date], u.machine, u.release, UIDevice.currentDevice.systemVersion];
    NSMutableString *legend = [NSMutableString string];
    for (NSArray *pair in EKPathNames()) {
        if ([pair[0] hasPrefix:@"/private/"]) continue;   // one spelling is enough
        [legend appendFormat:@"%@ = %@\n", pair[1], pair[0]];
    }
    EKSection(out, @"paths", legend);
    EKSection(out, @"problems (from all the logs below)", EKProblems(shortBody));
    [out appendString:shortBody];

    NSString *path = [EKPaths.logs stringByAppendingPathComponent:@"diagnostics.txt"];
    [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return out;
}

@end
