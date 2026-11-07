#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <unistd.h>

static void KGPkgLog(const char *format, ...) {
    va_list args; va_start(args, format);
    char line[1024];
    int n = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (n < 0) return;
    const char *tmp = getenv("TMPDIR"); if (!tmp) return;
    char path[512]; snprintf(path, sizeof(path), "%s/kagura-package.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, line, (size_t)n); write(fd, "\n", 1); close(fd);
}


static int kagura_clear_dpkg_update_journal(void);
int kagura_repair_half_installed_packages(void) {
    KGPkgLog("[package-ext] repair request");
    NSString *root = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *statusPath = [root stringByAppendingPathComponent:@"var/lib/dpkg/status"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *readError = nil;
    NSString *text = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:&readError];
    if (!text.length) {
        KGPkgLog("[dpkg-repair] cannot read status: %s", (readError.localizedDescription ?: @"empty").UTF8String);
        return 0;
    }
    NSArray<NSString *> *stanzas = [text componentsSeparatedByString:@"\n\n"];
    NSMutableArray<NSString *> *updatedStanzas = [NSMutableArray arrayWithCapacity:stanzas.count];
    NSMutableArray<NSString *> *repaired = [NSMutableArray array];
    for (NSString *stanza in stanzas) {
        NSArray<NSString *> *lines = [stanza componentsSeparatedByString:@"\n"];
        NSString *package = nil;
        NSString *status = nil;
        for (NSString *line in lines) {
            if ([line hasPrefix:@"Package: "]) package = [line substringFromIndex:9];
            else if ([line hasPrefix:@"Status: "]) status = [line substringFromIndex:8];
        }
        BOOL hasConfigVersion = NO;
        for (NSString *line in lines)
            if ([line hasPrefix:@"Config-Version:"]) { hasConfigVersion = YES; break; }
        // Config-Version is only valid while dpkg still has to configure the
        // package. A previous repair that marked half-configured packages as
        // installed left the field behind, and dpkg then refuses to parse the
        // whole status file.
        if ([status isEqualToString:@"install ok installed"] && hasConfigVersion) {
            NSMutableArray<NSString *> *clean = [NSMutableArray arrayWithCapacity:lines.count];
            for (NSString *line in lines)
                if (![line hasPrefix:@"Config-Version:"]) [clean addObject:line];
            [updatedStanzas addObject:[clean componentsJoinedByString:@"\n"]];
            continue;
        }
        BOOL broken = status && ([status containsString:@"half-installed"] ||
            [status containsString:@"reinstreq"]);
        if (!broken || !package.length) {
            [updatedStanzas addObject:stanza];
            continue;
        }
        NSString *listPath = [root stringByAppendingPathComponent:
            [NSString stringWithFormat:@"var/lib/dpkg/info/%@.list", package]];
        NSString *list = [NSString stringWithContentsOfFile:listPath encoding:NSUTF8StringEncoding error:nil];
        BOOL hasPayload = NO;
        if (list.length) {
            for (NSString *entry in [list componentsSeparatedByString:@"\n"]) {
                if (!entry.length) continue;
                NSString *relative = entry;
                if ([relative hasPrefix:@"/var/jb/"]) relative = [relative substringFromIndex:8];
                else if ([relative hasPrefix:@"/"]) relative = [relative substringFromIndex:1];
                if (!relative.length) continue;
                if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:relative]]) {
                    hasPayload = YES;
                    break;
                }
            }
        }
        if (!hasPayload) {
            KGPkgLog("[dpkg-repair] skipped %s (no file list or payload)", package.UTF8String);
            [updatedStanzas addObject:stanza];
            continue;
        }
        NSMutableArray<NSString *> *newLines = [NSMutableArray arrayWithCapacity:lines.count];
        for (NSString *line in lines) {
            if ([line hasPrefix:@"Status: "] && ([line containsString:@"half-installed"] ||
                [line containsString:@"reinstreq"]))
                [newLines addObject:@"Status: install ok installed"];
            else if (![line hasPrefix:@"Config-Version:"])
                [newLines addObject:line];
        }
        [updatedStanzas addObject:[newLines componentsJoinedByString:@"\n"]];
        [repaired addObject:package];
    }
    if (!repaired.count) {
        KGPkgLog("[dpkg-repair] no half-installed packages need repair");
        kagura_clear_dpkg_update_journal();
        return 0;
    }
    NSString *output = [updatedStanzas componentsJoinedByString:@"\n\n"];
    if ([text hasSuffix:@"\n"] && ![output hasSuffix:@"\n"]) output = [output stringByAppendingString:@"\n"];
    NSError *writeError = nil;
    if (![output writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:&writeError]) {
        KGPkgLog("[dpkg-repair] write failed: %s", (writeError.localizedDescription ?: @"unknown").UTF8String);
        return 0;
    }
    KGPkgLog("[dpkg-repair] repaired %lu: %s", (unsigned long)repaired.count,
        [[repaired componentsJoinedByString:@","] UTF8String]);
    kagura_clear_dpkg_update_journal();
    return (int)repaired.count;
}

// A killed dpkg leaves status fragments in var/lib/dpkg/updates. apt then
// refuses every install with "dpkg was interrupted". Once the payload and file
// list exist, the fragments are stale; move them aside so dpkg's audit is clean.
static int kagura_clear_dpkg_update_journal(void) {
    NSString *root = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSString *updates = [root stringByAppendingPathComponent:@"var/lib/dpkg/updates"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:updates error:nil];
    if (!entries.count) return 0;
    NSMutableArray<NSString *> *removable = [NSMutableArray array];
    for (NSString *name in entries) {
        if ([name isEqualToString:@"tmp.i"]) { [removable addObject:name]; continue; }
        BOOL numeric = name.length > 0;
        for (NSUInteger i = 0; i < name.length; i++) {
            unichar c = [name characterAtIndex:i];
            if (c < '0' || c > '9') { numeric = NO; break; }
        }
        if (!numeric) continue;
        NSString *text = [NSString stringWithContentsOfFile:
            [updates stringByAppendingPathComponent:name] encoding:NSUTF8StringEncoding error:nil];
        NSString *package = nil;
        for (NSString *line in [text componentsSeparatedByString:@"\n"])
            if ([line hasPrefix:@"Package: "]) { package = [line substringFromIndex:9]; break; }
        if (!package.length) continue;
        NSString *list = [NSString stringWithContentsOfFile:[root stringByAppendingPathComponent:
            [NSString stringWithFormat:@"var/lib/dpkg/info/%@.list", package]]
            encoding:NSUTF8StringEncoding error:nil];
        BOOL hasPayload = NO;
        for (NSString *entry in [list componentsSeparatedByString:@"\n"]) {
            if (!entry.length) continue;
            NSString *relative = entry;
            if ([relative hasPrefix:@"/var/jb/"]) relative = [relative substringFromIndex:8];
            else if ([relative hasPrefix:@"/"]) relative = [relative substringFromIndex:1];
            if (relative.length && [fm fileExistsAtPath:[root stringByAppendingPathComponent:relative]]) {
                hasPayload = YES;
                break;
            }
        }
        if (hasPayload) [removable addObject:name];
    }
    // If any fragment is not provably stale, leave the whole journal alone.
    if (removable.count != entries.count) {
        KGPkgLog("[dpkg-repair] leaving %lu update fragment(s) intact",
            (unsigned long)(entries.count - removable.count));
        return 0;
    }
    NSString *backup = [root stringByAppendingPathComponent:
        [NSString stringWithFormat:@"var/lib/dpkg/updates.kagura-backup-%ld",
            (long)[NSDate date].timeIntervalSince1970]];
    [fm createDirectoryAtPath:backup withIntermediateDirectories:YES attributes:nil error:nil];
    int moved = 0;
    for (NSString *name in removable) {
        NSString *from = [updates stringByAppendingPathComponent:name];
        NSString *to = [backup stringByAppendingPathComponent:name];
        if ([fm moveItemAtPath:from toPath:to error:nil]) moved++;
    }
    KGPkgLog("[dpkg-repair] cleared %d stale update fragment(s)", moved);
    return moved;
}
