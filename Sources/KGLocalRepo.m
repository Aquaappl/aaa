#import "KGLocalRepo.h"

static NSString *KGRepoSignature(NSString *path) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *root = [fm attributesOfItemAtPath:path error:nil];
    if (!root) return nil;
    unsigned long long files = 0, total = 0, newest = 0;
    for (NSString *relative in [fm enumeratorAtPath:path]) {
        NSDictionary *attributes = [fm attributesOfItemAtPath:
            [path stringByAppendingPathComponent:relative] error:nil];
        if (!attributes) continue;
        files++;
        total += [attributes[NSFileSize] unsignedLongLongValue];
        newest = MAX(newest, (unsigned long long)[attributes[NSFileModificationDate] timeIntervalSince1970]);
    }
    return [NSString stringWithFormat:@"%llu-%llu-%llu", files, total, newest];
}

void KGLocalRepoStage(void) {
    NSString *hostBundle = NSBundle.mainBundle.bundlePath;
    NSString *source = [hostBundle stringByAppendingPathComponent:@"KaguraRepo"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:[source stringByAppendingPathComponent:@"Packages"]]) return;

    NSString *documents = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    NSString *bindfs = [documents stringByAppendingPathComponent:@"bindfs"];
    NSString *destination = [bindfs stringByAppendingPathComponent:@"var/jb/var/local/kagura-repo"];
    NSString *stampPath = [bindfs stringByAppendingPathComponent:@"var/jb/var/local/.kagura-repo-stamp"];
    NSString *signature = KGRepoSignature(source);
    NSString *oldSignature = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    if (![fm fileExistsAtPath:[destination stringByAppendingPathComponent:@"Packages"]] ||
        ![signature isEqualToString:oldSignature]) {
        [fm createDirectoryAtPath:destination.stringByDeletingLastPathComponent
            withIntermediateDirectories:YES attributes:nil error:nil];
        [fm removeItemAtPath:destination error:nil];
        NSError *error = nil;
        if ([fm copyItemAtPath:source toPath:destination error:&error]) {
            [signature writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            NSLog(@"[repo] staged local repository at %@", destination);
        } else {
            NSLog(@"[repo] stage failed: %@", error.localizedDescription);
            return;
        }
    }

    NSString *sources = [bindfs stringByAppendingPathComponent:@"var/jb/etc/apt/sources.list.d/kagura-local.sources"];
    [fm createDirectoryAtPath:sources.stringByDeletingLastPathComponent
        withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *contents =
        @"Types: deb\n"
         "URIs: file:/var/jb/var/local/kagura-repo\n"
         "Suites: ./\n"
         "Components:\n";
    [contents writeToFile:sources atomically:YES encoding:NSUTF8StringEncoding error:nil];
}
