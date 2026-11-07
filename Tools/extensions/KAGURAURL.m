#import "../../Sources/Runtime/KAGURAURLAPI.h"
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <unistd.h>

static void KGURLLog(NSString *format, ...) {
    va_list args; va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    const char *tmp = getenv("TMPDIR"); if (!tmp) return;
    char path[512]; snprintf(path, sizeof(path), "%s/kagura-url.log", tmp);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    NSString *line = [message stringByAppendingString:@"\n"];
    write(fd, line.UTF8String, line.length); close(fd);
}

static NSString *KGURLQuery(NSURLComponents *components, NSString *name) {
    for (NSURLQueryItem *item in components.queryItems)
        if ([item.name isEqualToString:name]) return item.value;
    return nil;
}

static BOOL KGURLHandle(NSString *action, NSURLComponents *components) {
    if (!action.length) return NO;
    KGURLLog(@"[url-ext] action=%@", action);
    if ([action isEqualToString:@"wallpaper"]) {
        NSString *source = KGURLQuery(components, @"source");
        if (source.length) KAGURAImportWallpaper(source);
        KAGURAReloadWallpaper();
        return YES;
    }
    if ([action isEqualToString:@"live-wallpaper"]) {
        NSString *source = KGURLQuery(components, @"source");
        if (source.length && KAGURAImportLiveWallpaper(source)) KAGURAReloadWallpaper();
        return YES;
    }
    if ([action isEqualToString:@"repair-dpkg"]) {
        int repaired = KAGURARepairPackages();
        KGURLLog(@"[url-ext] repair repaired=%d", repaired);
        return YES;
    }
    if ([action isEqualToString:@"dpkg-configure"]) {
        KAGURARunDpkgConfigure();
        return YES;
    }
    if ([action isEqualToString:@"tweaks-reset"]) {
        KAGURAResetTweaks();
        return YES;
    }
    return NO;
}

static const KAGURAURLAPI gURLAPI = {
    .version = 1,
    .handle = KGURLHandle,
};

const KAGURAURLAPI *kagura_url_api(void) {
    return &gURLAPI;
}
