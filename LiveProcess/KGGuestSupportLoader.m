#import "KGGuestSupportLoader.h"
#import "../Sources/Runtime/KGSupportLibrary.h"
#import <objc/runtime.h>
#import <dlfcn.h>
#import <stdlib.h>
#import <string.h>

extern void KGGuestLogf(const char *format, ...) __attribute__((format(printf, 1, 2)));

typedef struct {
    char *name;
    char *path;
} KGSupportClass;
static KGSupportClass *gClasses;
static NSUInteger gClassCount;
static objc_hook_getClass gPreviousClassHook;
static _Thread_local BOOL gResolving;
static NSString *gGuestPath;
@interface NSBundle (KGGuestSupport)
- (instancetype)kg_support_initWithPath:(NSString *)path __attribute__((objc_method_family(init)));
@end
@implementation NSBundle (KGGuestSupport)
- (instancetype)kg_support_initWithPath:(NSString *)path {
    NSString *staged = KGStagedPreferenceBundlePath(path, gGuestPath);
    if (staged && [NSFileManager.defaultManager fileExistsAtPath:staged]) path = staged;
    return [self kg_support_initWithPath:path];
}
@end

static BOOL KGResolveSupportClass(const char *name, Class *outClass) {
    if (gPreviousClassHook && gPreviousClassHook(name, outClass)) return YES;
    if (gResolving) return NO;
    // No Foundation calls while resolving: class lookup can itself be reentrant
    // during constructors and Objective-C initialization.
    for (NSUInteger i = 0; i < gClassCount; i++) {
        if (strcmp(name, gClasses[i].name)) continue;
        gResolving = YES;
        @try {
            void *handle = dlopen(gClasses[i].path, RTLD_NOW | RTLD_GLOBAL);
            if (!handle) {
                KGGuestLogf("support: load failed %s: %s", gClasses[i].path, dlerror());
                return NO;
            }
            size_t length = strlen(name) + sizeof("OBJC_CLASS_$_");
            char *symbol = malloc(length);
            if (!symbol) return NO;
            snprintf(symbol, length, "OBJC_CLASS_$_%s", name);
            Class result = (__bridge Class)dlsym(handle, symbol);
            free(symbol);
            if (!result) return NO;
            *outClass = result;
            KGGuestLogf("support: resolved %s from %s", name, gClasses[i].path);
            return YES;
        } @finally {
            gResolving = NO;
        }
    }
    return NO;
}

void KGGuestSupportLoaderStart(NSString *guestPath) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!guestPath.length) return;
        NSString *root = guestPath.stringByResolvingSymlinksInPath;
        NSFileManager *fm = NSFileManager.defaultManager;
        NSMutableDictionary<NSString *, NSString *> *providers = [NSMutableDictionary dictionary];
        NSMutableSet *ambiguous = [NSMutableSet set];
        // Support directories are host-packaged dependencies, not tweak injection
        // roots. Index exports without running constructors. Duplicate providers
        // fail closed instead of selecting an arbitrary implementation.
        for (NSString *entry in [[fm contentsOfDirectoryAtPath:root error:nil]
                                  sortedArrayUsingSelector:@selector(compare:)]) {
            if (![entry hasSuffix:@"Support"]) continue;
            NSString *directory = [root stringByAppendingPathComponent:entry];
            for (NSString *relative in [fm enumeratorAtPath:directory]) {
                if (![relative.pathExtension isEqualToString:@"dylib"]) continue;
                if ([relative containsString:@".disabled"]) continue;
                NSString *path = [[directory stringByAppendingPathComponent:relative]
                    stringByResolvingSymlinksInPath];
                if (![path hasPrefix:[root stringByAppendingString:@"/"]]) continue;
                NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
                for (NSString *name in KGSupportLibraryClasses(data)) {
                    if (providers[name] && ![providers[name] isEqualToString:path]) [ambiguous addObject:name];
                    else providers[name] = path;
                }
            }
        }
        [providers removeObjectsForKeys:ambiguous.allObjects];
        gClasses = calloc(providers.count, sizeof(KGSupportClass));
        if (!gClasses) return;
        for (NSString *name in [providers.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
            char *className = strdup(name.UTF8String);
            char *path = strdup(providers[name].fileSystemRepresentation);
            if (!className || !path) { free(className); free(path); continue; }
            gClasses[gClassCount++] = (KGSupportClass){ className, path };
        }
        gGuestPath = [guestPath copy];
        Method method = class_getInstanceMethod(NSBundle.class, @selector(initWithPath:));
        Method replacement = class_getInstanceMethod(NSBundle.class, @selector(kg_support_initWithPath:));
        if (method && replacement) method_exchangeImplementations(method, replacement);
        objc_setHook_getClass(KGResolveSupportClass, &gPreviousClassHook);
        KGGuestLogf("support: indexed %lu class exports (%lu ambiguous)",
            (unsigned long)gClassCount, (unsigned long)ambiguous.count);
    });
}
