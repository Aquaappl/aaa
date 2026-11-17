//
//  KGSpringBoardCompat.m
//  KAGURA
//
//  Built as Extensions/substrate/KGSpringBoardCompat.dylib and linked in place
//  of SpringBoard.framework for tweaks that bind classes iOS 27 removed. dyld
//  resolves a tweak's _OBJC_CLASS_$_<name> against the library named in its
//  load command, so the class has to live in an image that provides that name.
//  The tweak's own copy of the library is a symlink to this file.
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>

@interface SBSceneManagerCoordinator : NSObject
+ (instancetype)sharedInstance;
- (id)mainDisplaySceneManager;
@end

@implementation SBSceneManagerCoordinator
+ (instancetype)sharedInstance {
    static id shared = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ shared = [self new]; });
    return shared;
}
// CircleApps asks the coordinator for the display scene manager and builds its
// launcher from that object's scene list. A plain object keeps the tweak's
// initialization running instead of unwinding on a nil message.
- (id)mainDisplaySceneManager {
    static id manager = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ manager = [NSObject new]; });
    return manager;
}
@end

// SpringBoard's application registry. Tweaks only need the class to exist and
// answer the lookups they make; returning nil means "no such application".
@interface SBApplicationController : NSObject
+ (instancetype)sharedInstance;
- (id)applicationWithBundleIdentifier:(NSString *)bundleIdentifier;
- (id)applicationWithDisplayIdentifier:(NSString *)displayIdentifier;
- (NSArray *)allApplications;
- (NSArray *)allInstalledApplications;
- (NSArray *)applications;
@end

@implementation SBApplicationController
+ (instancetype)sharedInstance {
    static id shared = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ shared = [self new]; });
    return shared;
}
// CircleApps builds its launcher from this list; an empty answer leaves the
// overlay with nothing to show. Ask the host's home model for the same apps
// the SpringBoard icons are built from.
- (NSArray *)applications {
    Class local = NSClassFromString(@"KGLocalApplicationInfoController");
    if (!local) return @[];
    id controller = [local new];
    SEL selector = sel_registerName("allApplications");
    if (![controller respondsToSelector:selector]) return @[];
    return ((NSArray *(*)(id, SEL))objc_msgSend)(controller, selector) ?: @[];
}
- (NSArray *)allApplications { return self.applications; }
- (NSArray *)allInstalledApplications { return self.applications; }
- (id)applicationWithBundleIdentifier:(NSString *)bundleIdentifier {
    for (id app in self.applications) {
        @try {
            NSString *identifier = ((NSString *(*)(id, SEL))objc_msgSend)(app, sel_registerName("bundleIdentifier"));
            if ([identifier isEqualToString:bundleIdentifier]) return app;
        } @catch (NSException *exception) {}
    }
    return nil;
}
- (id)applicationWithDisplayIdentifier:(NSString *)displayIdentifier {
    return [self applicationWithBundleIdentifier:displayIdentifier];
}
@end
