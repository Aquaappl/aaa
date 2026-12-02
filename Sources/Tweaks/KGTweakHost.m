#define _XOPEN_SOURCE 700
// Tweak loading and SpringBoard compatibility hosted by the KAGURA process.
#import <UIKit/UIKit.h>
#import "KGRuntime.h"
#import "KGSharedPreferencesPath.h"
#import "KGSharedPreferenceDomains.h"
#import "KGInstalledTweaks.h"
#import "KGExtension.h"
#import "KGEnvironmentStore.h"
#import "KGCSigner.h"
#import "KGHostShared.h"
#import "KGHomeGridPolicy.h"
#import "KGHomeBackgroundPolicy.h"
#import "KGCoverSheetHost.h"
#import <Foundation/Foundation.h>

#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdarg.h>
#include <signal.h>
#include <pthread.h>
#include <ucontext.h>
#include <setjmp.h>
#include <mach/mach.h>
#include <execinfo.h>
#include <fcntl.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include "../litehook/src/litehook.h"
#include <mach-o/getsect.h>
#include <libkern/OSCacheControl.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <spawn.h>
#import <os/log.h>

extern char **environ;
extern char g_last_tweak_name[128];
#import "GuestHost.h"
#import "KGStatusBar.h"
#import "KGHomeCatalogUI.h"
#import "KGBootloader.h"
#import "KGEnvironmentStore.h"
#import "KGIPAInstaller.h"
#import "KGTendiesImporter.h"
#import "KGPosterRenderer.h"

#import "KGTweakPolicy.h"
#import "KGObjCHook.h"
#import "KGHostPaths.h"
#import <notify.h>
#import "KGTweakSettings.h"
#import "KGImagePaths.h"
#import "KGNativeIconInput.h"
#import "KAGURA-Swift.h"
#import "KGLinuxRuntime.h"
#import "KGExecBridge.h"
#import "KGAPTPayload.h"
#import "KGCSigner.h"
#import "KGElfPackager.h"
#import <CommonCrypto/CommonDigest.h>

// ---- KGEllekit + SpringBoard compatibility ------------------------------------------------
static id g_sbh_icon_manager;
static id g_sbh_rfc;
static id g_sbh_model;
static int g_tweaks_loaded = 0;
static BOOL g_tweak_bundle_spoof = NO;
static BOOL g_springboard_notified = NO;

static id g_springboard_lifecycle_target;
static id (*g_sbh_original_frontmost_application)(id, SEL);
static BOOL g_sbh_front_display_ready;
static NSString *const kSBHFrontApplicationThreadKey = @"jp.amania.kagura.front-application";
static NSBundle *g_main_bundle = nil;
static NSString *(*g_orig_bundleIdentifier)(id, SEL) = NULL;
static NSString *g_tweak_process_name = nil;
static NSString *(*g_orig_processName)(id, SEL) = NULL;
static NSArray *(*g_orig_processArguments)(id, SEL) = NULL;

static Class sbh_compat_class(const char *name, Class superclass) {
    Class cls = NSClassFromString([NSString stringWithUTF8String:name]);
    if (cls) return cls;
    cls = objc_allocateClassPair(superclass ?: NSObject.class, name, 0);
    if (cls) { objc_registerClassPair(cls); CLOG("[compat] created class %s", name); }
    return cls;
}
static void sbh_add_instance_method(Class cls, SEL sel, id block, const char *types) {
    if (cls && sel && block && !class_getInstanceMethod(cls, sel))
        class_addMethod(cls, sel, imp_implementationWithBlock(block), types);
}
static void sbh_add_class_method(Class cls, SEL sel, id block, const char *types) {
    if (cls && sel && block && !class_getClassMethod(cls, sel))
        class_addMethod(object_getClass(cls), sel, imp_implementationWithBlock(block), types);
}
static NSString *sbh_bundleIdentifier(id self, SEL _cmd) {
    if (g_tweak_bundle_spoof && self == g_main_bundle) return @"com.apple.springboard";
    return g_orig_bundleIdentifier ? g_orig_bundleIdentifier(self, _cmd) : nil;
}
static void sbh_install_bundle_identity_spoof(void) {
    if (g_orig_bundleIdentifier) return;
    g_main_bundle = [NSBundle mainBundle];
    Method method = class_getInstanceMethod(NSBundle.class, sel_registerName("bundleIdentifier"));
    if (method) {
        g_orig_bundleIdentifier = (NSString *(*)(id, SEL))method_getImplementation(method);
        method_setImplementation(method, (IMP)sbh_bundleIdentifier);
        CLOG("[compat] tweak bundle identity spoof installed");
    }
}
static NSString *sbh_process_name(id self, SEL _cmd) {
    // Tweak libraries choose their hook set from the live process identity at
    // constructor time. setProcessName: alone is not reliable on iOS 27 because
    // NSProcessInfo is backed by _NSSwiftProcessInfo, so present the emulated
    // identity through the accessors callers actually use.
    if (g_tweak_process_name) return g_tweak_process_name;
    return g_orig_processName ? g_orig_processName(self, _cmd) : nil;
}
static NSArray *sbh_process_arguments(id self, SEL _cmd) {
    NSArray *original = g_orig_processArguments ? g_orig_processArguments(self, _cmd) : nil;
    if (!g_tweak_process_name) return original;
    NSMutableArray *arguments = original ? [original mutableCopy] : [NSMutableArray array];
    // Some libraries derive the executable identity from arguments[0].
    // lastPathComponent instead of processName. Present the executable path the
    // emulated process would have while leaving every other argument untouched.
    NSString *path = @"/System/Library/CoreServices/SpringBoard.app/SpringBoard";
    if (arguments.count) arguments[0] = path;
    else [arguments addObject:path];
    return arguments;
}
static void sbh_install_process_identity_spoof(void) {
    if (g_orig_processName) return;
    NSString *current = NSProcessInfo.processInfo.processName;
    NSArray *arguments = NSProcessInfo.processInfo.arguments;
    NSString *executable = arguments.count ? [arguments[0] lastPathComponent] : nil;
    Class concrete = object_getClass(NSProcessInfo.processInfo);
    if (!KGReplaceInstanceMethod(concrete, sel_registerName("processName"),
                                 (IMP)sbh_process_name, (void **)&g_orig_processName, "@@:")) {
        CLOG("[compat] process identity provider unavailable on %s", class_getName(concrete));
        return;
    }
    if (!KGReplaceInstanceMethod(concrete, sel_registerName("arguments"),
                                 (IMP)sbh_process_arguments, (void **)&g_orig_processArguments, "@@:")) {
        CLOG("[compat] process arguments provider unavailable on %s", class_getName(concrete));
    }
    g_tweak_process_name = @"SpringBoard";
    CLOG("[compat] process identity %s/%s -> SpringBoard on %s",
         current.UTF8String ?: "-", executable.UTF8String ?: "-", class_getName(concrete));
}
static id sbh_accessibility_frontmost_application(id self, SEL selector) {
    id application = NSThread.currentThread.threadDictionary[kSBHFrontApplicationThreadKey];
    return application ?: (g_sbh_original_frontmost_application ? g_sbh_original_frontmost_application(self, selector) : nil);
}
static void sbh_safe_front_display_changed(id self, SEL selector, id display) {}
void sbh_notify_front_application(id application) {
    if (!application || !g_sbh_front_display_ready || !g_springboard_lifecycle_target) return;
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ sbh_notify_front_application(application); });
        return;
    }
    SEL selector = sel_registerName("frontDisplayDidChange:");
    NSMutableDictionary *thread = NSThread.currentThread.threadDictionary;
    id previous = thread[kSBHFrontApplicationThreadKey];
    thread[kSBHFrontApplicationThreadKey] = application;
    @try {
        ((void (*)(id, SEL, id))objc_msgSend)(g_springboard_lifecycle_target, selector, application);
        CLOG("[compat] front display change delivered class=%s", class_getName(object_getClass(application)));
    } @catch (NSException *exception) {
        CLOG("[compat] front display change exception: %s", exception.reason.UTF8String ?: "-");
    } @finally {
        if (previous) thread[kSBHFrontApplicationThreadKey] = previous;
        else [thread removeObjectForKey:kSBHFrontApplicationThreadKey];
    }
}
void sbh_notify_springboard_class(void) {
    if (g_springboard_notified) return;
    g_springboard_notified = YES;
    Class cls = NSClassFromString(@"SpringBoard");
    if (!cls) { CLOG("[compat] SpringBoard class absent"); return; }
    id target = nil;
    CLOG("[compat] SpringBoard class=%s super=%s", class_getName(cls), class_getName(class_getSuperclass(cls)));
    target = class_createInstance(cls, 0);
    g_springboard_lifecycle_target = target;
    CLOG("[compat] SpringBoard instance=%p class=%s responds=%d", target,
         target ? class_getName([target class]) : "-",
         target ? (int)[target respondsToSelector:sel_registerName("applicationDidFinishLaunching:")] : 0);
    if (!target) {
        target = [UIApplication sharedApplication];
        g_springboard_lifecycle_target = target;
        CLOG("[compat] SpringBoard shared=%p class=%s responds=%d", target,
             target ? class_getName([target class]) : "-",
             target ? (int)[target respondsToSelector:sel_registerName("applicationDidFinishLaunching:")] : 0);
    }
    SEL sel = sel_registerName("applicationDidFinishLaunching:");
    if (target && [target respondsToSelector:sel]) {
        @try {
            ((void(*)(id,SEL,id))objc_msgSend)(target, sel, [UIApplication sharedApplication]);
            CLOG("[compat] SpringBoard lifecycle delivered to %s", class_getName([target class]));
        } @catch (NSException *e) { CLOG("[compat] SpringBoard lifecycle exception: %s", e.reason.UTF8String); }
    } else {
        IMP imp = class_getMethodImplementation(cls, sel);
        if (imp) {
            @try {
                ((void(*)(id,SEL,id))imp)([UIApplication sharedApplication], sel, [UIApplication sharedApplication]);
                CLOG("[compat] SpringBoard lifecycle invoked directly (%s)", class_getName(cls));
            } @catch (NSException *e) { CLOG("[compat] SpringBoard direct lifecycle exception: %s", e.reason.UTF8String); }
        }
    }
}

// A tweak that hooks applicationDidFinishLaunching: gets nothing from the
// single delivery above when it loads afterwards. Run its own implementation
// with the host hook temporarily installed as the original, so its %orig does
// not rebuild the home. Used only for tweaks that opt in (see KGTweakHost).
void sbh_deliver_springboard_launch_to_tweaks(void) {
    Class cls = NSClassFromString(@"SpringBoard");
    if (!cls) return;
    SEL selector = sel_registerName("applicationDidFinishLaunching:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method) return;
    IMP tweakHook = method_getImplementation(method);
    IMP hostHook = (IMP)dlsym(RTLD_DEFAULT, "sbh_host_springboard_launch_imp");
    if (hostHook) hostHook = ((IMP (*)(void))hostHook)();
    if (!tweakHook || !hostHook || tweakHook == hostHook) {
        CLOG("[compat] no late tweak hook on SpringBoard launch");
        return;
    }
    id target = g_springboard_lifecycle_target ?: class_createInstance(cls, 0);
    if (!target) return;
    method_setImplementation(method, hostHook);
    @try {
        ((void (*)(id, SEL, id))objc_msgSend)(target, selector, [UIApplication sharedApplication]);
        CLOG("[compat] SpringBoard launch delivered to late tweaks");
    } @catch (NSException *exception) {
        CLOG("[compat] late tweak launch exception: %s", exception.reason.UTF8String ?: "-");
    }
    method_setImplementation(method, tweakHook);
}

static void *sbh_dlopen_tweak(const char *path) {
    BOOL oldSpoof = g_tweak_bundle_spoof;
    g_tweak_bundle_spoof = YES;
    @try {
        return dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    } @finally {
        g_tweak_bundle_spoof = oldSpoof;
    }
}

void sbh_clear_tweak_pending(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSString *path = [[NSString stringWithUTF8String:home]
        stringByAppendingPathComponent:@"Documents/tweaks/.kagura_pending"];
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
}
static void sbh_install_springboard_compat(void) {
    sbh_install_bundle_identity_spoof();
    sbh_install_process_identity_spoof();
    // Install a safe original before tweaks hook the selector. SpringBoard's
    // real launch starts system services and must not run inside this host.
    Class springBoardClass = NSClassFromString(@"SpringBoard");
    Method launchMethod = class_getInstanceMethod(springBoardClass, sel_registerName("applicationDidFinishLaunching:"));
    if (launchMethod) {
        method_setImplementation(launchMethod, imp_implementationWithBlock(^(id self, id application) {}));
        CLOG("[compat] installed safe SpringBoard launch original before tweaks");
    }
    // Keep the real SpringBoard implementation out of the synthetic lifecycle.
    // Tweaks can wrap this safe original and query the frontmost guest during
    // the synchronous notification without changing normal UIKit queries.
    SEL frontSelector = sel_registerName("frontDisplayDidChange:");
    SEL accessibilitySelector = sel_registerName("_accessibilityFrontMostApplication");
    Class applicationClass = object_getClass(UIApplication.sharedApplication);
    Method frontMethod = class_getInstanceMethod(springBoardClass, frontSelector);
    Method accessibilityMethod = class_getInstanceMethod(applicationClass, accessibilitySelector);
    BOOL accessibilityReady = NO;
    if (accessibilityMethod && KGMethodSignaturesMatch(method_getTypeEncoding(accessibilityMethod), "@@:"))
        accessibilityReady = KGReplaceInstanceMethod(applicationClass, accessibilitySelector,
            (IMP)sbh_accessibility_frontmost_application, (IMP *)&g_sbh_original_frontmost_application, "@@:");
    else if (!accessibilityMethod && applicationClass)
        accessibilityReady = class_addMethod(applicationClass, accessibilitySelector,
            (IMP)sbh_accessibility_frontmost_application, "@@:");
    if (frontMethod && accessibilityReady &&
        KGMethodSignaturesMatch(method_getTypeEncoding(frontMethod), "v@:@") &&
        KGReplaceInstanceMethod(springBoardClass, frontSelector, (IMP)sbh_safe_front_display_changed, NULL, "v@:@")) {
        g_sbh_front_display_ready = YES;
        CLOG("[compat] front display guest bridge installed");
    }
    Class controller = NSClassFromString(@"SBIconController");
    BOOL created = NO;
    if (!controller) {
        controller = objc_allocateClassPair(NSObject.class, "SBIconController", 0);
        created = YES;
    }
    if (controller) {
        if (!class_getClassMethod(controller, sel_registerName("sharedInstance"))) {
            class_addMethod(object_getClass(controller), sel_registerName("sharedInstance"),
                            imp_implementationWithBlock(^id(id _self) {
                static id shared = nil;
                static dispatch_once_t once;
                dispatch_once(&once, ^{ shared = [controller new]; });
                return shared;
            }), "@@:");
        }
        struct { const char *name; const char *types; id block; } methods[] = {
            {"iconManager", "@@:", ^id(id _self) { return g_sbh_icon_manager; }},
            {"rootFolderController", "@@:", ^id(id _self) { return g_sbh_rfc; }},
            {"iconModel", "@@:", ^id(id _self) { return g_sbh_model; }},
            {"model", "@@:", ^id(id _self) { return g_sbh_model; }},
            {"rootFolder", "@@:", ^id(id _self) {
                @try { return ((id(*)(id,SEL))objc_msgSend)(g_sbh_model, sel_registerName("rootFolder")); }
                @catch (NSException *e) { return nil; }
            }},
            {"isEditing", "B@:", ^BOOL(id _self) { return sbh_editing_now(); }},
            {"setEditing:", "v@:B", ^(id _self, BOOL editing) {
                @try {
                    if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
                        ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), editing);
                } @catch (NSException *e) {}
            }},
        };
        for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
            SEL sel = sel_registerName(methods[i].name);
            if (!class_getInstanceMethod(controller, sel))
                class_addMethod(controller, sel, imp_implementationWithBlock(methods[i].block), methods[i].types);
        }
        if (created) {
            objc_registerClassPair(controller);
            CLOG("[compat] created SBIconController shim");
        } else {
            CLOG("[compat] completed SBIconController methods");
        }
    }
    Class listView = NSClassFromString(@"SBIconListView");
    if (listView && !NSClassFromString(@"SBIconList")) {
        Class legacyList = objc_allocateClassPair(listView, "SBIconList", 0);
        if (legacyList) { objc_registerClassPair(legacyList); CLOG("[compat] created SBIconList alias"); }
    }
    if (listView && !class_getInstanceMethod(listView, sel_registerName("maximumIconCount"))) {
        class_addMethod(listView, sel_registerName("maximumIconCount"), imp_implementationWithBlock(^NSUInteger(id _self) { return 24; }), "Q@:");
        CLOG("[compat] added SBIconListView maximumIconCount");
    }
    Class folderView = NSClassFromString(@"SBFolderView");
    Class rootFolderView = NSClassFromString(@"SBRootFolderView");
    const char *folderSelectors[] = {"scrollViewDidScroll:", "scrollViewWillBeginDragging:", "scrollViewDidEndDragging:willDecelerate:", "scrollViewDidEndDecelerating:", "updateVisibleColumnRangeWithTotalLists:columnsPerList:iconVisibilityHandling:", NULL};
    for (int i = 0; rootFolderView && folderSelectors[i]; i++) {
        SEL sel = sel_registerName(folderSelectors[i]);
        Method own = class_getInstanceMethod(rootFolderView, sel);
        Method base = class_getInstanceMethod(folderView, sel);
        CLOG("[compat] SBRootFolderView %s own=%d base=%d", folderSelectors[i], own != NULL, base != NULL);
    }
    for (int i = 0; folderView && folderSelectors[i]; i++) {
        SEL sel = sel_registerName(folderSelectors[i]);
        CLOG("[compat] SBFolderView %s=%d", folderSelectors[i], class_getInstanceMethod(folderView, sel) != NULL);
    }

    // ---- common SpringBoard class/method shims -------------------------------------------
    // Empty shims keep a hook installation from turning into an invalid nil-class hook.
    // Methods that the host actually routes through get real forwarding implementations.
    Class folderBackground = sbh_compat_class("SBFolderIconBackgroundView", UIView.class);
    sbh_add_instance_method(folderBackground, sel_registerName("wallpaperRelativeBounds"),
        ^CGRect(id self) { return ((UIView *)self).bounds; },
        "{CGRect={CGPoint=dd}{CGSize=dd}}@:");
    sbh_add_instance_method(folderBackground, sel_registerName("initWithDefaultSize"), ^id(id self) {
        return ((id(*)(id,SEL,CGRect))objc_msgSend)(self, sel_registerName("initWithFrame:"), CGRectZero);
    }, "@@:");
    // iOS 27 removed the folder-icon background accessors. Legacy icon layers
    // still retrieve/install one; keep per-instance storage so the accessor is
    // stable instead of raising an unrecognized-selector exception.
    Class folderImageView = NSClassFromString(@"SBFolderIconImageView");
    if (folderImageView) {
        static char folderBackgroundKey;
        sbh_add_instance_method(folderImageView, sel_registerName("backgroundView"), ^id(id self) {
            return objc_getAssociatedObject(self, &folderBackgroundKey);
        }, "@@:");
        sbh_add_instance_method(folderImageView, sel_registerName("setBackgroundView:"), ^(id self, id view) {
            objc_setAssociatedObject(self, &folderBackgroundKey, view, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }, "v@:@");
        sbh_add_instance_method(folderImageView, sel_registerName("iconBackgroundView"), ^id(id self) {
            return objc_getAssociatedObject(self, &folderBackgroundKey);
        }, "@@:");
        sbh_add_instance_method(folderImageView, sel_registerName("setIconBackgroundView:"), ^(id self, id view) {
            objc_setAssociatedObject(self, &folderBackgroundKey, view, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }, "v@:@");
    }
    Class pagedScroll = sbh_compat_class("SBPagedScrollView", UIScrollView.class);
    sbh_add_instance_method(pagedScroll, sel_registerName("currentPageIndex"), ^unsigned long long(id self) { return 0; }, "Q@:");
    sbh_add_instance_method(pagedScroll, sel_registerName("pageRelativeScrollOffset"), ^double(id self) { return 0; }, "d@:");
    sbh_add_instance_method(pagedScroll, sel_registerName("_updateCurrentPageForScrollOffset"), ^(id self) {}, "v@:");
    Class uiController = sbh_compat_class("SBUIController", NSObject.class);
    sbh_add_class_method(uiController, sel_registerName("sharedInstance"), ^id(id self) {
        static id shared = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{ shared = [uiController new]; });
        return shared;
    }, "@@:");
    sbh_add_instance_method(uiController, sel_registerName("finishLaunching"), ^(id self) {}, "v@:");
    Class dbBase = sbh_compat_class("SBDashBoardViewControllerBase", UIViewController.class);
    Class dbPresentation = sbh_compat_class("SBDashBoardPresentationViewController", dbBase);
    Class dbPage = sbh_compat_class("SBDashBoardPageViewController", dbPresentation);
    Class dbToday = sbh_compat_class("SBDashBoardTodayPageViewController", dbPage);
    Class hsToday = sbh_compat_class("SBHomeScreenTodayViewController", UIViewController.class);
    sbh_add_instance_method(dbToday, sel_registerName("viewDidLoad"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("viewDidLoad"));
    }, "v@:");
    sbh_add_instance_method(hsToday, sel_registerName("viewDidLoad"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("viewDidLoad"));
    }, "v@:");
    Class teachable = sbh_compat_class("SBDashBoardTeachableMomentsContainerView", UIView.class);
    sbh_add_instance_method(teachable, sel_registerName("_layoutControlCenterGrabber"), ^(id self) {}, "v@:");
    sbh_add_instance_method(teachable, sel_registerName("_layoutControlCenterGlyph"), ^(id self) {}, "v@:");
    sbh_add_instance_method(teachable, sel_registerName("_layoutCallToActionLabel"), ^(id self) {}, "v@:");
    Class quickActions = sbh_compat_class("SBDashBoardQuickActionsButton", UIButton.class);
    sbh_add_instance_method(quickActions, sel_registerName("layoutSubviews"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("layoutSubviews"));
    }, "v@:");
    sbh_compat_class("SBFolderIconView", NSClassFromString(@"SBIconView") ?: UIView.class);
    Class rootList = sbh_compat_class("SBRootIconListView", NSClassFromString(@"SBIconListView") ?: UIView.class);
    sbh_add_instance_method(rootList, sel_registerName("didMoveToWindow"), ^(id self) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, sel_registerName("didMoveToWindow"));
    }, "v@:");
    sbh_add_instance_method(rootList, sel_registerName("addSubview:"), ^(id self, UIView *view) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        ((void(*)(struct objc_super *, SEL, UIView *))objc_msgSendSuper)(&sup, sel_registerName("addSubview:"), view);
    }, "v@:@");
    sbh_add_instance_method(rootList, sel_registerName("gridSize"), ^KGGridSize(id self) { return (KGGridSize){0, 0}; }, "{KGGridSize=SS}@:");
    Class dockModel = sbh_compat_class("SBDockIconListModel", NSClassFromString(@"SBIconListModel") ?: NSObject.class);
    sbh_add_instance_method(dockModel, sel_registerName("gridSize"), ^KGGridSize(id self) { return (KGGridSize){4, 1}; }, "{KGGridSize=SS}@:");
    sbh_add_instance_method(dockModel, sel_registerName("setGridSize:"), ^(id self, KGGridSize grid) {}, "v@:{KGGridSize=SS}");
    sbh_add_instance_method(dockModel, sel_registerName("changeGridSize:options:"), ^(id self, KGGridSize grid, NSUInteger options) {}, "v@:{KGGridSize=SS}Q");
    // iOS 27 removed SBSceneManagerCoordinator, but tweaks still bind its class
    // symbol. The host binary exports the compatibility class itself
    // (KGSpringBoardCompat), so dyld resolves the binding without a rewrite.
    sbh_compat_class("SBSceneManagerCoordinator", NSObject.class);
    Class dbPageControl = sbh_compat_class("SBDashBoardPageControl", UIPageControl.class);
    sbh_add_instance_method(dbPageControl, sel_registerName("initWithFrame:"), ^id(id self, CGRect frame) {
        struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
        return ((id(*)(struct objc_super *, SEL, CGRect))objc_msgSendSuper)(&sup, sel_registerName("initWithFrame:"), frame);
    }, "@@:{CGRect={CGPoint=dd}{CGSize=dd}}");

    if (listView) {
        sbh_add_instance_method(listView, sel_registerName("showIconImagesFromColumn:toColumn:totalColumns:visibleIconsJitter:"),
            ^(id self, int from, int to, int total, BOOL jitter) {}, "v@:iiiB");
    }
    if (folderView) {
        sbh_add_instance_method(folderView, sel_registerName("updateVisibleColumnRangeWithTotalLists:columnsPerList:iconVisibilityHandling:"),
            ^(id self, unsigned long long lists, unsigned long long columns, long long handling) {}, "v@:QQq");
    }
    Class rootFolder = NSClassFromString(@"SBRootFolderView");
    sbh_add_instance_method(rootFolder, sel_registerName("_trailingCustomPageCount"), ^NSUInteger(id self) { return 0; }, "Q@:");
    Class wake = NSClassFromString(@"SBScreenWakeAnimationController");
    sbh_add_instance_method(wake, sel_registerName("backlightFadeDuration"), ^double(id self) { return 0.35; }, "d@:");
    if (controller) {
        sbh_add_instance_method(controller, sel_registerName("iconAllowsBadging:"), ^BOOL(id self, id icon) { return YES; }, "B@:@");
        sbh_add_instance_method(controller, sel_registerName("setIsEditing:"), ^(id self, BOOL editing) {
            @try {
                if (g_sbh_icon_manager && [g_sbh_icon_manager respondsToSelector:sel_registerName("setEditing:")])
                    ((void(*)(id,SEL,BOOL))objc_msgSend)(g_sbh_icon_manager, sel_registerName("setEditing:"), editing);
            } @catch (NSException *e) {}
        }, "v@:B");
        sbh_add_instance_method(controller, sel_registerName("isAppLibraryAllowed"), ^BOOL(id self) { return NO; }, "B@:");
        sbh_add_instance_method(controller, sel_registerName("maxIconCountForDock"), ^NSUInteger(id self) { return 4; }, "Q@:");
    }
    Class flyIn = NSClassFromString(@"SBCoverSheetIconFlyInAnimator");
    sbh_add_instance_method(flyIn, sel_registerName("_labelAlphaForFraction:"), ^double(id self, double fraction) { return 1.0; }, "d@:d");
    Class pageControl = NSClassFromString(@"SBIconListPageControl");
    sbh_add_instance_method(pageControl, sel_registerName("_indicatorViewEnabled:index:"), ^id(id self, BOOL enabled, long long index) { return nil; }, "@@:Bq");
    sbh_add_instance_method(pageControl, sel_registerName("_transitionIndicator:toEnabled:index:"), ^(id self, id indicator, BOOL enabled, long long index) {}, "v@:@Bq");
    CLOG("[compat] SpringBoard shims installed");
}

// Earlier builds declared a bundled Cephei as the installed package
// ws.hbang.common. The library is no longer bundled, so the stanza would stop apt
// from installing the real package. Drop it unless dpkg owns files for it.
static NSString *KGDpkgStatusDroppingRetiredStanzas(NSString *status, NSString *infoDirectory) {
    NSString *package = @"ws.hbang.common";
    NSFileManager *fm = NSFileManager.defaultManager;
    if ([fm fileExistsAtPath:[infoDirectory stringByAppendingPathComponent:
            [package stringByAppendingString:@".list"]]]) return status;
    NSString *header = [NSString stringWithFormat:@"Package: %@\n", package];
    NSMutableArray<NSString *> *kept = [NSMutableArray array];
    for (NSString *block in [status componentsSeparatedByString:@"\n\n"]) {
        if ([block hasPrefix:header] && [block containsString:@"Maintainer: KAGURA"]) continue;
        if ([block hasPrefix:header] && ![block containsString:@"Description:"]) continue;
        [kept addObject:block];
    }
    return [kept componentsJoinedByString:@"\n\n"];
}

static void sbh_retire_bundled_library_stanza(NSString *base) {
    NSString *dpkg = [base stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/lib/dpkg"];
    NSString *statusPath = [dpkg stringByAppendingPathComponent:@"status"];
    NSString *status = [NSString stringWithContentsOfFile:statusPath encoding:NSUTF8StringEncoding error:nil];
    if (!status.length || ![status containsString:@"Package: ws.hbang.common\n"]) return;
    NSString *cleaned = KGDpkgStatusDroppingRetiredStanzas(status, [dpkg stringByAppendingPathComponent:@"info"]);
    if ([cleaned isEqualToString:status] || KGInstalledPackagesBusy(dpkg)) return;
    [status writeToFile:[dpkg stringByAppendingPathComponent:@"status.kagura-before-retire"]
             atomically:YES encoding:NSUTF8StringEncoding error:nil];
    if ([cleaned writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:nil])
        CLOG("[compat] dropped the retired bundled-Cephei package stanza");
}

// Earlier builds bridged a bundled Cephei into the emulated root. Cephei now comes
// from the user's package sources, so remove only the links that still point into
// this app bundle; real package files and links to other targets stay untouched.
static BOOL sbh_link_targets_retired_compat(NSString *path) {
    NSString *target = [NSFileManager.defaultManager destinationOfSymbolicLinkAtPath:path error:nil];
    return target.length && ([target containsString:@"/CompatLibraries/"] || [target containsString:@"KGCephei"]);
}

static void sbh_remove_retired_compat_links(const char *home) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *base = [NSString stringWithUTF8String:home];
    sbh_retire_bundled_library_stanza(base);
    for (NSString *root in @[@"Documents/bindfs/var/jb", @"Documents/bindfs"]) {
        NSString *prefix = [base stringByAppendingPathComponent:root];
        NSString *lib = [prefix stringByAppendingPathComponent:@"usr/lib"];
        for (NSString *name in [fm contentsOfDirectoryAtPath:lib error:nil]) {
            if (![name hasPrefix:@"libCephei"] && ![name isEqualToString:@".KGCephei"]) continue;
            NSString *path = [lib stringByAppendingPathComponent:name];
            if (sbh_link_targets_retired_compat(path)) [fm removeItemAtPath:path error:nil];
        }
        NSString *frameworks = [prefix stringByAppendingPathComponent:@"Library/Frameworks"];
        for (NSString *name in [fm contentsOfDirectoryAtPath:frameworks error:nil]) {
            if (![name hasPrefix:@"Cephei"] || ![name hasSuffix:@".framework"]) continue;
            NSString *directory = [frameworks stringByAppendingPathComponent:name];
            NSString *binary = [directory stringByAppendingPathComponent:[name stringByDeletingPathExtension]];
            if (!sbh_link_targets_retired_compat(binary)) continue;
            [fm removeItemAtPath:binary error:nil];
            // The directory only held the Info.plist this code wrote.
            NSArray *rest = [fm contentsOfDirectoryAtPath:directory error:nil];
            if (rest.count == 1 && [rest[0] isEqualToString:@"Info.plist"]) [fm removeItemAtPath:directory error:nil];
        }
    }
    for (NSString *directory in @[@"Documents/bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries",
                                  @"Documents/bindfs/var/jb/Library/TweakInject",
                                  @"Documents/tweaks", @"Documents/Tweaks", @""]) {
        NSString *path = [[base stringByAppendingPathComponent:directory] stringByAppendingPathComponent:@".KGCephei"];
        if (sbh_link_targets_retired_compat(path)) [fm removeItemAtPath:path error:nil];
    }
}

static NSArray<KGExtension *> *g_extensions;

static NSArray<KGExtension *> *sbh_extensions(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSError *error = nil;
        NSString *userRoot = [NSHomeDirectory() stringByAppendingPathComponent:
            @"Documents/Library/KAGURA/Extensions/user"];
        BOOL safeMode = KGExtensionSafeModeEnabled(userRoot) || KGRGetenv("KAGURA_SAFE_MODE") != NULL;
        // User extensions are signed at load. Safe mode keeps their files but
        // skips every one of them, so a bad add-on can never block boot.
        g_extensions = KGExtensionsDiscover(
            [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Extensions"],
            safeMode ? nil : userRoot, KGExtensionHostVersion, &error);
        if (safeMode) CLOG("[ext] safe mode: user extensions disabled");
        if (!g_extensions) CLOG("[ext] discovery failed: %s", error.localizedDescription.UTF8String);
        else for (KGExtension *extension in g_extensions)
            CLOG("[ext] %s %s system=%d scope=%s order=%ld", extension.identifier.UTF8String,
                 extension.version.UTF8String, (int)extension.system, extension.scope.UTF8String,
                 (long)extension.loadIndex);
    });
    return g_extensions;
}

// Links the extensions provide for tweaks: ".name" entries live in each tweak
// directory (they are reached through @loader_path), the rest under the emulated root.
static void sbh_link_extension_names(NSString *directory) {
    for (KGExtension *extension in sbh_extensions())
        for (NSString *name in extension.provides)
            if ([name hasPrefix:@"."])
                KGRefreshHostLink([directory stringByAppendingPathComponent:name], extension.binaryPath, nil);
}

static void sbh_link_extension_root_paths(NSError **error) {
    NSString *root = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    for (KGExtension *extension in sbh_extensions())
        for (NSString *name in extension.provides) {
            if ([name hasPrefix:@"."]) continue;
            NSString *link = [root stringByAppendingPathComponent:name];
            [NSFileManager.defaultManager createDirectoryAtPath:link.stringByDeletingLastPathComponent
                withIntermediateDirectories:YES attributes:nil error:nil];
            // Never copy a hook engine here: a second copy registers duplicate Swift
            // classes and crashes. A symlink makes dyld reuse the loaded image.
            if (!KGRefreshHostLink(link, extension.binaryPath, error))
                CLOG("[ext] link %s unavailable: %s", name.UTF8String, (*error).localizedDescription.UTF8String);
        }
}

// Loads the extensions in dependency order. NO means a required one failed and the
// tweak loader must not run.
static BOOL sbh_start_extensions(void) {
    NSArray<KGExtension *> *extensions = sbh_extensions();
    if (!extensions) return NO;
    NSString *blocked = nil;
    KGExtensionsLoad(extensions, ^BOOL(KGExtension *extension) {
        if ([extension.identifier isEqualToString:@"ellekit"] && NSClassFromString(@"KGEllekitLoaded")) return YES;
        // A user-supplied dylib must carry this process's team and identifier.
        // Bundled extensions are already signed as part of the app.
        if (!extension.system) {
            NSError *signError = nil;
            NSDictionary *credentials = [KGEnvironmentStore runtimeSigningCredentials];
            NSString *identifier = [KGCSigner identifierOfFileAt:NSBundle.mainBundle.executablePath]
                ?: NSBundle.mainBundle.bundleIdentifier;
            if (!credentials || ![KGCSigner ensureSignedFileAt:extension.binaryPath
                    p12:credentials[@"p12"] pass:credentials[@"password"]
                    expectedTeam:nil identifier:identifier force:YES error:&signError]) {
                CLOG("[ext] %s: signing failed: %s", extension.identifier.UTF8String,
                     signError.localizedDescription.UTF8String ?: "no signing identity");
                return NO;
            }
        }
        void *handle = dlopen(extension.binaryPath.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
        CLOG("[ext] dlopen %s => %p %s", extension.identifier.UTF8String, handle, handle ? "" : dlerror());
        if (!handle) return NO;
        if ([extension.identifier isEqualToString:@"ellekit"]) {
            g_ek_MSHookFunction = dlsym(handle, "MSHookFunction");
            g_ek_MSHookMessageEx = dlsym(handle, "MSHookMessageEx");
            g_ek_MSFindSymbol = dlsym(handle, "MSFindSymbol");
            g_ek_MSGetImageByName = dlsym(handle, "MSGetImageByName");
            CLOG("[ellekit] MSHookFunction=%p MSHookMessageEx=%p", g_ek_MSHookFunction, g_ek_MSHookMessageEx);
            Class marker = objc_allocateClassPair(NSObject.class, "KGEllekitLoaded", 0);
            if (marker) objc_registerClassPair(marker);
        }
        return YES;
    }, &blocked, ^(NSString *message) { CLOG("[ext] %s", message.UTF8String); });
    if (blocked) CLOG("[ext] required extension %s failed; tweaks are not loaded", blocked.UTF8String);
    return blocked == nil;
}

static void sbh_install_substrate_compat(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *error = nil;
    sbh_link_extension_root_paths(&error);
    sbh_remove_retired_compat_links(home);
    NSArray *tweakDirs = @[
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Library/TweakInject"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/tweaks"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/Tweaks"],
        // Support libraries have the same @loader_path bridge dependencies as
        // injected dylibs. Refresh links after every app-bundle relocation.
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/usr/lib"],
        [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/usr/lib"],
        [NSString stringWithUTF8String:home],
    ];
    for (NSString *directory in tweakDirs) {
        [fm createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *jbroot = [directory stringByAppendingPathComponent:@".jbroot"];
        NSString *jbrootTarget = [[NSString stringWithUTF8String:home]
            stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
        if (!KGRefreshHostLink(jbroot, jbrootTarget, &error))
            CLOG("[compat] root bridge unavailable at %s: %s",
                 directory.lastPathComponent.UTF8String, error.localizedDescription.UTF8String);
        sbh_link_extension_names(directory);
        NSString *libprefsLink = [directory stringByAppendingPathComponent:@"libprefs"];
        NSString *libprefsTarget = [[NSString stringWithUTF8String:home] stringByAppendingPathComponent:@"Documents/bindfs/var/jb/usr/lib/libprefs.dylib"];
        if ([fm fileExistsAtPath:libprefsTarget] && !KGRefreshHostLink(libprefsLink, libprefsTarget, &error))
            CLOG("[compat] preferences bridge unavailable: %s", error.localizedDescription.UTF8String);
    }
    // Library code/signatures are immutable during startup. Installation owns
    // signing; the runtime owns only host compatibility links.
}

// Diagnostic (KAGURA_LINK_PROBE): in-place signing of package files depends on
// rename() replacing files and symlinks inside the package tree, and one of the
// compatibility links above fails with EPERM without saying which path. Probe
// every directory with the exact operations the signer will need.
static void sbh_probe_host_links(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    NSString *homePath = [NSString stringWithUTF8String:home];
    NSString *jbroot = [homePath stringByAppendingPathComponent:@"Documents/bindfs/var/jb"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *dirs = @[
        [jbroot stringByAppendingPathComponent:@"Library/MobileSubstrate/DynamicLibraries"],
        [jbroot stringByAppendingPathComponent:@"Library/TweakInject"],
        [homePath stringByAppendingPathComponent:@"Documents/tweaks"],
        [homePath stringByAppendingPathComponent:@"Documents/Tweaks"],
        [jbroot stringByAppendingPathComponent:@"usr/lib"],
        [homePath stringByAppendingPathComponent:@"Documents/bindfs/usr/lib"],
        homePath,
    ];
    for (NSString *dir in dirs) {
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *tag = [dir hasPrefix:jbroot]
            ? [dir substringFromIndex:jbroot.length] : [@"home/" stringByAppendingString:dir.lastPathComponent];
        struct statfs fs;
        const char *fsType = statfs(dir.fileSystemRepresentation, &fs) == 0 ? fs.f_fstypename : "?";
        // Existing .jbroot state.
        struct stat info;
        NSString *existing = [dir stringByAppendingPathComponent:@".jbroot"];
        const char *kind = lstat(existing.fileSystemRepresentation, &info) == 0
            ? (S_ISLNK(info.st_mode) ? "symlink" : S_ISDIR(info.st_mode) ? "directory" : "file") : "absent";
        // 1. plain file renamed over an existing regular file.
        NSString *alpha = [dir stringByAppendingPathComponent:@".kagura-probe-a"];
        NSString *beta = [dir stringByAppendingPathComponent:@".kagura-probe-b"];
        [fm removeItemAtPath:alpha error:nil];
        [fm removeItemAtPath:beta error:nil];
        [@"a" writeToFile:alpha atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"b" writeToFile:beta atomically:YES encoding:NSUTF8StringEncoding error:nil];
        int replaced = rename(beta.fileSystemRepresentation, alpha.fileSystemRepresentation);
        CLOG("[link-probe] %s (%s, .jbroot=%s) file-over-file: %s", tag.UTF8String, fsType, kind,
             replaced == 0 ? "ok" : strerror(errno));
        [fm removeItemAtPath:alpha error:nil];
        [fm removeItemAtPath:beta error:nil];
        // 2. symlink renamed over an existing symlink with a different target.
        NSString *link = [dir stringByAppendingPathComponent:@".kagura-probe-link"];
        NSString *temp = [dir stringByAppendingPathComponent:@".kagura-probe-link.temp"];
        [fm removeItemAtPath:link error:nil];
        [fm removeItemAtPath:temp error:nil];
        NSString *targetA = [jbroot stringByAppendingPathComponent:@"Library"];
        NSString *targetB = [jbroot stringByAppendingPathComponent:@"usr/lib"];
        int created = symlink(targetA.fileSystemRepresentation, link.fileSystemRepresentation);
        created |= symlink(targetB.fileSystemRepresentation, temp.fileSystemRepresentation);
        int swapped = created == 0 ? rename(temp.fileSystemRepresentation, link.fileSystemRepresentation) : -1;
        CLOG("[link-probe] %s symlink-over-symlink: %s", tag.UTF8String,
             created == 0 && swapped == 0 ? "ok" : strerror(errno));
        [fm removeItemAtPath:link error:nil];
        [fm removeItemAtPath:temp error:nil];
        // 3. regular file renamed over an existing symlink.
        NSString *file = [dir stringByAppendingPathComponent:@".kagura-probe-f"];
        [@"x" writeToFile:file atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *oldLink = [dir stringByAppendingPathComponent:@".kagura-probe-old"];
        [fm removeItemAtPath:oldLink error:nil];
        int made = symlink(targetA.fileSystemRepresentation, oldLink.fileSystemRepresentation);
        int over = made == 0 ? rename(file.fileSystemRepresentation, oldLink.fileSystemRepresentation) : -1;
        CLOG("[link-probe] %s file-over-symlink: %s", tag.UTF8String,
             made == 0 && over == 0 ? "ok" : strerror(errno));
        [fm removeItemAtPath:file error:nil];
        [fm removeItemAtPath:oldLink error:nil];
    }
    // 4. the same file-over-file swap one level deep in the package tree, where
    // the in-place signer will actually work.
    NSString *scratch = [jbroot stringByAppendingPathComponent:@".kagura-probe"];
    [fm createDirectoryAtPath:scratch withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *keep = [scratch stringByAppendingPathComponent:@"keep"];
    NSString *fresh = [scratch stringByAppendingPathComponent:@"fresh"];
    [@"old" writeToFile:keep atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"new" writeToFile:fresh atomically:YES encoding:NSUTF8StringEncoding error:nil];
    int swapped = rename(fresh.fileSystemRepresentation, keep.fileSystemRepresentation);
    NSString *content = [NSString stringWithContentsOfFile:keep encoding:NSUTF8StringEncoding error:nil];
    CLOG("[link-probe] var/jb/.kagura-probe file-over-file: %s (content=%s)",
         swapped == 0 ? "ok" : strerror(errno), content.UTF8String ?: "?");
    [fm removeItemAtPath:scratch error:nil];
    CLOG("[link-probe] done");
}

// ---- tweak loader: dlopen every dylib in Documents/tweaks and run its constructors ------------
static NSString *sbh_icon_bundle_id(id icon);
static void sbh_apply_icon_treatment(id iv);
static id sbh_icv_icon(UIView* icv);
static UIView* g_sbh_homeView; // tentative; defined with the home globals below

// Common injection lifecycle for bundled and installed tweaks. Load before the
// first icon view is constructed; no live-view resets or periodic refreshes.
static NSSet *g_shared_preference_domains;
static NSString *g_shared_preference_container;
static IMP g_original_preference_source_init;
static id sbh_shared_preference_source(id self, SEL command, CFStringRef domain,
                                      CFStringRef user, BOOL byHost, CFStringRef container, id preferences) {
    if (domain && [g_shared_preference_domains containsObject:(__bridge NSString *)domain]) {
        user = kCFPreferencesCurrentUser;
        container = (__bridge CFStringRef)g_shared_preference_container;
        CLOG("[preferences] shared domain=%s", [(__bridge NSString *)domain UTF8String]);
    }
    return ((id(*)(id,SEL,CFStringRef,CFStringRef,BOOL,CFStringRef,id))g_original_preference_source_init)
        (self, command, domain, user, byHost, container, preferences);
}
static void sbh_share_installed_preference_domains(void) {
    NSString *root = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
    g_shared_preference_domains = KGInstalledPreferenceDomains(root);
    g_shared_preference_container = [root stringByAppendingPathComponent:@"var/mobile"];
    [NSFileManager.defaultManager createDirectoryAtPath:
        [g_shared_preference_container stringByAppendingPathComponent:@"Library/Preferences"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    Class cls = NSClassFromString(@"CFPrefsPlistSource");
    SEL selector = sel_registerName("initWithDomain:user:byHost:containerPath:containingPreferences:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 7) return;
    // CFString pointers and Objective-C objects share the pointer ABI. Reject
    // changed runtime signatures instead of installing an incompatible hook.
    char type[32];
    method_getReturnType(method, type, sizeof(type));
    if (type[0] != '@') return;
    for (unsigned i = 2; i < 7; i++) {
        method_getArgumentType(method, i, type, sizeof(type));
        if (i == 4 ? (type[0] != 'B' && type[0] != 'c') : (type[0] != '@' && type[0] != '^')) return;
    }
    if (!g_original_preference_source_init && KGReplaceInstanceMethod(cls, selector,
        (IMP)sbh_shared_preference_source, &g_original_preference_source_init, method_getTypeEncoding(method))) {
        CLOG("[preferences] sharing %lu installed domains", (unsigned long)g_shared_preference_domains.count);
        for (NSString *domain in g_shared_preference_domains) {
            NSString *path = [[g_shared_preference_container stringByAppendingPathComponent:@"Library/Preferences"]
                stringByAppendingPathComponent:[domain stringByAppendingString:@".plist"]];
            NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:path];
            if (![saved isKindOfClass:NSDictionary.class] || !saved.count) continue;
            NSUserDefaults *defaults = [[NSUserDefaults alloc] initWithSuiteName:domain];
            BOOL matches = YES;
            for (NSString *key in saved) {
                if (![[defaults objectForKey:key] isEqual:saved[key]]) { matches = NO; break; }
            }
            CLOG("[preferences] shared readback domain=%s matches=%d keys=%lu", domain.UTF8String,
                matches, (unsigned long)saved.count);
        }
    }
}
// Tweaks refer to libraries by jailbreak paths dyld cannot resolve here, and packages install
// those libraries unsigned for this device. The host loads a verified in-place library when
// available; otherwise it prepares a signed copy and records runtime targets for a later pass.
static NSMutableDictionary<NSString *, NSString *> *g_tweak_source_directories;

static NSString *sbh_jailbreak_root(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/bindfs"];
}
static NSString *sbh_tweak_cache(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/InstalledTweaks"];
}
static NSString *sbh_tweak_signing_context(void) {
    return [NSString stringWithFormat:@"gen%lu-%@", (unsigned long)KGCSigner.signerGeneration,
        [KGEnvironmentStore signingInfo][@"fingerprint"] ?: @"bundled-identity"];
}
// Rewritten load commands reach the bootstrap and host shims through these links, whose
// targets move whenever the app is reinstalled.
static void sbh_refresh_tweak_links(NSString *directory) {
    NSString *bootstrap = [sbh_jailbreak_root() stringByAppendingPathComponent:@"var/jb"];
    sbh_link_extension_names(directory);
    KGRefreshHostLink([directory stringByAppendingPathComponent:@".jbroot"], bootstrap, nil);
    KGRefreshHostLink([directory stringByAppendingPathComponent:@"libprefs"],
        [bootstrap stringByAppendingPathComponent:@"usr/lib/libprefs.dylib"], nil);
    // iOS 27 dropped SBSceneManagerCoordinator. A tweak that binds the class
    // through SpringBoard.framework fails to load, so point that library at a
    // small compatibility image exporting the class instead.
    NSString *compat = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:
        @"Extensions/substrate/KGSpringBoardCompat.dylib"];
    if ([NSFileManager.defaultManager fileExistsAtPath:compat]) {
        KGRefreshHostLink([directory stringByAppendingPathComponent:@"SpringBoard"], compat, nil);
        KGRefreshHostLink([directory stringByAppendingPathComponent:compat.lastPathComponent], compat, nil);
    }
}
void KGHostRefreshTweakLinks(NSString *directory) { sbh_refresh_tweak_links(directory); }
static BOOL sbh_system_provides_library(NSString *path) {
    return _dyld_shared_cache_contains_path(path.fileSystemRepresentation);
}
// iOS 27 dropped SBSceneManagerCoordinator, and dyld resolves a tweak's class
// binding against the exact library named in its load command. Point that
// command at the compatibility image so the binding resolves.
static BOOL sbh_redirect_springboard_library(NSString *path, NSError **error) {
    BOOL needsRedirect = NO;
    for (NSString *dependency in KGMachOLoadInfo(path)[@"dylibs"]) {
        if ([dependency hasSuffix:@"SpringBoard.framework/SpringBoard"]) {
            needsRedirect = YES;
            break;
        }
    }
    if (!needsRedirect) return YES;
    NSString *compat = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:
        @"Extensions/substrate/KGSpringBoardCompat.dylib"];
    if (![NSFileManager.defaultManager fileExistsAtPath:compat]) return YES;
    NSString *replacement = [@"@loader_path/" stringByAppendingString:compat.lastPathComponent];
    NSString *directory = path.stringByDeletingLastPathComponent;
    KGRefreshHostLink([directory stringByAppendingPathComponent:compat.lastPathComponent], compat, nil);
    NSError *rewriteError = nil;
    if (![KGIPAInstaller rewriteTweakDependenciesAtPath:path
            replacements:@{@"SpringBoard.framework/SpringBoard": replacement} error:&rewriteError]) {
        CLOG("[tw] SpringBoard redirect failed for %s: %s", path.lastPathComponent.UTF8String,
            rewriteError.localizedDescription.UTF8String ?: "-");
        return NO;
    }
    // The rewritten load command changes the code; sign the result again.
    return [KGIPAInstaller prepareTweakAtPath:path error:error];
}
static NSString *sbh_prepare_tweak_library(NSString *source, NSError **error) {
    NSString *real = source.stringByResolvingSymlinksInPath;
    // Links into the app bundle, such as bridged compatibility libraries, carry the app's signature.
    if ([real hasPrefix:[NSBundle.mainBundle.bundlePath.stringByResolvingSymlinksInPath stringByAppendingString:@"/"]])
        return real;
    // A package library signed in place is loaded where it is; anything else falls
    // back to a prepared copy and is remembered for the next in-place pass.
    if ([KGIPAInstaller inPlaceLoadingEnabled]) {
        NSString *bootstrap = [sbh_jailbreak_root() stringByAppendingPathComponent:@"var/jb"];
        NSString *direct = KGInPlaceLoadablePath([KGIPAInstaller inPlaceManifestPath], bootstrap, real,
            [KGIPAInstaller inPlaceSigningContext]);
        if (direct) {
            sbh_refresh_tweak_links(direct.stringByDeletingLastPathComponent);
            g_tweak_source_directories[direct] = direct.stringByDeletingLastPathComponent;
            return direct;
        }
        KGInPlaceRecordRuntimeTarget([KGIPAInstaller inPlaceManifestPath], bootstrap, real);
    }
    NSString *prepared = KGPrepareInstalledSupportLibrary(real, sbh_tweak_cache(), sbh_tweak_signing_context(),
        ^BOOL(NSString *binary, NSError **prepareError) {
            if (![KGIPAInstaller prepareTweakAtPath:binary error:prepareError]) return NO;
            return sbh_redirect_springboard_library(binary, prepareError);
        }, error);
    if (!prepared) return nil;
    sbh_refresh_tweak_links(prepared.stringByDeletingLastPathComponent);
    g_tweak_source_directories[prepared] = real.stringByDeletingLastPathComponent;
    return prepared;
}
// Loaded dependencies satisfy the binary's load commands by install name.
static void sbh_load_tweak_dependencies(NSString *binary, NSString *sourceDirectory) {
    NSArray *order = KGPrepareDependencyClosure(binary, sourceDirectory,
        [sbh_jailbreak_root() stringByAppendingPathComponent:@"var/jb"], sbh_jailbreak_root(),
        ^BOOL(NSString *path) { return sbh_system_provides_library(path); }, nil,
        ^NSString *(NSString *source, NSError **error) { return sbh_prepare_tweak_library(source, error); },
        ^(NSString *message) { CLOG("[tw] dependency %s", message.UTF8String); });
    for (NSString *dependency in order) {
        void *handle = sbh_dlopen_tweak(dependency.fileSystemRepresentation);
        CLOG("[tw] dependency %s => %p %s", dependency.lastPathComponent.UTF8String, handle, handle ? "" : dlerror());
    }
}
static NSString *sbh_redirect_tweak_library(const char *path, void *caller) {
    NSString *name = @(path);
    NSString *loaderDirectory = nil;
    NSArray *rpaths = @[];
    Dl_info info = {0};
    if (path[0] == '@' && dladdr(caller, &info) && info.dli_fname) {
        NSString *loader = @(info.dli_fname);
        rpaths = KGMachOLoadInfo(loader)[@"rpaths"];
        loaderDirectory = g_tweak_source_directories[loader] ?: loader.stringByDeletingLastPathComponent;
    }
    NSString *source = KGResolveBootstrapLibrary(name, rpaths, loaderDirectory,
        [sbh_jailbreak_root() stringByAppendingPathComponent:@"var/jb"], sbh_jailbreak_root(),
        ^BOOL(NSString *candidate) { return sbh_system_provides_library(candidate); });
    if (!source) {
        // dyld would use this hook's image for @loader_path, not the original caller's.
        if ([name hasPrefix:@"@loader_path/"] && info.dli_fname)
            return [@(info.dli_fname).stringByDeletingLastPathComponent
                stringByAppendingPathComponent:[name substringFromIndex:@"@loader_path/".length]];
        return nil;
    }
    NSError *error = nil;
    NSString *prepared = sbh_prepare_tweak_library(source, &error);
    if (!prepared) {
        CLOG("[tw] runtime library %s not prepared: %s", path, error.localizedDescription.UTF8String ?: "-");
        return nil;
    }
    sbh_load_tweak_dependencies(prepared, g_tweak_source_directories[prepared]);
    CLOG("[tw] runtime library %s => %s", path, prepared.UTF8String);
    return prepared;
}
// Rebound for every image except this one, whose own dlopen calls stay direct.
static void *sbh_tweak_dlopen(const char *path, int mode) {
    void *caller = __builtin_return_address(0);
    if (!path || (path[0] != '/' && path[0] != '@') || (mode & RTLD_NOLOAD) ||
        !strncmp(path, "/System/", 8) || (path[0] == '/' && _dyld_shared_cache_contains_path(path)))
        return dlopen(path, mode);
    NSString *redirected = nil;
    @autoreleasepool {
        @try {
            @synchronized (g_tweak_source_directories) {
                redirected = sbh_redirect_tweak_library(path, caller);
            }
        } @catch (NSException *exception) {
            CLOG("[tw] runtime library %s failed: %s", path, exception.reason.UTF8String);
        }
    }
    if (!redirected) return dlopen(path, mode);
    BOOL oldSpoof = g_tweak_bundle_spoof;
    g_tweak_bundle_spoof = YES;
    void *handle = dlopen(redirected.fileSystemRepresentation, mode);
    g_tweak_bundle_spoof = oldSpoof;
    return handle;
}
static void sbh_install_tweak_dlopen(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_tweak_source_directories = [NSMutableDictionary dictionary];
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)dlopen, (void *)sbh_tweak_dlopen, NULL);
    });
}

// Cephei 1.x selects an IPC client when sandbox_check denies access to a
// preference domain. Its jailbreak service is not present in this host; use
// the same shared domains as the CFPreferences bridge instead.
static id (*g_cephei_ipc_send)(id, SEL, NSUInteger, id, id);
static id sbh_cephei_ipc_send(id self, SEL command, NSUInteger type, id key, id value) {
    @try {
        SEL identifierSelector = sel_registerName("identifier");
        NSString *identifier = ((id (*)(id, SEL))objc_msgSend)(self, identifierSelector);
        if (KGRGetenv("KAGURA_CIRCLE_TRACE"))
            CLOG("[circle-trace] Cephei IPC domain=%s type=%lu key=%s shared=%d", identifier.UTF8String ?: "-",
                 (unsigned long)type, [key isKindOfClass:NSString.class] ? [key UTF8String] : "-",
                 [g_shared_preference_domains containsObject:identifier]);
        if (![identifier isKindOfClass:NSString.class] || ![g_shared_preference_domains containsObject:identifier])
            return g_cephei_ipc_send(self, command, type, key, value);
        NSUserDefaults *defaults = [[NSUserDefaults alloc] initWithSuiteName:identifier];
        // Cephei releases use different message numbers. Only intercept the
        // observed keyed reads; never report an unverified write as successful.
        if ((type == 1 || type == 2) && [key isKindOfClass:NSString.class] && !value)
            return [defaults objectForKey:key];
        return g_cephei_ipc_send(self, command, type, key, value);
    } @catch (NSException *exception) {
        CLOG("[preferences] Cephei bridge exception: %s", exception.reason.UTF8String ?: "-");
        return nil;
    }
}
static void sbh_install_cephei_ipc_bridge(void) {
    if (g_cephei_ipc_send) return;
    Class cls = NSClassFromString(@"HBPreferencesIPC");
    SEL selector = sel_registerName("_sendMessageType:key:value:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 5) return;
    NSMethodSignature *sig = [cls instanceMethodSignatureForSelector:selector];
    if (sig.methodReturnType[0] != '@' || [sig getArgumentTypeAtIndex:2][0] != 'Q' ||
        [sig getArgumentTypeAtIndex:3][0] != '@' || [sig getArgumentTypeAtIndex:4][0] != '@') return;
    if (KGReplaceInstanceMethod(cls, selector, (IMP)sbh_cephei_ipc_send,
            (void **)&g_cephei_ipc_send, method_getTypeEncoding(method)))
        CLOG("[preferences] Cephei IPC bridge installed for shared domains");
}

static void (*g_circle_trace_register_bool)(id, SEL, BOOL *, BOOL, id);
static void sbh_circle_trace_register_bool(id self, SEL command, BOOL *value, BOOL fallback, id key);
static void (*g_circle_trace_ipc_register_bool)(id, SEL, BOOL *, BOOL, id);
static void sbh_circle_trace_ipc_bool(id self, SEL command, BOOL *value, BOOL fallback, id key) {
    g_circle_trace_ipc_register_bool(self, command, value, fallback, key);
    if ([key isEqual:@"kEnabled"])
        CLOG("[circle-trace] HBPreferencesIPC kEnabled fallback=%d value=%d", fallback, value ? *value : -1);
}
static id (*g_circle_trace_preferences_init)(id, SEL, id);
static id sbh_circle_trace_preferences_init(id self, SEL command, id identifier) {
    id result = g_circle_trace_preferences_init(self, command, identifier);
    if ([identifier isEqual:@"com.sugiuta.circleapps15"]) {
        CLOG("[circle-trace] HBPreferences init result=%p class=%s", result,
             result ? class_getName(object_getClass(result)) : "nil");
        Class cls = object_getClass(result);
        SEL selector = sel_registerName("registerBool:default:forKey:");
        Method method = class_getInstanceMethod(cls, selector);
        if (method && !g_circle_trace_ipc_register_bool &&
            method_getImplementation(method) != (IMP)sbh_circle_trace_register_bool)
            KGReplaceInstanceMethod(cls, selector, (IMP)sbh_circle_trace_ipc_bool,
                (void **)&g_circle_trace_ipc_register_bool, method_getTypeEncoding(method));
    }
    return result;
}
static void sbh_circle_trace_register_bool(id self, SEL command, BOOL *value, BOOL fallback, id key) {
    g_circle_trace_register_bool(self, command, value, fallback, key);
    if ([key isEqual:@"kEnabled"]) {
        CLOG("[circle-trace] HBPreferences kEnabled fallback=%d value=%d", fallback, value ? *value : -1);
    }
}
static void sbh_install_circle_preferences_trace(void) {
    if (!KGRGetenv("KAGURA_CIRCLE_TRACE") || g_circle_trace_register_bool) return;
    Class cls = NSClassFromString(@"HBPreferences");
    SEL selector = sel_registerName("registerBool:default:forKey:");
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 5) return;
    NSMethodSignature *signature = [cls instanceMethodSignatureForSelector:selector];
    if (signature.methodReturnType[0] != 'v' || [signature getArgumentTypeAtIndex:2][0] != '^' ||
        ([signature getArgumentTypeAtIndex:3][0] != 'B' && [signature getArgumentTypeAtIndex:3][0] != 'c') ||
        [signature getArgumentTypeAtIndex:4][0] != '@') return;
    KGReplaceInstanceMethod(cls, selector, (IMP)sbh_circle_trace_register_bool,
        (void **)&g_circle_trace_register_bool, method_getTypeEncoding(method));
    SEL initSelector = sel_registerName("initWithIdentifier:");
    Method initMethod = class_getInstanceMethod(cls, initSelector);
    if (initMethod && method_getNumberOfArguments(initMethod) == 3) {
        NSMethodSignature *initSignature = [cls instanceMethodSignatureForSelector:initSelector];
        if (initSignature.methodReturnType[0] == '@' && [initSignature getArgumentTypeAtIndex:2][0] == '@')
            KGReplaceInstanceMethod(cls, initSelector, (IMP)sbh_circle_trace_preferences_init,
                (void **)&g_circle_trace_preferences_init, method_getTypeEncoding(initMethod));
    }
    CLOG("[circle-trace] UIDevice model=%s preferences trace=%d", UIDevice.currentDevice.model.UTF8String,
         g_circle_trace_register_bool != NULL);
}

int sbh_load_tweaks(void) {
    if (g_tweaks_loaded) return 0;
    g_tweaks_loaded = 1;
    sbh_install_springboard_compat();
    if (KGRGetenv("KAGURA_NO_TWEAKS")) {
        CLOG("[tw] diagnostic mode: all tweak injection disabled");
        return 0;
    }
    if (!sbh_start_extensions()) return 0;
    sbh_install_substrate_compat();
    if (KGRGetenv("KAGURA_LINK_PROBE")) sbh_probe_host_links();
    sbh_share_installed_preference_domains();
    NSString *home = NSHomeDirectory();
    NSString *documents = [home stringByAppendingPathComponent:@"Documents"];
    // Explicit preparation diagnostic for imported copies only. Use the same
    // architecture/dependency/signing pipeline as preference-plugin installs;
    // never rewrite an installed package or enable a tweak from this path.
    const char *prepareName = KGRGetenv("KAGURA_PREPARE_TWEAK");
    if (prepareName && prepareName[0]) {
        NSString *name = @(prepareName);
        NSString *staging = [documents stringByAppendingPathComponent:@"Library/KAGURA/PreparedTweaks"];
        NSString *path = [staging stringByAppendingPathComponent:name];
        NSString *resolved = path.stringByResolvingSymlinksInPath;
        NSError *error = nil;
        BOOL valid = [name isEqualToString:name.lastPathComponent] && ![name hasPrefix:@"."] &&
            [name.pathExtension isEqualToString:@"dylib"] &&
            [resolved.stringByDeletingLastPathComponent isEqualToString:staging.stringByResolvingSymlinksInPath];
        BOOL ok = valid && [KGIPAInstaller prepareTweakAtPath:path error:&error];
        CLOG("[tweak-prepare] file=%s success=%d error=%s", name.UTF8String, ok,
            error.localizedDescription.UTF8String ?: (valid ? "-" : "invalid staging filename"));
    }
    NSString *state = [documents stringByAppendingPathComponent:@"tweaks"];
    NSString *pending = [state stringByAppendingPathComponent:@".kagura_pending"];
    NSString *disabledPath = [state stringByAppendingPathComponent:@".kagura_disabled"];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:nil];
    // A legacy pending marker is ambiguous: preserve it for recovery rather
    // than blaming whichever tweak happened to load last in another build.
    NSString *priorMarker = [NSString stringWithContentsOfFile:pending encoding:NSUTF8StringEncoding error:nil];
    NSString *failedConstructor = KGTweakNameFromCrashMarker(priorMarker);
    if ([fm fileExistsAtPath:pending]) {
        NSString *backup = [state stringByAppendingPathComponent:
            [@".kagura_pending.previous-" stringByAppendingString:NSUUID.UUID.UUIDString]];
        [fm moveItemAtPath:pending toPath:backup error:nil];
        CLOG("[tw] preserved prior pending marker; no automatic attribution");
    }
    NSString *disabledText = [NSString stringWithContentsOfFile:disabledPath encoding:NSUTF8StringEncoding error:nil];
    NSMutableSet *disabled = [NSMutableSet set];
    for (NSString *line in [disabledText componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
        NSString *name = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (name.length) [disabled addObject:name];
    }
    if (failedConstructor) {
        [disabled addObject:failedConstructor];
        [[[disabled.allObjects sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@"\n"]
            writeToFile:disabledPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CLOG("[tw] disabled failed constructor: %s", failedConstructor.UTF8String);
    }
    if (KGRGetenv("KAGURA_TWEAKS_RESET")) {
        [disabled removeAllObjects];
        [fm removeItemAtPath:disabledPath error:nil];
    }
    const char *onlyValue = KGRGetenv("KAGURA_TWEAKS_ONLY");
    NSArray *only = onlyValue ? KGParseTweakNames(onlyValue) : nil;
    // Explicit, process-local retry for isolated diagnostics. Never clears the
    // user's persisted disabled set and cannot enable an unselected tweak.
    for (NSString *name in KGParseTweakNames(KGRGetenv("KAGURA_TWEAKS_RETRY"))) {
        if (only && [only containsObject:name]) {
            [disabled removeObject:name];
            CLOG("[tw] session-only constructor retry: %s", name.UTF8String);
        }
    }
    const char *skipValue = KGRGetenv("KAGURA_TWEAKS_SKIP");
    NSArray *skip = skipValue ? KGParseTweakNames(skipValue) : @[@"Rail", @"PreferenceLoader"];
    NSMutableArray *directories = [NSMutableArray arrayWithObject:
        [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Tweaks"]];
    for (NSString *relative in @[@"", @"tweaks", @"bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries",
         @"bindfs/Library/MobileSubstrate/DynamicLibraries", @"bindfs/var/jb/Library/TweakInject",
         @"bindfs/Library/TweakInject", @"Tweaks"])
        [directories addObject:[documents stringByAppendingPathComponent:relative]];
    NSArray *installedRoots = @[
        [documents stringByAppendingPathComponent:@"bindfs/var/jb/Library/MobileSubstrate/DynamicLibraries"],
        [documents stringByAppendingPathComponent:@"bindfs/var/jb/Library/TweakInject"],
        [documents stringByAppendingPathComponent:@"bindfs/Library/MobileSubstrate/DynamicLibraries"],
        [documents stringByAppendingPathComponent:@"bindfs/Library/TweakInject"]];
    NSDictionary *installed = KGReconcileInstalledTweaks(installedRoots,
        [documents stringByAppendingPathComponent:@"Library/KAGURA/InstalledTweaks"],
        sbh_tweak_signing_context(),
        ^BOOL(NSString *binary, NSError **error) {
            return [KGIPAInstaller prepareTweakAtPath:binary error:error];
        }, ^(NSString *message) { CLOG("[installed-tweaks] %s", message.UTF8String); });
    NSMutableArray *loadPaths = [installed[@"paths"] mutableCopy];
    NSSet *managedNames = installed[@"managedNames"];
    for (NSString *path in KGDiscoverTweakPaths(directories))
        if (![managedNames containsObject:path.lastPathComponent]) [loadPaths addObject:path];
    // Refresh generation-local adapters after app relocation, including cache hits.
    sbh_install_tweak_dlopen();
    for (NSString *binary in installed[@"paths"]) {
        CLOG("[installed-tweaks] selected prepared copy=%s", binary.UTF8String);
        sbh_refresh_tweak_links(binary.stringByDeletingLastPathComponent);
        for (NSString *root in installedRoots)
            if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:binary.lastPathComponent]]) {
                g_tweak_source_directories[binary] = root;
                break;
            }
    }
    // Tweaks the in-place pass has signed (and whose bytes still match) load straight from
    // the package tree; the filter plist sits beside the original just as in the copy.
    if ([KGIPAInstaller inPlaceLoadingEnabled]) {
        NSString *bootstrap = [sbh_jailbreak_root() stringByAppendingPathComponent:@"var/jb"];
        for (NSString *binary in installed[@"paths"]) {
            NSString *source = g_tweak_source_directories[binary];
            NSString *original = source ? [source stringByAppendingPathComponent:binary.lastPathComponent] : nil;
            NSString *direct = original ? KGInPlaceLoadablePath([KGIPAInstaller inPlaceManifestPath], bootstrap,
                original, [KGIPAInstaller inPlaceSigningContext]) : nil;
            NSUInteger index = [loadPaths indexOfObject:binary];
            if (!direct || index == NSNotFound) continue;
            loadPaths[index] = direct;
            g_tweak_source_directories[direct] = direct.stringByDeletingLastPathComponent;
            CLOG("[installed-tweaks] loading in place=%s", direct.lastPathComponent.UTF8String);
        }
    }
    // PreferenceBundles are UI plugins, not injection directories.
    int loaded = 0;
    for (NSString *path in loadPaths) {
        NSString *name = path.lastPathComponent.stringByDeletingPathExtension;
        // Paired device-specific builds can register identical Objective-C
        // classes before their constructors inspect the device idiom. Loading
        // both allows the wrong image to win class registration.
        NSString *otherSuffix = nil;
        NSString *ownSuffix = nil;
        UIUserInterfaceIdiom idiom = UIDevice.currentDevice.userInterfaceIdiom;
        if (idiom == UIUserInterfaceIdiomPhone && [name hasSuffix:@"iPad"]) {
            ownSuffix = @"iPad"; otherSuffix = @"iPhone";
        } else if (idiom == UIUserInterfaceIdiomPad && [name hasSuffix:@"iPhone"]) {
            ownSuffix = @"iPhone"; otherSuffix = @"iPad";
        }
        if (ownSuffix) {
            NSString *peer = [[name substringToIndex:name.length - ownSuffix.length] stringByAppendingString:otherSuffix];
            BOOL hasPeer = NO;
            for (NSString *candidate in loadPaths) {
                if ([candidate.lastPathComponent.stringByDeletingPathExtension isEqualToString:peer]) { hasPeer = YES; break; }
            }
            if (hasPeer && KGTweakNameIsEnabled(peer, only, skip, disabled)) {
                CLOG("[tw] skip alternate device variant: %s", name.UTF8String);
                continue;
            }
        }
        if ((!only || [only containsObject:name]) && [disabled containsObject:name])
            CLOG("[tw] skip disabled: %s", name.UTF8String);
        if ([name containsString:@"KGProbeTweak"] || !KGTweakNameIsEnabled(name, only, skip, disabled)) continue;
        NSString *plistPath = [path.stringByDeletingPathExtension stringByAppendingPathExtension:@"plist"];
        id filter = [fm fileExistsAtPath:plistPath] ? [NSDictionary dictionaryWithContentsOfFile:plistPath] : nil;
        if ([fm fileExistsAtPath:plistPath] && !filter) {
            CLOG("[tw] malformed injection filter: %s", name.UTF8String);
            continue;
        }
        NSMutableSet *bundles = [NSMutableSet setWithArray:@[@"com.apple.springboard", NSBundle.mainBundle.bundleIdentifier ?: @""]];
        [bundles unionSet:KGTweakFilterLoadedBundles(filter)];
        NSSet *executables = [NSSet setWithArray:@[@"SpringBoard", NSProcessInfo.processInfo.processName]];
        if (!KGTweakFilterMatches(filter, bundles, executables, ^BOOL(NSString *cls) {
            return NSClassFromString(cls) != Nil;
        }, kCFCoreFoundationVersionNumber)) {
            CLOG("[tw] injection filter does not match host: %s", name.UTF8String);
            continue;
        }
        NSString *marker = [@"constructor-v2:" stringByAppendingString:name];
        [marker writeToFile:pending atomically:YES encoding:NSUTF8StringEncoding error:nil];
        snprintf(g_last_tweak_name, sizeof(g_last_tweak_name), "%s", marker.UTF8String);
        @try {
            sbh_load_tweak_dependencies(path, g_tweak_source_directories[path] ?: path.stringByDeletingLastPathComponent);
            sbh_install_cephei_ipc_bridge();
            sbh_install_circle_preferences_trace();
            // Never rewrite an installed file, even temporarily: a crash could
            // leave dpkg's copy changed. Prepare a separate, versioned copy.
            // A library dropped in by hand (Documents/tweaks) has no package
            // signature; prepare a signed copy so it is not rejected by dyld.
            NSString *target = path;
            if (![path hasPrefix:sbh_tweak_cache()]) {
                NSError *copyError = nil;
                NSString *preparedCopy = KGPrepareInstalledSupportLibrary(path, sbh_tweak_cache(),
                    [sbh_tweak_signing_context() stringByAppendingString:@":loose-v1"],
                    ^BOOL(NSString *binary, NSError **error) {
                        return [KGIPAInstaller prepareTweakAtPath:binary error:error];
                    }, &copyError);
                if (preparedCopy) {
                    g_tweak_source_directories[preparedCopy] = path.stringByDeletingLastPathComponent;
                    sbh_refresh_tweak_links(preparedCopy.stringByDeletingLastPathComponent);
                    target = preparedCopy;
                } else {
                    CLOG("[tw] signing copy failed for %s: %s", name.UTF8String,
                         copyError.localizedDescription.UTF8String ?: "-");
                }
            }
            BOOL needsRedirect = NO;
            for (NSString *dependency in KGMachOLoadInfo(path)[@"dylibs"]) {
                if ([dependency hasSuffix:@"SpringBoard.framework/SpringBoard"]) {
                    needsRedirect = YES;
                    break;
                }
            }
            if (needsRedirect) {
                NSError *redirectError = nil;
                NSString *context = [sbh_tweak_signing_context() stringByAppendingString:@":springboard-compat-v1"];
                target = KGPrepareInstalledSupportLibrary(path, sbh_tweak_cache(), context,
                    ^BOOL(NSString *binary, NSError **error) {
                        return sbh_redirect_springboard_library(binary, error);
                    }, &redirectError);
                if (!target) {
                    CLOG("[tw] SpringBoard copy preparation failed for %s: %s", name.UTF8String,
                         redirectError.localizedDescription.UTF8String ?: "-");
                    continue;
                }
                g_tweak_source_directories[target] = g_tweak_source_directories[path] ?: path.stringByDeletingLastPathComponent;
                sbh_refresh_tweak_links(target.stringByDeletingLastPathComponent);
            }
            void *handle = sbh_dlopen_tweak(target.fileSystemRepresentation);
            if (handle) {
                loaded++;
                // Tweaks that hook the SpringBoard lifecycle loaded after its one
                // delivery. Let them opt in to a late delivery by name.
                for (NSString *late in KGParseTweakNames(KGRGetenv("KAGURA_LATE_LAUNCH_TWEAKS")))
                    if ([late isEqualToString:name]) sbh_deliver_springboard_launch_to_tweaks();
            }
            const char *error = handle ? "" : dlerror();
            CLOG("[tw] dlopen %s => %p %s", path.lastPathComponent.UTF8String, handle, error ?: "unknown loader error");
        } @catch (NSException *exception) {
            CLOG("[tw] constructor exception %s: %s", name.UTF8String, exception.reason.UTF8String);
        } @finally {
            g_last_tweak_name[0] = 0;
            [fm removeItemAtPath:pending error:nil];
        }
    }
    CLOG("[tw] loaded %d tweak(s), hooks=%d missing=%d", loaded, g_tweak_hook_count, g_tweak_hook_missing);
    [KGIPAInstaller requestInPlaceSigningWithLog:^(NSString *message) { CLOG("[inplace] %s", message.UTF8String); }];
    return loaded;
}
