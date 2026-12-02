#import "FoundationPrivate.h"
#import "KGRuntime.h"
#import "LCMachOUtils.h"
#import "LCSharedUtils.h"
#import "UIKitPrivate.h"
#import "utils.h"
#import <objc/message.h>

#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <objc/runtime.h>

#include <dlfcn.h>
#include <execinfo.h>
#include <signal.h>
#include <sys/mman.h>
#include <stdlib.h>
#include "../litehook/src/litehook.h"
#import "Tweaks.h"
#import "KGGuestSigning.h"
#import "KGCSigner.h"
#import "KGLocalSigning.h"
#include <mach-o/ldsyms.h>

extern char **environ;
static int (*appMain)(int, char**, char**);
NSUserDefaults *lcUserDefaults;
NSUserDefaults *lcSharedDefaults;
NSString *lcAppGroupPath;
NSString* lcAppUrlScheme;
NSBundle* lcMainBundle;
NSDictionary* guestAppInfo;
NSDictionary* guestContainerInfo;
NSString* lcGuestAppId;
NSString* lcLaunchURL;
bool isLiveProcess = false;
bool isSharedBundle = false;
bool isSideStore = false;
bool sideStoreExist = false;
// KAGURA Phase 3: when true, invokeAppMain() drives the guest's UI in-process instead of calling
// the guest's main() (see LCGuestUI.m).
bool g_sbhInProcUIDriver = false;
static int KGRunGuestAppInternal(const char *appName, const char *containerUUID, int argc, char *argv[], bool inProcUI);

@implementation NSUserDefaults(LiveContainer)
+ (instancetype)lcUserDefaults {
    return lcUserDefaults;
}
+ (instancetype)lcSharedDefaults {
    if(!lcUserDefaults) {
        lcSharedDefaults = [[NSUserDefaults alloc] initWithSuiteName: [LCSharedUtils appGroupID]];
    }
    return lcSharedDefaults;
}
+ (NSString *)lcAppGroupPath {
    return lcAppGroupPath;
}
+ (NSString *)lcAppUrlScheme {
    return lcAppUrlScheme;
}
+ (NSBundle *)lcMainBundle {
    return lcMainBundle;
}
+ (NSDictionary *)guestAppInfo {
    return guestAppInfo;
}

+ (NSDictionary *)guestContainerInfo {
    return guestContainerInfo;
}

+ (bool)isLiveProcess {
    return isLiveProcess;
}
+ (bool)isSharedApp {
    return isSharedBundle;
}
+ (bool)isSideStore {
    return isSideStore;
}
+ (bool)sideStoreExist {
    return sideStoreExist;
}

+ (NSString*)lcGuestAppId {
    return lcGuestAppId;
}
+ (NSString*)lcLaunchURL {
    return lcLaunchURL;
}
@end

static BOOL checkJITEnabled() {
#if TARGET_OS_MACCATALYST || TARGET_OS_SIMULATOR
    return YES;
#else
    if([lcUserDefaults boolForKey:@"LCIgnoreJITOnLaunch"]) {
        return NO;
    }
    // check if jailbroken
    if (access("/usr/lib/systemhook.dylib", R_OK) == 0) {
        return YES;
    }
    
    // check csflags
    int flags;
    csops(getpid(), 0, &flags, sizeof(flags));
    return (flags & CS_DEBUGGED) != 0;
#endif
}

static uint64_t rnd64(uint64_t v, uint64_t r) {
    r--;
    return (v + r) & ~r;
}

void overwriteMainCFBundle(void) {
    // Overwrite CFBundleGetMainBundle
    uint32_t *pc = (uint32_t *)CFBundleGetMainBundle;
    void **mainBundleAddr = 0;
    
#if !TARGET_OS_SIMULATOR
    if(@available(iOS 27.0, *)) {
        KGGuestLogf("cfbundle: using iOS 27+ (tbz) layout branch");
        // at least in iOS 27.0 db1, the logic is inversed and the __mainBundle is right after the first tbz instruction
        while (true) {
            bool isTbz = ((*pc) & 0x7F000000) == 0x36000000;
            if (isTbz) {
                // adrp <- pc-1
                // tbz <- pc
                // ldr  <- addr
                mainBundleAddr = (void **)aarch64_emulate_adrp_ldr(*(pc-1), *(uint32_t *)(pc+1), (uint64_t)(pc-1));
                break;
            }
            ++pc;
        }
    } else {
#endif
        while (true) {
            uint64_t addr = aarch64_get_tbnz_jump_address(*pc, (uint64_t)pc);
            if (addr) {
                // adrp <- pc-1
                // tbnz <- pc
                // ...
                // ldr  <- addr
                mainBundleAddr = (void **)aarch64_emulate_adrp_ldr(*(pc-1), *(uint32_t *)addr, (uint64_t)(pc-1));
                break;
            }
            ++pc;
        }
#if !TARGET_OS_SIMULATOR
    }
#endif
    assert(mainBundleAddr != NULL);
    *mainBundleAddr = (__bridge void *)NSBundle.mainBundle._cfBundle;
}

void overwriteMainNSBundle(NSBundle *newBundle) {
    // Overwrite NSBundle.mainBundle
    // iOS 16: x19 is _MergedGlobals
    // iOS 17: x19 is _MergedGlobals+4

    NSString *oldPath = NSBundle.mainBundle.executablePath;
    uint32_t *mainBundleImpl = (uint32_t *)method_getImplementation(class_getClassMethod(NSBundle.class, @selector(mainBundle)));
    for (int i = 0; i < 20; i++) {
        void **_MergedGlobals = (void **)aarch64_emulate_adrp_add(mainBundleImpl[i], mainBundleImpl[i+1], (uint64_t)&mainBundleImpl[i]);
        if (!_MergedGlobals) continue;

        // In iOS 17, adrp+add gives _MergedGlobals+4, so it uses ldur instruction instead of ldr
        if ((mainBundleImpl[i+4] & 0xFF000000) == 0xF8000000) {
            uint64_t ptr = (uint64_t)_MergedGlobals - 4;
            _MergedGlobals = (void **)ptr;
        }

        for (int mgIdx = 0; mgIdx < 20; mgIdx++) {
            if (_MergedGlobals[mgIdx] == (__bridge void *)NSBundle.mainBundle) {
                _MergedGlobals[mgIdx] = (__bridge void *)newBundle;
                break;
            }
        }
    }

    assert(![NSBundle.mainBundle.executablePath isEqualToString:oldPath]);
}

typedef struct {
    void *gap_0x0[2];                  // 0x00, 0x08
    char *mainExecutablePath_old;      // 0x10
    void *gap_0x18;                    // 0x18
    char *mainExecutablePath_18_4;     // 0x20
    size_t mainExecutablePathLen_27_0; // 0x28
} DyldConfig;
typedef struct {
    void *gap_0x0;
    DyldConfig *dyldConfig;
} DyldAPI;

int hook__NSGetExecutablePath_overwriteExecPath(DyldAPI* dyldApiInstancePtr, char* newPath, uint32_t* bufsize) {
    assert(dyldApiInstancePtr != 0);
    DyldConfig* dyldConfig = dyldApiInstancePtr->dyldConfig;
    assert(dyldConfig != 0);
    
    char** mainExecutablePathPtr = 0;
    // mainExecutablePath is at 0x10 for iOS 15~18.3.2, 0x20 for iOS 18.4+
    if(dyldConfig->mainExecutablePath_old != 0 && dyldConfig->mainExecutablePath_old[0] == '/') {
        mainExecutablePathPtr = &(dyldConfig->mainExecutablePath_old);
    } else if (dyldConfig->mainExecutablePath_18_4 != 0 && dyldConfig->mainExecutablePath_18_4[0] == '/') {
        mainExecutablePathPtr = &(dyldConfig->mainExecutablePath_18_4);
    } else {
        assert(mainExecutablePathPtr != 0);
    }

    kern_return_t ret = builtin_vm_protect(mach_task_self(), (mach_vm_address_t)dyldConfig, sizeof(dyldConfig), false, PROT_READ | PROT_WRITE);
    if(ret != KERN_SUCCESS) {
        assert(os_tpro_is_supported());
        os_thread_self_restrict_tpro_to_rw();
    }
    *mainExecutablePathPtr = newPath;
    
    // in iOS 27, the length is also cached, it's at +0x28
    if(@available(iOS 27.0, *)) {
        dyldConfig->mainExecutablePathLen_27_0 = strlen(newPath);
    }
    
    if(ret != KERN_SUCCESS) {
        os_thread_self_restrict_tpro_to_ro();
    }

    return 0;
}

void overwriteExecPath(const char *newExecPath) {
    // KAGURA: LiveContainer's dyld API hooking (Tweaks/Dyld.m) is not ported, and calling the real
    // _NSGetExecutablePath with a NULL size crashes, so skip rewriting dyld's exec path for now.
    (void)newExecPath;
    return;
    // dyld4 stores executable path in a different place (iOS 15.0 +)
    // https://github.com/apple-oss-distributions/dyld/blob/ce1cc2088ef390df1c48a1648075bbd51c5bbc6a/dyld/DyldAPIs.cpp#L802
    int (*orig__NSGetExecutablePath)(void* dyldPtr, char* buf, uint32_t* bufsize);
    performHookDyldApi("_NSGetExecutablePath", 2, (void**)&orig__NSGetExecutablePath, hook__NSGetExecutablePath_overwriteExecPath);
    _NSGetExecutablePath((char*)newExecPath, NULL);
    // put the original function back
    performHookDyldApi("_NSGetExecutablePath", 2, (void**)&orig__NSGetExecutablePath, orig__NSGetExecutablePath);
}

static void *getAppEntryPoint(void *handle) {
    uint32_t entryoff = 0;
    const struct mach_header_64 *header = (struct mach_header_64 *)getGuestAppHeader();
    uint8_t *imageHeaderPtr = (uint8_t*)header + sizeof(struct mach_header_64);
    struct load_command *command = (struct load_command *)imageHeaderPtr;
    for(int i = 0; i < header->ncmds; ++i) {
        if(command->cmd == LC_MAIN) {
            struct entry_point_command ucmd = *(struct entry_point_command *)imageHeaderPtr;
            entryoff = ucmd.entryoff;
            break;
        }
        imageHeaderPtr += command->cmdsize;
        command = (struct load_command *)imageHeaderPtr;
    }
    assert(entryoff > 0);
    return (void *)header + entryoff;
}

static NSString* invokeAppMain(NSString *selectedApp, NSString *selectedContainer, int argc, char *argv[]) {
    NSString *appError = nil;
    if([[lcUserDefaults objectForKey:@"LCWaitForDebugger"] boolValue]) {
        sleep(100);
    }
    if (!KGRGetenv("KAGURA_SKIP_CERT_CHECK") && !LCSharedUtils.certificatePassword && !isSideStore) {
        // JIT premise: probe JIT first (CS_DEBUGGED is set when a debugger ATTACHES —
        // e.g. lldb over the network). KAGURA_JIT_WAIT=1 extends the wait to 60s so a
        // manual attach can land; then proceed with JIT.
        BOOL jit = NO;
        int waitRounds = KGRGetenv("KAGURA_JIT_WAIT") ? 600 : 10;   /* 100ms each */
        for (int i = 0; i < waitRounds && !(jit = checkJITEnabled()); i++) {
            usleep(1000*100);
        }
        if (!jit) {
#if !TARGET_OS_SIMULATOR
            if(@available(iOS 26.0 ,*))  {
                return @"JITLess mode is required since iOS 26. Please set it up in settings. \nPlease go to LiveContainer settings -> tap \"Import Certificate from SideStore\" / \"Import Certificate\"";
            }
#endif
            appError = @"JIT was not enabled. If you want to use LiveContainer without JIT, setup JITLess mode in settings.";
            return appError;
        }
        KGGuestLogf("JIT available (CS_DEBUGGED) - running with JIT");
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *docPath = [NSString stringWithFormat:@"%s/Documents", getenv("LC_HOME_PATH")];
    
    NSURL *appGroupFolder = nil;
    
    NSString *bundlePath = 0;
    if(!isSideStore) {
        bundlePath = [NSString stringWithFormat:@"%@/Applications/%@", docPath, selectedApp];
        // NewTerm (installed by dpkg) lives inside the bindfs at var/jb/Applications — check
        // that copy first; the Documents/Applications copy is still used for payload guests.
        NSString *bindfsAppPath = [NSString stringWithFormat:@"%@/bindfs/var/jb/Applications/%@", docPath, selectedApp];
        if ([[NSFileManager defaultManager] fileExistsAtPath:[NSString stringWithFormat:@"%@/LCAppInfo.plist", bindfsAppPath]]) {
            bundlePath = bindfsAppPath;
        }
    } else if (isLiveProcess) {
        bundlePath = [[NSBundle.mainBundle.bundleURL.URLByDeletingLastPathComponent.URLByDeletingLastPathComponent URLByAppendingPathComponent:@"Frameworks/SideStoreApp.framework"] path];
    } else {
        bundlePath = [[NSBundle.mainBundle.bundleURL URLByAppendingPathComponent:@"Frameworks/SideStoreApp.framework"] path];
    }
    

    guestAppInfo = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/LCAppInfo.plist", bundlePath]];

    // not found locally, let's look for the app in shared folder
    if(!guestAppInfo) {
        NSURL *appGroupPath = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:[LCSharedUtils appGroupID]];
        appGroupFolder = [appGroupPath URLByAppendingPathComponent:@"LiveContainer"];
        bundlePath = [NSString stringWithFormat:@"%@/Applications/%@", appGroupFolder.path, selectedApp];
        guestAppInfo = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/LCAppInfo.plist", bundlePath]];
        isSharedBundle = true;
    }
    
    if(!guestAppInfo) {
        return @"App bundle not found! Unable to read LCAppInfo.plist.";
    }
    
    if([guestAppInfo[@"doUseLCBundleId"] boolValue] ) {
        NSMutableDictionary* infoPlist = [NSMutableDictionary dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/Info.plist", bundlePath]];
        CFErrorRef error = NULL;
        void* taskSelf = SecTaskCreateFromSelf(NULL);
        CFTypeRef value = SecTaskCopyValueForEntitlement(taskSelf, CFSTR("application-identifier"), &error);
        CFRelease(taskSelf);
        if (value) {
            NSString *entStr = (__bridge NSString *)value;
            CFRelease(value);
            NSRange dotRange = [entStr rangeOfString:@"."];
            if (dotRange.location != NSNotFound) {
                NSString *expectedBundleId = [entStr substringFromIndex:dotRange.location + 1];
                if(![infoPlist[@"CFBundleIdentifier"] isEqualToString:expectedBundleId]) {
                    infoPlist[@"CFBundleIdentifier"] = expectedBundleId;
                    [infoPlist writeBinToFile:[NSString stringWithFormat:@"%@/Info.plist", bundlePath] atomically:YES];
                }
            }
        }
    }
    
    NSBundle *appBundle = [[NSBundle alloc] initWithPathForMainBundle:bundlePath];
    
    if(!appBundle) {
        return @"App not found";
    }
    
    // find container in Info.plist
    NSString* dataUUID = selectedContainer;
    if(!dataUUID) {
        dataUUID = guestAppInfo[@"LCDataUUID"];
    }

    if(dataUUID == nil) {
        return @"Container not found!";
    }
    
    if(isLiveProcess && !isSideStore) {
        lcAppUrlScheme = [lcUserDefaults stringForKey:@"hostUrlScheme"];
        [lcUserDefaults removeObjectForKey:@"hostUrlScheme"];
    }
    
    NSError *error;

    // Setup tweak loader
    NSString *tweakFolder = nil;
    if (isSharedBundle) {
        tweakFolder = [appGroupFolder.path  stringByAppendingPathComponent:@"Tweaks"];
    } else {
        tweakFolder = [docPath stringByAppendingPathComponent:@"Tweaks"];
    }
    setenv("LC_GLOBAL_TWEAKS_FOLDER", tweakFolder.UTF8String, 1);

    // Update TweakLoader symlink
    NSString *tweakLoaderPath = [tweakFolder stringByAppendingPathComponent:@"TweakLoader.dylib"];
    if (![fm fileExistsAtPath:tweakLoaderPath]) {
        remove(tweakLoaderPath.UTF8String);
        NSString *bundlePath = NSBundle.mainBundle.bundlePath;
        if([bundlePath hasSuffix:@"PlugIns/LiveProcess.appex"]) {
            // traverse back to LiveContainer.app
            bundlePath = bundlePath.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent;
        }
        NSString *target = [bundlePath stringByAppendingPathComponent:@"Frameworks/TweakLoader.dylib"];
        symlink(target.UTF8String, tweakLoaderPath.UTF8String);
    }

    // If JIT is enabled, bypass library validation so we can load arbitrary binaries
    bool isJitEnabled = checkJITEnabled();
    if (isJitEnabled) {
        init_bypassDyldLibValidation();
    }

    // Locate dyld image name address
    const char **path = _CFGetProcessPath();
    const char *oldPath = *path;
    
    // Overwrite @executable_path
    const char *appExecPath = appBundle.executablePath.fileSystemRepresentation;
    *path = appExecPath;
    overwriteExecPath(appExecPath);
    
    // Overwrite NSUserDefaults
    if([guestAppInfo[@"doUseLCBundleId"] boolValue]) {
        lcGuestAppId = guestAppInfo[@"LCOrignalBundleIdentifier"];
    } else {
        lcGuestAppId = appBundle.bundleIdentifier;
        
    }

    // Overwrite home and tmp path
    NSString *newHomePath = nil;
    NSArray<NSDictionary*>* containers = guestAppInfo[@"LCContainers"];
    NSURL* bookmarkURL = nil;

    // see if the container contains a bookmark. if so, resolve it and report error upon failure.
    if(containers && [containers isKindOfClass:NSArray.class]) {
        for(NSDictionary* container in containers){
            if(![container isKindOfClass:NSDictionary.class]) {
                continue;
            }
            if([container[@"folderName"] isEqualToString:dataUUID]) {
                NSData* bookmarkData = container[@"bookmarkData"];
                if(bookmarkData && [bookmarkData isKindOfClass:NSData.class]) {
                    // we will be killed by watchdog before timedout, so we set this error beforehand.
                    [lcUserDefaults setObject:@"Bookmark resolution timed out. Is the data storage offline?" forKey:@"error"];
                    NSError* err = nil;
                    BOOL isStale = false;
                    bookmarkURL = [NSURL URLByResolvingBookmarkData:bookmarkData options:0 relativeToURL:nil bookmarkDataIsStale:&isStale error:&err];
                    bool access = [bookmarkURL startAccessingSecurityScopedResource];
                    if(!bookmarkURL || !access) {
                        return [@"Bookmark resolution failed or unable to access the container. You might need to readd the data storage. %@" stringByAppendingString:err.localizedDescription];
                    }
                    [lcUserDefaults removeObjectForKey:@"error"];
                }
                break;
            }
        }
    }
    
    if(isSideStore) {
        if(isLiveProcess) {
            newHomePath = [lcUserDefaults stringForKey:@"specifiedSideStoreContainerPath"];;
            [lcUserDefaults removeObjectForKey:@"specifiedSideStoreContainerPath"];
        } else {
            newHomePath = [docPath stringByAppendingPathComponent:@"SideStore"];
        }
    } else if (bookmarkURL) {
        newHomePath = bookmarkURL.path;
    } else if(isSharedBundle) {
        newHomePath = [NSString stringWithFormat:@"%@/Data/Application/%@", appGroupFolder.path, dataUUID];
        
    } else {
        newHomePath = [NSString stringWithFormat:@"%@/Data/Application/%@", docPath, dataUUID];
    }
    
    
    NSString *newTmpPath = [newHomePath stringByAppendingPathComponent:@"tmp"];
    remove(newTmpPath.UTF8String);
    symlink(getenv("TMPDIR"), newTmpPath.UTF8String);
    
    if([guestAppInfo[@"doSymlinkInbox"] boolValue]) {
        NSString* inboxSymlinkPath = [NSString stringWithFormat:@"%s/%@-Inbox", getenv("TMPDIR"), [appBundle bundleIdentifier]];
        NSString* inboxPath = [newHomePath stringByAppendingPathComponent:@"Inbox"];
        
        if (![fm fileExistsAtPath:inboxPath]) {
            [fm createDirectoryAtPath:inboxPath withIntermediateDirectories:YES attributes:nil error:&error];
        }
        if([fm fileExistsAtPath:inboxSymlinkPath]) {
            NSString* fileType = [fm attributesOfItemAtPath:inboxSymlinkPath error:&error][NSFileType];
            if(fileType == NSFileTypeDirectory) {
                NSArray* contents = [fm contentsOfDirectoryAtPath:inboxSymlinkPath error:&error];
                for(NSString* content in contents) {
                    [fm moveItemAtPath:[inboxSymlinkPath stringByAppendingPathComponent:content] toPath:[inboxPath stringByAppendingPathComponent:content] error:&error];
                }
                [fm removeItemAtPath:inboxSymlinkPath error:&error];
            }
        }
        

        symlink(inboxPath.UTF8String, inboxSymlinkPath.UTF8String);
    } else {
        NSString* inboxSymlinkPath = [NSString stringWithFormat:@"%s/%@-Inbox", getenv("TMPDIR"), [appBundle bundleIdentifier]];
        NSDictionary* targetAttribute = [fm attributesOfItemAtPath:inboxSymlinkPath error:&error];
        if(targetAttribute) {
            if(targetAttribute[NSFileType] == NSFileTypeSymbolicLink) {
                [fm removeItemAtPath:inboxSymlinkPath error:&error];
            }
        }

    }
    
    setenv("CFFIXED_USER_HOME", newHomePath.UTF8String, 1);
    setenv("HOME", newHomePath.UTF8String, 1);
    // we don't change TMP's env in case some apps clear cache by directly deleting the tmp folder,
    // which if symlinked, the new tmp cannot be recreated (#1040, #1125) or the app may camplain about the tmp folder being a symlimk (#884)

    // Setup directories
    NSArray *dirList = @[@"Library/Caches", @"Library/Cookies", @"Documents", @"SystemData"];
    for (NSString *dir in dirList) {
        NSString *dirPath = [newHomePath stringByAppendingPathComponent:dir];
        [fm createDirectoryAtPath:dirPath withIntermediateDirectories:YES attributes:nil error:nil];
    }
    
    NSString* containerInfoPath = [newHomePath stringByAppendingPathComponent:@"LCContainerInfo.plist"];
    guestContainerInfo = [NSDictionary dictionaryWithContentsOfFile:containerInfoPath];
    
    [LCSharedUtils setContainerUsingByLC:lcAppUrlScheme folderName:dataUUID auditToken:0];

    // Overwrite NSBundle
    overwriteMainNSBundle(appBundle);

    // Overwrite CFBundle
    overwriteMainCFBundle();

    // Overwrite executable info
    if(!appBundle.executablePath) {
        return @"App's executable path not found. Please try force re-signing or reinstalling this app.";
    }

    NSMutableArray<NSString *> *objcArgv = NSProcessInfo.processInfo.arguments.mutableCopy;
    objcArgv[0] = appBundle.executablePath;
    [NSProcessInfo.processInfo performSelector:@selector(setArguments:) withObject:objcArgv];
    NSProcessInfo.processInfo.processName = appBundle.infoDictionary[@"CFBundleExecutable"];
    *_CFGetProgname() = NSProcessInfo.processInfo.processName.UTF8String;
    Class swiftNSProcessInfo = NSClassFromString(@"_NSSwiftProcessInfo");
    if(swiftNSProcessInfo) {
        // Swizzle the arguments method to return the ObjC arguments
        SEL selector = @selector(arguments);
        method_setImplementation(class_getInstanceMethod(swiftNSProcessInfo, selector), class_getMethodImplementation(NSProcessInfo.class, selector));
    }
    
    // hook NSUserDefault before running libraries' initializers
    NUDGuestHooksInit();
    if(!isSideStore) {
        SecItemGuestHooksInit();
        NSFMGuestHooksInit();
        initDead10ccFix();
    }
    if(isLiveProcess) {
        NSURLSCGuestHooksInit();
    }
    // ignore setting handler from guest app
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, NSSetUncaughtExceptionHandler, hook_do_nothing, nil);
    
    BOOL hookDlopen = !isSideStore && !isSharedBundle && LCSharedUtils.certificatePassword && isLiveProcess;
    DyldHooksInit([guestAppInfo[@"hideLiveContainer"] boolValue], hookDlopen, [guestAppInfo[@"spoofSDKVersion"] unsignedIntValue]);
    KGGuestLogf("lc: dyld hooks returned");
    
    if([guestContainerInfo[@"spoofIdentifierForVendor"] boolValue]) {
        NSString* idForVendorStr = guestContainerInfo[@"spoofedIdentifierForVendor"];
        if([idForVendorStr isKindOfClass:NSString.class]) {
            NSUUID* idForVendorUUID = [[NSUUID UUID] initWithUUIDString:idForVendorStr];
            if(idForVendorUUID) {
                IDFVHookInit(idForVendorUUID);
            }
        }
    }
    
    bool is32bit = [guestAppInfo[@"is32bit"] boolValue];
    if(is32bit) {
        [lcUserDefaults removeObjectForKey:@"LC32BitTranslationLayerLogFile"];
        if (!isJitEnabled) {
            return @"JIT is required to run 32-bit apps.";
        }
        
        NSString *selected32BitLayer = guestAppInfo[@"selected32BitEmulator"] ?: [lcSharedDefaults stringForKey:@"LCSelected32BitEmulator"];
        if(selected32BitLayer.length == 0) {
            appError = @"No 32-bit emulator selected";
            NSLog(@"[LCBootstrap] %@", appError);
            *path = oldPath;
            return appError;
        }
        NSBundle *selected32bitLayerBundle = [NSBundle bundleWithPath:[NSString stringWithFormat:@"%@/Applications/%@", docPath, selected32BitLayer]];
        if(!selected32bitLayerBundle) {
            selected32bitLayerBundle = [NSBundle bundleWithPath:[NSString stringWithFormat:@"%@/Applications/%@", appGroupFolder.path, selected32BitLayer]];
        }
        if(!selected32bitLayerBundle) {
            appError = @"The specified 32-bit emulator app is not found";
            NSLog(@"[LCBootstrap] %@", appError);
            *path = oldPath;
            return appError;
        }
        // maybe need to save selected32bitLayerBundle to static variable?
        appExecPath = strdup(selected32bitLayerBundle.executablePath.UTF8String);
        overwriteExecPath(appExecPath);
    }
    if(![guestAppInfo[@"dontInjectTweakLoader"] boolValue]) {
        tweakLoaderLoaded = true;
    }
    
    // Preload executable to bypass RT_NOLOAD
    appMainImageIndex = _dyld_image_count();
    __block void *appHandle = 0;
    void (^dlopenBlock)(void) = ^{
        appHandle = dlopen_nolock(appExecPath, RTLD_LAZY|RTLD_GLOBAL|RTLD_FIRST);
    };
    
    BOOL is27up = false;
    if(@available(iOS 27, *)) { is27up = true; }
    KGGuestLogf("lc: dlopen begin path=%s segMismatch=%d is27=%d", appExecPath, [guestAppInfo[@"segCountMismatch"] boolValue], is27up);
    [KGGuestSigning reportLaunchStage:@"loadStarted" code:0];
    if(is27up && [guestAppInfo[@"segCountMismatch"] boolValue]) {
        bypass_seg_count_check(dlopenBlock);
    } else {
        dlopenBlock();
    }
    appExecutableHandle = appHandle;
    const char *dlerr = dlerror();
    // Logging resolves symbols itself and can replace dyld's thread-local error.
    // Own the message before any diagnostic call.
    NSString *loadError = dlerr ? @(dlerr) : nil;
    KGGuestLogf("lc: dlopen returned handle=%p error=%s", appHandle, loadError.UTF8String ?: "(none)");
    
    if (!appHandle || (uint64_t)appHandle > 0xf00000000000) {
        [KGGuestSigning reportLaunchStage:@"failed" code:3];
        if (loadError) {
            appError = loadError;
        } else {
            appError = @"dlopen: an unknown error occurred";
        }
        NSLog(@"[LCBootstrap] %@", appError);
        *path = oldPath;
        return appError;
    }
    
    if([guestAppInfo[@"dontInjectTweakLoader"] boolValue] && ![guestAppInfo[@"dontLoadTweakLoader"] boolValue]) {
        tweakLoaderLoaded = true;
        if([guestAppInfo[@"hideLiveContainer"] boolValue]) {
            dlopen([lcMainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/TweakLoader.dylib"].UTF8String, RTLD_LAZY|RTLD_GLOBAL);
        } else {
            dlopen("@loader_path/../TweakLoader.dylib", RTLD_LAZY|RTLD_GLOBAL);
        }
    }
    
    if(isSideStore) {
        tweakLoaderLoaded = true;
        dlopen([lcMainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/TweakLoader.dylib"].UTF8String, RTLD_LAZY|RTLD_GLOBAL);
    }
    
    if(sideStoreExist) {
        if (!isLiveProcess && (isSideStore || ![guestAppInfo[@"dontInjectTweakLoader"] boolValue])) {
            dlopen([lcMainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/SideStoreSupport.framework/SideStoreSupport"].UTF8String, RTLD_LAZY);
        } else if (isLiveProcess && isSideStore) {
            dlopen([lcMainBundle.bundlePath stringByAppendingPathComponent:@"../../Frameworks/SideStoreSupport.framework/SideStoreSupport"].UTF8String, RTLD_LAZY);
        }
    }
    
    // Fix dynamic properties of some apps
    [NSUserDefaults performSelector:@selector(initialize)];

    // Attempt to load the bundle. 32-bit bundle will always fail because of 32-bit main executable, so ignore it
    if (!is32bit && ![appBundle loadAndReturnError:&error]) {
        [KGGuestSigning reportLaunchStage:@"failed" code:4];
        appError = error.localizedDescription;
        NSLog(@"[LCBootstrap] loading bundle failed: %@", error);
        *path = oldPath;
        return appError;
    }
    NSLog(@"[LCBootstrap] loaded bundle");
    KGGuestLogf("lc: bundle load returned");

    // The guest image was dlopen'ed after the first bindfs rebind pass. litehook's
    // add-image callback does not reliably patch dlopen'ed images on iOS 27, so apply
    // the /var/jb and /var/lib mappings to the guest's own stat/open/openat GOT slots
    // before its Swift globals initialize. Without this Sileo's DpkgWrapper cannot see
    // /var/lib/dpkg/status and initializes installedPackages from an empty URL.
    {
        extern void KGBindfsRebindCGuests(void);
        KGBindfsRebindCGuests();
    }
    KGGuestLogf("lc: guest rebind done");

    // Find main()
    appMain = getAppEntryPoint(appHandle);
    KGGuestLogf("lc: entry=%p", appMain);
    if (!appMain) {
        [KGGuestSigning reportLaunchStage:@"failed" code:5];
        appError = @"Could not find the main entry point";
        NSLog(@"[LCBootstrap] %@", appError);
        *path = oldPath;
        return appError;
    }

    // Go!
    NSLog(@"[LCBootstrap] jumping to main %p", appMain);
    if (g_sbhInProcUIDriver) {
        // KAGURA Phase 3: instead of running the guest's UIApplicationMain (which would take over
        // the whole process), drive the guest's UIApplicationDelegate inside the host's own app.
        // The driver lives in LCGuestUI.m, which is only linked into the host app (the appex has
        // no UIApplication), so resolve it dynamically.
        int (*driverStart)(NSBundle *, NSString *) = (int (*)(NSBundle *, NSString *))dlsym(RTLD_DEFAULT, "KGGuestUIDriverStart");
        if (!driverStart) return @"guest UI driver is not linked into this binary";
        int rc = driverStart(appBundle, selectedApp);
        return [NSString stringWithFormat:@"guest UI driver returned %d", rc];
    }
    int ret;
    [KGGuestSigning reportLaunchStage:@"loadCompleted" code:0];
    [KGGuestSigning reportLaunchStage:@"mainEntered" code:0];
    if(!is32bit) {
        argv[0] = (char *)appExecPath;
        ret = appMain(argc, argv, environ);
    } else {
        char *argv32[] = {(char*)appExecPath, (char*)*path, NULL};
        ret = appMain(sizeof(argv32)/sizeof(*argv32) - 1, argv32, environ);
    }
    KGGuestLogf("lc: guest main returned %d", ret);
    return [NSString stringWithFormat:@"App returned from its main function with code %d.", ret];
}

static void exceptionHandler(NSException *exception) {
    [KGGuestSigning reportLaunchStage:@"failed" code:7];
    NSString *error = [NSString stringWithFormat:@"%@\nCall stack: %@", exception.reason, exception.callStackSymbols];
    if(isLiveProcess) {
        NSExtensionContext *context = [NSClassFromString(@"LiveProcessHandler") extensionContext];
        [context cancelRequestWithError:[NSError errorWithDomain:@"LiveProcess" code:1 userInfo:@{NSLocalizedDescriptionKey: error}]];
    } else {
        [lcUserDefaults setObject:error forKey:@"error"];
    }
}

int LiveContainerMain(int argc, char *argv[]) {
    lcMainBundle = [NSBundle mainBundle];
    lcUserDefaults = NSUserDefaults.standardUserDefaults;
    
    lcSharedDefaults = [[NSUserDefaults alloc] initWithSuiteName: [LCSharedUtils appGroupID]];
    lcAppUrlScheme = NSBundle.mainBundle.infoDictionary[@"CFBundleURLTypes"][0][@"CFBundleURLSchemes"][0];
    lcAppGroupPath = [[NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:[NSClassFromString(@"LCSharedUtils") appGroupID]] path];
    isLiveProcess = [lcAppUrlScheme isEqualToString:@"liveprocess"];
    setenv("LC_HOME_PATH", getenv("HOME"), 0);

    NSString *selectedApp = [lcUserDefaults stringForKey:@"selected"];
    NSString *selectedContainer = [lcUserDefaults stringForKey:@"selectedContainer"];
    NSString *launchUrl = nil;
    do {
        if(selectedApp) {
            launchUrl = [lcUserDefaults stringForKey:@"launchAppUrlScheme"];
            break;
        }
        // check launch task in shared defaults
        NSString* scheemFromLaunchExtension = [lcSharedDefaults stringForKey:@"LCLaunchExtensionScheme"];
        if(![scheemFromLaunchExtension isEqualToString:lcAppUrlScheme]) break;
        NSString* selectedAppFromLaunchExtension = [lcSharedDefaults stringForKey:@"LCLaunchExtensionBundleID"];
        if(!selectedAppFromLaunchExtension) break;
        NSDate* launchDate = [lcSharedDefaults objectForKey:@"LCLaunchExtensionLaunchDate"];
        NSTimeInterval secondsSinceDate = [launchDate timeIntervalSinceNow];
        if (secondsSinceDate >= 0 || secondsSinceDate < -3.0) break;
        
        selectedApp = selectedAppFromLaunchExtension;
        selectedContainer = [lcSharedDefaults stringForKey:@"LCLaunchExtensionContainerName"];
        launchUrl = [lcSharedDefaults stringForKey:@"LCLaunchExtensionLaunchURL"];
        
        [lcSharedDefaults removeObjectForKey:@"LCLaunchExtensionBundleID"];
        if (selectedContainer) [lcSharedDefaults removeObjectForKey:@"LCLaunchExtensionContainerName"];
        if (launchUrl) [lcSharedDefaults removeObjectForKey:@"LCLaunchExtensionLaunchURL"];
    } while (0);
    
    NSString* lastLaunchDataUUID;
    if(!isLiveProcess) {
        lastLaunchDataUUID = [lcUserDefaults objectForKey:@"lastLaunchDataUUID"];
    } else {
        lastLaunchDataUUID = selectedContainer;
    }
    
    // we put all files in app group after fixing 0xdead10cc. This call is here in case user upgraded lc with app's data in private Library/SharedDocuments
    [LCSharedUtils moveSharedAppFolderBack];
    
    if(lastLaunchDataUUID) {
        NSString* lastLaunchType = [lcUserDefaults objectForKey:@"lastLaunchType"];
        NSString* preferencesTo;
        if([lastLaunchType isEqualToString:@"Shared"]) {
            preferencesTo = [LCSharedUtils.appGroupPath.path stringByAppendingPathComponent:[NSString stringWithFormat:@"LiveContainer/Data/Application/%@/Library/Preferences", lastLaunchDataUUID]];
        } else {
            NSString *docPath = [NSString stringWithFormat:@"%s/Documents", getenv("LC_HOME_PATH")];
            preferencesTo = [docPath stringByAppendingPathComponent:[NSString stringWithFormat:@"Data/Application/%@/Library/Preferences", lastLaunchDataUUID]];
        }
        // recover preferences
        // this is not needed anymore, it's here for backward competability
        [LCSharedUtils dumpPreferenceToPath:preferencesTo dataUUID:lastLaunchDataUUID];
        if(!isLiveProcess) {
            [lcUserDefaults removeObjectForKey:@"lastLaunchDataUUID"];
            [lcUserDefaults removeObjectForKey:@"lastLaunchType"];
        }
    }
    // in case some weird apps remove the tmp folder
    [NSFileManager.defaultManager createDirectoryAtPath:@(getenv("TMPDIR")) withIntermediateDirectories:YES attributes:nil error:nil];
    
    if([selectedApp isEqualToString:@"ui"]) {
        selectedApp = nil;
        [lcUserDefaults removeObjectForKey:@"selected"];
        [lcUserDefaults removeObjectForKey:@"selectedContainer"];
    }
    
    if(isLiveProcess) {
        sideStoreExist = [NSFileManager.defaultManager fileExistsAtPath:[lcMainBundle.bundlePath stringByAppendingPathComponent:@"../../Frameworks/SideStoreApp.framework"]];
    } else {
        sideStoreExist = [NSFileManager.defaultManager fileExistsAtPath:[lcMainBundle.bundlePath stringByAppendingPathComponent:@"Frameworks/SideStoreApp.framework"]];
    }

    if([lcUserDefaults boolForKey:@"LCOpenSideStore"] || [selectedApp isEqualToString:@"builtinSideStore"]) {
        if(sideStoreExist) {
            isSideStore = true;
        } else {
            [lcUserDefaults setBool:NO forKey:@"LCOpenSideStore"];
        }
    }
    
    if(selectedApp && !isSideStore && !selectedContainer) {
        selectedContainer = [LCSharedUtils findDefaultContainerWithBundleId:selectedApp];
    }
    NSString* runningLC = [LCSharedUtils getContainerUsingLCSchemeWithFolderName:selectedContainer];
    // if another instance is running, we just switch to that one, these should be called after uiapplication initialized
    // however if the running lc is liveprocess and current lc is livecontainer1 we just continue
    if(selectedApp && runningLC) {
        [lcUserDefaults removeObjectForKey:@"selected"];
        [lcUserDefaults removeObjectForKey:@"selectedContainer"];
        
        if([runningLC hasSuffix:@"liveprocess"]) {
            runningLC = runningLC.stringByDeletingPathExtension;
        }
        
        NSString* selectedAppBackUp = selectedApp;
        selectedApp = nil;
        dispatch_time_t delay = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC));
        dispatch_after(delay, dispatch_get_main_queue(), ^{
            // Base64 encode the data
            NSString* urlStr;
            if(selectedContainer) {
                urlStr = [NSString stringWithFormat:@"%@://livecontainer-launch?bundle-name=%@&container-folder-name=%@", runningLC, selectedAppBackUp, selectedContainer];
            } else {
                urlStr = [NSString stringWithFormat:@"%@://livecontainer-launch?bundle-name=%@", runningLC, selectedAppBackUp];
            }
            
            NSURL* url = [NSURL URLWithString:urlStr];
            if([[NSClassFromString(@"UIApplication") sharedApplication] canOpenURL:url]){
                [[NSClassFromString(@"UIApplication") sharedApplication] openURL:url options:@{} completionHandler:nil];
                
                NSString *launchUrl = [lcUserDefaults stringForKey:@"launchAppUrlScheme"];
                // also pass url scheme to another lc
                if(launchUrl) {
                    [lcUserDefaults removeObjectForKey:@"launchAppUrlScheme"];

                    // Base64 encode the data
                    NSData *data = [launchUrl dataUsingEncoding:NSUTF8StringEncoding];
                    NSString *encodedUrl = [data base64EncodedStringWithOptions:0];
                    
                    NSString* finalUrl = [NSString stringWithFormat:@"%@://open-url?url=%@", runningLC, encodedUrl];
                    NSURL* url = [NSURL URLWithString: finalUrl];
                    
                    [[NSClassFromString(@"UIApplication") sharedApplication] openURL:url options:@{} completionHandler:nil];

                }
            }
        });

    }
    NSSetUncaughtExceptionHandler(&exceptionHandler);
    if (selectedApp || isSideStore) {
        [lcUserDefaults removeObjectForKey:@"selected"];
        [lcUserDefaults removeObjectForKey:@"selectedContainer"];
        if(launchUrl) {
            lcLaunchURL = launchUrl;
            [lcUserDefaults removeObjectForKey:@"launchAppUrlScheme"];
        }
        NSString *appError = invokeAppMain(selectedApp, selectedContainer, argc, argv);
        if (appError) {
            [KGGuestSigning reportLaunchStage:@"failed" code:6];
            if(isLiveProcess) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(100 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                    NSExtensionContext *context = [NSClassFromString(@"LiveProcessHandler") extensionContext];
                    [context cancelRequestWithError:[NSError errorWithDomain:@"LiveProcess" code:1 userInfo:@{NSLocalizedDescriptionKey: appError}]];
                    exit(1);
                });
                // spin and wait for iOS to terminate
                CFRunLoopRun();
            } else {
                [lcUserDefaults setObject:appError forKey:@"error"];
                // potentially unrecovable state, exit now
                return 1;
            }
        }
    }
    
    if(isLiveProcess) {
        NSLog(@"LiveProcess should not launch lcui!");
        return 0;
    }
    
    // put back cookies
    NSFileManager *fm = [NSFileManager defaultManager];
    NSURL *libraryURL = [fm URLsForDirectory:NSLibraryDirectory inDomains:NSUserDomainMask].firstObject;;
    NSURL *cookies2URL = [libraryURL URLByAppendingPathComponent:@"Cookies2"];
    
    BOOL isDir = NO;
    if ([fm fileExistsAtPath:cookies2URL.path isDirectory:&isDir] && isDir) {
        NSError *error = nil;
        NSURL *cookiesURL  = [libraryURL URLByAppendingPathComponent:@"Cookies"];
        // Remove old Caches folder if exists
        if ([fm fileExistsAtPath:cookiesURL.path]) {
            if ([fm removeItemAtURL:cookiesURL error:&error]) {
                [fm moveItemAtURL:cookies2URL toURL:cookiesURL error:&error];
            } else{
                NSLog(@"Failed to remove old Cookies folder: %@", error);
            }
        }
    }
    
    void *LiveContainerSwiftUIHandle = dlopen("@executable_path/Frameworks/LiveContainerSwiftUI.framework/LiveContainerSwiftUI", RTLD_LAZY);
    NSCAssert(LiveContainerSwiftUIHandle, @"%s", dlerror());
    
    if(sideStoreExist) {
        void* sideStoreHandle = dlopen("@executable_path/Frameworks/SideStoreSupport.framework/SideStoreSupport", RTLD_LAZY);
    }

    if ([lcUserDefaults boolForKey:@"LCLoadTweaksToSelf"]) {
        NSString *tweakFolder = nil;
        if (isSharedBundle) {
            NSURL *appGroupPath = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:[LCSharedUtils appGroupID]];
            tweakFolder = [appGroupPath.path stringByAppendingPathComponent:@"LiveContainer/Tweaks"];
        } else {
            NSString *docPath = [NSFileManager.defaultManager URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].lastObject.path;
            tweakFolder = [docPath stringByAppendingPathComponent:@"Tweaks"];
        }
        setenv("LC_GLOBAL_TWEAKS_FOLDER", tweakFolder.UTF8String, 1);
#if TARGET_OS_MACCATALYST || TARGET_OS_SIMULATOR
        extern void DyldHookLoadableIntoProcess(void);
        DyldHookLoadableIntoProcess();
#endif
        dlopen("@executable_path/Frameworks/TweakLoader.dylib", RTLD_LAZY);
    }

    int (*LiveContainerSwiftUIMain)(void) = dlsym(LiveContainerSwiftUIHandle, "main");
    return LiveContainerSwiftUIMain();

}

#ifdef DEBUG
int callAppMain(int argc, char *argv[], char *envp[]) {
    assert(appMain != NULL);
    __attribute__((musttail)) return appMain(argc, argv, envp);
}
#endif

// --- KAGURA integration -----------------------------------------------------
// Run a guest app (e.g. Sileo) from $HOME/Documents/Applications/<name>. The guest must already be
// signed by the host's certificate (iOS 26+ cannot use the dyld bypass).
// Progress goes to stderr and $TMPDIR/kagura.log via KGGuestLogf (defined in KGGuestDyldHooks.m).
#define KG_LOG(...) KGGuestLogf(__VA_ARGS__)

// Diagnostic: once the guest's run loop is going, report what is actually on screen (scenes,
// windows, key window's root view controller). This is how we verify the guest UI came up.
// With KAGURA_GUEST_SCREENSHOT=1 it also writes a PNG of the key window to $TMPDIR.
static void KGScheduleGuestUIProbe(void) {
    BOOL takeScreenshot = KGRGetenv("KAGURA_GUEST_SCREENSHOT") != NULL;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try {
            Class UIApplicationClass = NSClassFromString(@"UIApplication");
            id app = [UIApplicationClass performSelector:sel_registerName("sharedApplication")];
            NSSet *scenes = [app performSelector:sel_registerName("connectedScenes")];
            NSArray *windows = [app performSelector:sel_registerName("windows")];
            id keyWindow = [app performSelector:sel_registerName("keyWindow")];
            id rootViewController = [keyWindow performSelector:sel_registerName("rootViewController")];
            BOOL hidden = [[keyWindow valueForKey:@"hidden"] boolValue];
            CGRect frame = [[keyWindow valueForKey:@"frame"] CGRectValue];
            KG_LOG("ui-probe: scenes=%lu windows=%lu key=%s hidden=%d frame=%.0fx%.0f rootVC=%s",
                     (unsigned long)scenes.count, (unsigned long)windows.count,
                     keyWindow ? object_getClassName(keyWindow) : "(nil)",
                     (int)hidden, frame.size.width, frame.size.height,
                     rootViewController ? object_getClassName(rootViewController) : "(nil)");

            // Confirm the main-bundle swap took effect (the guest's NSBundle/CFBundle is now "main").
            CFBundleRef cfMainBundle = CFBundleGetMainBundle();
            CFStringRef cfMainBundleId = cfMainBundle ? CFBundleGetIdentifier(cfMainBundle) : NULL;
            KG_LOG("ui-probe: NSBundle.mainBundle=%s id=%s CFBundle.main=%s",
                     NSBundle.mainBundle.bundlePath.UTF8String,
                     NSBundle.mainBundle.bundleIdentifier.UTF8String ?: "(nil)",
                     cfMainBundleId ? [(__bridge NSString *)cfMainBundleId UTF8String] : "(nil)");

            if (takeScreenshot && keyWindow) {
                UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:frame.size];
                UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
                    [(UIWindow *)keyWindow drawViewHierarchyInRect:frame afterScreenUpdates:YES];
                }];
                NSData *png = UIImagePNGRepresentation(image);
                const char *tmpDir = getenv("TMPDIR");
                NSString *path = [NSString stringWithFormat:@"%s/sileo_probe.png", tmpDir ?: "/tmp"];
                BOOL wrote = [png writeToFile:path atomically:YES];
                KG_LOG("ui-probe: screenshot %s bytes=%lu -> %s",
                         wrote ? "written" : "FAILED", (unsigned long)png.length, path.UTF8String);
            }
        } @catch (NSException *exception) {
            KG_LOG("ui-probe: exception %s", exception.reason.UTF8String);
        }
    });
}

int KGRunGuestApp(const char *appName, const char *containerUUID, int argc, char *argv[]) {
    return KGRunGuestAppInternal(appName, containerUUID, argc, argv, false);
}

// Same as KGRunGuestApp, but the guest's UI is driven inside this (host) process instead of
// running the guest's UIApplicationMain. Returns 0 when the driver returned (guest UI is up).
int KGRunGuestAppUI(const char *appName, const char *containerUUID, int argc, char *argv[]) {
    // The in-process path is entered from the running host (icon tap), where no certificate
    // password/JIT set-up exists; the guest is already signed by this app's certificate.
    setenv("KAGURA_SKIP_CERT_CHECK", "1", 0);
    return KGRunGuestAppInternal(appName, containerUUID, argc, argv, true);
}

// Host-side snapshots, filled at main() entry (see main.m) before LC hooks run.
char g_sbhHostHome[1024] = {0};
char g_sbhHostAppBundle[1024] = {0};

// Signing identity handed over by the host in the launch request. The appex
// patches guest binaries in place and must re-sign them with the same team the
// extension itself is signed by; the keychain item is not visible here.
NSData *g_sbhGuestSigningP12 = nil;
NSString *g_sbhGuestSigningPass = nil;
void KGSetGuestSigningCredentials(NSData *p12, NSString *pass) {
    if ([p12 isKindOfClass:NSData.class] && p12.length && p12.length <= 4 * 1024 * 1024) {
        g_sbhGuestSigningP12 = p12;
        g_sbhGuestSigningPass = [pass isKindOfClass:NSString.class] ? pass : @"";
    }
}

// Identity used for the final signing gate: the one handed over by the host (appex), the
// host's own imported identity, or - development builds only - the bundled one.
static void KGResolveGuestSigning(NSData **p12, NSString **pass) {
    *p12 = nil; *pass = nil;
    if (g_sbhGuestSigningP12) { *p12 = g_sbhGuestSigningP12; *pass = g_sbhGuestSigningPass ?: @""; return; }
    Class environment = NSClassFromString(@"KGEnvironmentStore");
    SEL credentialsSel = NSSelectorFromString(@"signingCredentials");
    if (environment && [environment respondsToSelector:credentialsSel]) {
        NSDictionary *credentials = ((NSDictionary *(*)(id, SEL))objc_msgSend)(environment, credentialsSel);
        if ([credentials[@"p12"] isKindOfClass:NSData.class]) {
            *p12 = credentials[@"p12"];
            *pass = [credentials[@"password"] isKindOfClass:NSString.class] ? credentials[@"password"] : @"";
            return;
        }
    }
    NSData *bundled = [NSData dataWithContentsOfFile:
        [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"P12/devidentity.p12"]];
    if (bundled) {
        NSString *password = KGLocalSigningPassword();
        if (password.length) { *p12 = bundled; *pass = password; }
    }
}

// The appex CodeDirectory identifier (.LiveProcess) is not the identifier in
// the containing app's provisioning profile. AMFI selects the profile by the
// signed identifier, so guests must use the host app's identifier. The host
// passes its CFBundleIdentifier in the launch request; this is more reliable
// than walking up from the extension bundle inside PluginKit.
NSString *KGAppexHostIdentifier = nil;

static NSString *KGContainingAppIdentifier(void) {
    if (KGAppexHostIdentifier.length) return KGAppexHostIdentifier;
    NSURL *bundle = NSBundle.mainBundle.bundleURL;
    NSURL *app = [[bundle URLByDeletingLastPathComponent] URLByDeletingLastPathComponent];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
        [[app URLByAppendingPathComponent:@"Info.plist"] path]];
    NSString *identifier = info[@"CFBundleIdentifier"];
    return identifier.length ? identifier : NSBundle.mainBundle.bundleIdentifier;
}

// Final gate before invokeAppMain/dlopen on EVERY route (dpkg-staged, Sileo payload, IPA
// guests, cached copies): see KGGuestSigning. NO means the guest must not be loaded.
static BOOL KGFinalizeStagedGuest(NSString *appPath, NSString *appsDir, NSString *appNameStr, NSString **reason) {
    NSData *p12 = nil; NSString *pass = nil;
    KGResolveGuestSigning(&p12, &pass);
    NSString *processTeam = NSBundle.mainBundle.executablePath.length
        ? [KGCSigner teamIDOfFileAt:NSBundle.mainBundle.executablePath] : nil;
    // Mapped guests run with this process's rights: sign under its own identifier so AMFI
    // selects this process's provisioning profile for them.
    NSString *processIdentifier = KGContainingAppIdentifier();
    NSString *stamp = [appsDir stringByAppendingPathComponent:[NSString stringWithFormat:@".KAGURA-%@.signed", appNameStr]];
    NSString *report = nil; NSError *error = nil;
    BOOL ok = [KGGuestSigning finalizeGuestAt:appPath stampPath:stamp p12:p12 pass:pass processTeam:processTeam
                           processIdentifier:processIdentifier report:&report error:&error];
    if (getenv("KAGURA_SIGNING_DEBUG")) {
        NSString *line = [NSString stringWithFormat:@"ok=%d app=%@ processTeam=%@ processID=%@ identityBytes=%lu report=%@ reason=%@\n",
            (int)ok, appPath.lastPathComponent, processTeam ?: @"-", processIdentifier ?: @"-",
            (unsigned long)p12.length, report ?: @"-", error.localizedDescription ?: @"-"];
        NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA"];
        [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *path = [dir stringByAppendingPathComponent:@"signing.log"];
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!h) { [NSFileManager.defaultManager createFileAtPath:path contents:nil attributes:nil]; h = [NSFileHandle fileHandleForWritingAtPath:path]; }
        @try { [h seekToEndOfFile]; [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; } @catch (__unused NSException *e) {}
        [h closeFile];
    }
    if (ok) {
        KG_LOG("guest signing ok identity=%d %@", p12.length > 0, report ?: @"");
        return YES;
    }
    if (reason) *reason = error.localizedDescription ?: @"signing failed";
    return NO;
}

// Also capture at constructor time: LiveProcess.appex links this file but has no main.m,
// and LC hooks only run later (inside invokeAppMain), so a constructor is early enough
// for both binaries.
__attribute__((constructor)) static void KGHostSnapshotCtor(void) {
    if (!g_sbhHostHome[0]) {
        const char *h = getenv("HOME");
        if (h) strlcpy(g_sbhHostHome, h, sizeof(g_sbhHostHome));
    }
    if (!g_sbhHostAppBundle[0]) {
        char buf[1024]; uint32_t sz = sizeof(buf);
        if (_NSGetExecutablePath(buf, &sz) == 0) {
            // buf = <...>/KAGURA.app/KAGURA (or LiveProcess.appex/LiveProcess)
            char *slash = strrchr(buf, '/');
            if (slash) *slash = 0;
            strlcpy(g_sbhHostAppBundle, buf, sizeof(g_sbhHostAppBundle));
        }
    }
}

static int KGRunGuestAppInternal(const char *appName, const char *containerUUID, int argc, char *argv[], bool inProcUI) {
    Class environmentStore = NSClassFromString(@"KGEnvironmentStore");
    if (environmentStore) {
        NSString *error = ((id (*)(id, SEL))objc_msgSend)(environmentStore, NSSelectorFromString(@"bootError"));
        if (error) { KG_LOG("guest launch blocked: %@", error); return 1; }
    }
    @autoreleasepool {
        KGGuestLogf("snapshot: home=%s bundle=%s", g_sbhHostHome, g_sbhHostAppBundle);
        g_sbhInProcUIDriver = inProcUI;
        lcUserDefaults = [NSUserDefaults standardUserDefaults];
        lcMainBundle = [NSBundle mainBundle];
        isLiveProcess = false;
        isSideStore = false;
        setenv("LC_HOME_PATH", g_sbhHostHome[0] ? g_sbhHostHome : getenv("HOME"), 1);
        lcAppUrlScheme = @"sbhost";

        NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome]
                                          : [NSString stringWithUTF8String:getenv("HOME")];
        NSString *doc = [home stringByAppendingPathComponent:@"Documents"];
        NSString *appsDir = [doc stringByAppendingPathComponent:@"Applications"];
        NSString *appNameStr = [NSString stringWithUTF8String:appName ? appName : "Sileo.app"];
        NSString *appPath = [appsDir stringByAppendingPathComponent:appNameStr];
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm createDirectoryAtPath:appsDir withIntermediateDirectories:YES attributes:nil error:nil];
        BOOL stagedSegMismatch = false;
        if (![appNameStr hasPrefix:@"Sileo"]) {
            NSString *bindfsAppPath = [home stringByAppendingPathComponent:
                [NSString stringWithFormat:@"Documents/bindfs/var/jb/Applications/%@", appNameStr]];
            if ([fm fileExistsAtPath:bindfsAppPath]) {
                // A stale LCAppInfo.plist inside the bindfs copy would make invokeAppMain pick the
                // bindfs path (still MH_EXECUTE) — clear it every run.
                [fm removeItemAtPath:[bindfsAppPath stringByAppendingPathComponent:@"LCAppInfo.plist"] error:nil];
                NSDictionary *gInfo = [NSDictionary dictionaryWithContentsOfFile:[bindfsAppPath stringByAppendingPathComponent:@"Info.plist"]];
                NSString *gExe = gInfo[@"CFBundleExecutable"] ?: appNameStr.stringByDeletingPathExtension;
                NSString *bindExe = [bindfsAppPath stringByAppendingPathComponent:gExe];
                NSString *stagedExe = [appPath stringByAppendingPathComponent:gExe];
                NSNumber *bindSize = [fm attributesOfItemAtPath:bindExe error:nil][NSFileSize];
                NSNumber *stagedSize = [fm attributesOfItemAtPath:stagedExe error:nil][NSFileSize];
                if (!(bindSize && stagedSize && [bindSize isEqualToNumber:stagedSize])) {
                    KG_LOG("staging dpkg guest %s -> %s", bindfsAppPath.UTF8String, appPath.UTF8String);
                    if (![fm fileExistsAtPath:bindExe]) {
                        KG_LOG("staging: original executable missing at %s", bindExe.UTF8String);
                    } else {
                        [fm removeItemAtPath:appPath error:nil];
                        NSError *cerr = nil;
                        if (![fm copyItemAtPath:bindfsAppPath toPath:appPath error:&cerr]) {
                            KG_LOG("staging copy failed: %@", cerr.localizedDescription);
                        } else {
                            // The staged copy is a fresh copy of the dpkg app: any receipt
                            // from an earlier copy no longer describes it.
                            [fm removeItemAtPath:[appsDir stringByAppendingPathComponent:
                                [NSString stringWithFormat:@".KAGURA-%@.signed", appNameStr]] error:nil];
                            __block BOOL segMismatch = false;
                            NSString *perr = LCParseMachO(stagedExe.fileSystemRepresentation, false,
                                ^(const char *p2, struct mach_header_64 *hdr, int fd2, void *fp2) {
                                    int rc = LCPatchExecSlice(p2, hdr, false);
                                    KG_LOG("exec→dylib patch rc=%d (bit2=segCountMismatch)", rc);
                                    if (rc & PATCH_EXEC_RESULT_SEG_COUNT_MISMATCH) segMismatch = true;
                                });
                            if (perr) {
                                // A half-staged copy would be reused by the size check next
                                // time; drop it (the dpkg original is untouched) and fail.
                                KG_LOG("patch failed: %@; removing staged copy", perr);
                                [fm removeItemAtPath:appPath error:nil];
                                return 1;
                            }
                            // The patch invalidated the signature; the final gate below
                            // re-signs it (and everything else) before anything is loaded.
                            stagedSegMismatch = segMismatch;
                        }
                    }
                } else {
                    KG_LOG("staged copy current (%s %llu bytes)", gExe.UTF8String, stagedSize.unsignedLongLongValue);
                }
            }
        }
        if ([appNameStr hasPrefix:@"Sileo"]) {
            // lcMainBundle may already be the GUEST's bundle (LC hooks ran first on 27.0.1);
            // always copy from the real host app bundle. (dpkg-installed guests must NOT be
            // replaced by the payload copy — that wiped NewTerm.app in testing.)
            NSString *payload = g_sbhHostAppBundle[0]
                ? [[NSString stringWithUTF8String:g_sbhHostAppBundle] stringByAppendingPathComponent:@"SileoPayload"]
                : [lcMainBundle.bundlePath stringByAppendingPathComponent:@"SileoPayload"];
            Class environment = NSClassFromString(@"KGEnvironmentStore");
            if (environment) payload = ((id (*)(id, SEL, id))objc_msgSend)(environment, NSSelectorFromString(@"componentPath:"), @"SileoPayload");
            if ([fm fileExistsAtPath:payload]) {
                NSError *e = nil;
                // Only copy when the destination is missing or stale: copying the ~5.7MB payload on
                // every launch blocked the main thread for seconds and made launches feel unstable.
                NSString *payloadBin = [payload stringByAppendingPathComponent:@"Sileo"];
                NSString *destBin = [appPath stringByAppendingPathComponent:@"Sileo"];
                NSDictionary *pattrs = [fm attributesOfItemAtPath:payloadBin error:nil];
                NSNumber *payloadSize = pattrs[NSFileSize];
                NSNumber *destSize = [fm attributesOfItemAtPath:destBin error:nil][NSFileSize];
                // The binary's size/mtime alone misses payload changes that touch only the files
                // shipped next to it (the codec dylibs), so fold every file into the signature.
                {
                    unsigned long long total = 0, files = 0, newest = 0;
                    NSDirectoryEnumerator *en = [fm enumeratorAtPath:payload];
                    for (NSString *rel in en) {
                        NSDictionary *a = [fm attributesOfItemAtPath:[payload stringByAppendingPathComponent:rel] error:nil];
                        if (!a) continue;
                        files++;
                        total += [a[NSFileSize] unsignedLongLongValue];
                        newest = MAX(newest, (unsigned long long)[a[NSFileModificationDate] timeIntervalSince1970]);
                    }
                    payloadSize = @(total + files);
                    pattrs = @{NSFileSize: payloadSize, NSFileModificationDate: [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)newest]};
                }
                // Size alone is not enough to detect staleness: two builds of the same app differ
                // only in their load commands (e.g. MH_DYLIB / LC_ID_DYLIB patching) and keep the
                // same byte count. Stamp the payload's identity (size + mtime, which the bundle
                // extraction refreshes on every install) in a sidecar next to the staged app.
                NSString *stampPath = [appsDir stringByAppendingPathComponent:
                    [NSString stringWithFormat:@".%@.payload-stamp", appNameStr]];
                NSString *wantStamp = pattrs ? [NSString stringWithFormat:@"%llu-%.0f",
                    payloadSize.unsignedLongLongValue,
                    [pattrs[NSFileModificationDate] timeIntervalSince1970]] : nil;
                if (wantStamp) wantStamp = [wantStamp stringByAppendingFormat:@"-%@", payload];
                NSString *haveStamp = [NSString stringWithContentsOfFile:stampPath
                                                               encoding:NSUTF8StringEncoding
                                                                  error:nil];
                if (payloadSize && destSize && [payloadSize isEqualToNumber:destSize]
                    && wantStamp && [wantStamp isEqualToString:haveStamp]) {
                    KG_LOG("payload already current (Sileo=%llu bytes); skipping copy", payloadSize.unsignedLongLongValue);
                } else {
                    if ([fm fileExistsAtPath:appPath]) [fm removeItemAtPath:appPath error:nil];
                    [fm copyItemAtPath:payload toPath:appPath error:&e];
                    if (wantStamp && !e) {
                        [wantStamp writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
                    }
                    KG_LOG("copied payload -> %s err=%s", appPath.UTF8String, e.localizedDescription.UTF8String ?: "(nil)");
                }
            } else {
                KG_LOG("payload not found at %s", payload.UTF8String);
            }
        }
        {
            NSString *signingReason = nil;
            if (!KGFinalizeStagedGuest(appPath, appsDir, appNameStr, &signingReason)) {
                KG_LOG("guest signing failed: %@", signingReason ?: @"Signing failed");
                return 1;
            }
        }
        NSString *uuid = containerUUID ? [NSString stringWithUTF8String:containerUUID] : @"SileoData";

        // Reserve the (simulated) data container for whatever guest we are about to load.
        {
            NSString *appContainer = [[home stringByAppendingPathComponent:@"Documents"]
                stringByAppendingPathComponent:[NSString stringWithFormat:@"Data/Application/%@", uuid]];
            [fm createDirectoryAtPath:[appContainer stringByAppendingPathComponent:@"Library/Preferences"] withIntermediateDirectories:YES attributes:nil error:nil];
        }

        // Tell the guest loader which SDK the guest binary was built with. The process main
        // executable is KAGURA (built with the iOS 27 SDK), so without this UIKit would refuse the
        // guest's legacy (non-UIScene) lifecycle. See KGGuestDyldHooks.m.
        NSString *exeName = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"]
            ?: appNameStr.stringByDeletingPathExtension;
        uint32_t guestSDKVersion = KGGuestAppSDKVersionAtPath([appPath stringByAppendingPathComponent:exeName].fileSystemRepresentation);
        KG_LOG("guest executable=%s sdk=%#x (%u.%u)", exeName.UTF8String, guestSDKVersion, guestSDKVersion >> 16, (guestSDKVersion >> 8) & 0xff);

        // The guest identity is the one ITS bundle declares (Sileo's old hardcode would claim
        // a NewTerm install inside the Sileo plist and break delegation).
        NSDictionary *guestInfo = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]];
        NSString *bundleId = guestInfo[@"CFBundleIdentifier"] ?: @"org.coolstar.SileoStore";
        NSMutableDictionary *appInfo = [@{@"LCDataUUID": uuid, @"LCOrignalBundleIdentifier": bundleId} mutableCopy];
        // A patched main-executable whose LC_DYLD_CHAINED_FIXUPS segment count disagrees with what
        // the loader computes needs the loader-side bypass (see dyld_bypass_validation.m).
        if (stagedSegMismatch) appInfo[@"segCountMismatch"] = @YES;
        if (guestSDKVersion) {
            appInfo[@"spoofSDKVersion"] = @(guestSDKVersion);
        }
        [appInfo writeToFile:[appPath stringByAppendingPathComponent:@"LCAppInfo.plist"] atomically:YES];
        NSString *container = [doc stringByAppendingPathComponent:[NSString stringWithFormat:@"Data/Application/%@", uuid]];
        [fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Library/Preferences"] withIntermediateDirectories:YES attributes:nil error:nil];
        [fm createDirectoryAtPath:[container stringByAppendingPathComponent:@"Documents"] withIntermediateDirectories:YES attributes:nil error:nil];
        KG_LOG("app=%s container=%s", appPath.UTF8String, container.UTF8String);

        KG_LOG("calling invokeAppMain app=%s uuid=%s", appNameStr.UTF8String, uuid.UTF8String);
        KGScheduleGuestUIProbe();
        NSString *err = invokeAppMain(appNameStr, uuid, argc, argv);
        KG_LOG("invokeAppMain returned: %s", err.UTF8String ?: "(nil)");
    }
    return 0;
}
