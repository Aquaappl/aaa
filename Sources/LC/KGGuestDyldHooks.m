//
//  KGGuestDyldHooks.m
//  KAGURA
//
//  Guest-side dyld hooks needed to run a legacy guest app (e.g. Sileo, built with the iOS 16.4 SDK)
//  inside the KAGURA process (built with the iOS 27 SDK).
//
//  Why this is needed: UIKit kills the process when a scene is created if the *main executable* was
//  built with a recent SDK but the app does not adopt the UIScene lifecycle. The process main
//  executable is always KAGURA, so after the guest's main-bundle swap UIKit sees "SDK 27 app without
//  a UIApplicationSceneManifest" and traps:
//      "CLIENT OF UIKIT REQUIRES UPDATE: `UIScene` life cycle is now required when building with the
//       latest SDKs. Apps that don't adopt will fail to launch."
//      (brk #1 in __UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption's block, called from
//       -[UIApplication workspace:didCreateScene:withTransitionContext:completion:])
//  The fix is to make dyld report the guest's own SDK version for the whole process, exactly the way
//  LiveContainer does it (patch the dyld4 API vtable slots used by the libSystem stubs
//  dyld_program_sdk_at_least / dyld_get_program_sdk_version).
//
//  Ported from LiveContainer's Tweaks/Dyld.m (SDK spoofing subset). Differences: the adrp/ldr pattern
//  is re-scanned per function (the two stubs have different layouts on iOS 27), failures are logged
//  instead of asserted, and no-op cases return false.
//

#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>
#import <os/log.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#import "../litehook/src/litehook.h"
#import "LCMachOUtils.h"
#import "utils.h"
#import "Tweaks.h"

typedef struct {
    uint32_t platform;
    uint32_t version;
} KGDyldBuildVersion;

// dyld_priv.h is not shipped in the SDK; declare what we need (the struct is passed in one register).
extern bool dyld_program_sdk_at_least(KGDyldBuildVersion version);
extern uint32_t dyld_get_program_sdk_version(void);

#define KG_DYLD_PLATFORM_IOS      2
#define KG_DYLD_PLATFORM_ANY      0xffffffff

static uint32_t guestAppSDKVersion = 0;
static uint32_t guestAppSDKVersionSet = 0;
static bool (*orig_dyld_program_sdk_at_least)(void *dyldApiInstancePtr, KGDyldBuildVersion version);
static uint32_t (*orig_dyld_get_program_sdk_version)(void *dyldApiInstancePtr);

#pragma mark - Logging

void KGGuestLogf(const char *format, ...) {
    char message[900];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if (n > (int)sizeof(message) - 1) {
        n = (int)sizeof(message) - 1;
    }

    char line[1024];
    int len = snprintf(line, sizeof(line), "[KGGuest] %.*s\n", n, message);
    if (len <= 0) {
        return;
    }
    // A virtual child temporarily redirects process-wide stdio to its PTY. Keep host/guest
    // diagnostics in unified log and kagura.log, not in the terminal's byte stream.
    int (*ptyActive)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "KGExecBridgePTYActive");
    // Host/guest diagnostics must not enter a guest's install log or shell output.
    if (getenv("KAGURA_LOG_STDERR") && (!ptyActive || ptyActive() == 0))
        write(STDERR_FILENO, line, (size_t)len);
    // Also surface via the unified log with public visibility so the diagnostics are readable from
    // idevicesyslog (NSLog would redact the dynamic string as <private>).
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGGuest] %{public}s", message);

    const char *tmpDir = getenv("TMPDIR");
    if (!tmpDir) {
        return;
    }
    char logPath[PATH_MAX];
    snprintf(logPath, sizeof(logPath), "%s/kagura.log", tmpDir);
    // Device copies truncate around 10 MB, which would drop exactly the newest
    // lines; keep the extension log small so the relevant tail is always readable.
    struct stat logStat;
    if (stat(logPath, &logStat) == 0 && logStat.st_size > 6 * 1024 * 1024)
        truncate(logPath, 0);
    int fd = open(logPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, line, (size_t)len);
        close(fd);
    }
}

#pragma mark - SDK version spoofing

// The guest apps we run (Sileo, ...) were built with an older SDK. Report that version instead of
// KAGURA's so UIKit takes the legacy (non-UIScene) code paths they expect.
static bool hook_dyld_program_sdk_at_least(void *dyldApiInstancePtr, KGDyldBuildVersion version) {
    if (version.platform == KG_DYLD_PLATFORM_ANY) {
        // "any platform" callers pass a version set (bitmask) instead of a linear version.
        return guestAppSDKVersionSet != 0 && version.version <= guestAppSDKVersionSet;
    }
    if (version.platform != 1 /* macOS */) {
        return version.version <= guestAppSDKVersion;
    }
    return false;
}

static uint32_t hook_dyld_get_program_sdk_version(void *dyldApiInstancePtr) {
    return guestAppSDKVersion;
}

// dyld4's sVersionMap maps "version sets" (what dyld_build_version_t{platform: 0xffffffff} callers
// pass) to linear OS versions. Only needed for the "any platform" branch above; best effort.
static uint32_t *findDyldVersionMap(void) {
    void *dyldBase = getDyldBase();
    if (!dyldBase) {
        KGGuestLogf("sdk-spoof: dyld base not found");
        return NULL;
    }

    static const char *symbolNames[] = {
        "__ZN5dyld311sVersionMapE",   // dyld3::sVersionMap (iOS 27+)
        "__ZN5dyld3L11sVersionMapE",  // dyld3::(anonymous namespace)::sVersionMap
    };
    for (size_t nameIndex = 0; nameIndex < sizeof(symbolNames) / sizeof(symbolNames[0]); nameIndex++) {
        __block uint64_t offset = 0;
        NSString *parseError = LCParseMachO("/usr/lib/dyld", true, ^(const char *path, struct mach_header_64 *header, int fd, void *filePtr) {
            if (offset || header->cputype != CPU_TYPE_ARM64) {
                return;
            }
            void *symbol = litehook_find_symbol_file((mach_header_u *)header, symbolNames[nameIndex]);
            if (symbol) {
                offset = (uint64_t)symbol - (uint64_t)header;
            }
        });
        if (offset) {
            return (uint32_t *)((char *)dyldBase + offset);
        }
        if (parseError) {
            KGGuestLogf("sdk-spoof: dyld parse failed: %s", parseError.UTF8String);
        }
    }
    return NULL;
}

static bool initGuestSDKVersionSet(void) {
    uint32_t *versionMap = findDyldVersionMap();
    if (!versionMap) {
        return false;
    }
    // The map starts with the 5.0.0 entry: { versionSet, ?, iOS version }.
    if (versionMap[0] != 0x07db0901 || versionMap[2] != 0x00050000) {
        KGGuestLogf("sdk-spoof: sVersionMap layout unexpected (%#x, %#x)", versionMap[0], versionMap[2]);
        return false;
    }

    // Struct size is not exported; the 6.0.0 entry (versionSet 0x07dc0901) reveals the stride.
    uint32_t stride = 0;
    for (int i = 1; i < 128; i++) {
        if (versionMap[i] == 0x07dc0901) {
            stride = (uint32_t)i;
            break;
        }
    }
    if (!stride) {
        KGGuestLogf("sdk-spoof: sVersionMap stride not found");
        return false;
    }

    NSOperatingSystemVersion osVersion = NSProcessInfo.processInfo.operatingSystemVersion;
    uint32_t maxVersion = ((uint32_t)osVersion.majorVersion << 16) | ((uint32_t)osVersion.minorVersion << 8);

    uint32_t *versionMapEnd = versionMap + 2560;
    uint32_t candidateVersionSet = 0;
    uint32_t nextVersionSet = 0;
    for (uint32_t *entry = versionMap; entry < versionMapEnd; entry += stride) {
        nextVersionSet = entry[2];
        if (nextVersionSet > guestAppSDKVersion) {
            break;
        }
        candidateVersionSet = entry[0];
        if (nextVersionSet >= maxVersion) {
            break;
        }
    }
    guestAppSDKVersionSet = candidateVersionSet;
    KGGuestLogf("sdk-spoof: sVersionMap=%p stride=%u versionSet=%#x", versionMap, stride, guestAppSDKVersionSet);
    return guestAppSDKVersionSet != 0;
}

// Patch the dyld4 API vtable slot behind a libSystem dyld stub. The stub loads dyld4::gAPIs,
// dereferences the vtable and calls slot `imm` after the `mov` at adrpInstPtr+6:
//   adrp x8, gAPIs
//   ldr  x0, [x8, #...]     ; x0 = gAPIs
//   ldr  x16, [x0]          ; x16 = vtable
//   ... autda ...
//   mov  x17, #imm
//   add  x16, x16, x17
//   ldr  x1, [x16]          ; slot
//   ... braa x1, x16
bool performHookDyldApi(const char *functionName, uint32_t adrpOffset, void **origFunction, void *hookFunction) {
    uint32_t *baseAddr = (uint32_t *)dlsym(RTLD_DEFAULT, functionName);
    if (!baseAddr) {
        KGGuestLogf("sdk-spoof: dlsym(%s) failed", functionName);
        return false;
    }

    // Find the gAPIs load: one adrp followed by two ldr immediates.
    uint32_t *adrpInstPtr = NULL;
    uint32_t *end = baseAddr + 200;
    for (uint32_t *cur = baseAddr + adrpOffset; cur < end; cur++) {
        if ((*cur & 0x9f000000) != 0x90000000) {
            continue;
        }
        if ((*(cur + 1) & 0xFFC00000) != 0xF9400000) {
            continue;
        }
        if ((*(cur + 2) & 0xFFC00000) != 0xF9400000) {
            continue;
        }
        adrpInstPtr = cur;
        break;
    }
    if (!adrpInstPtr) {
        KGGuestLogf("sdk-spoof: gAPIs pattern not found in %s", functionName);
        return false;
    }

    void *gdyldPtr = (void *)aarch64_emulate_adrp_ldr(*adrpInstPtr, *(adrpInstPtr + 1), (uint64_t)adrpInstPtr);
    if (!gdyldPtr || !*(void **)gdyldPtr) {
        KGGuestLogf("sdk-spoof: gAPIs value not found in %s", functionName);
        return false;
    }
    void *vtablePtr = **(void ***)gdyldPtr;

    void *vtableFunctionPtr = NULL;
    uint32_t *movInstPtr = adrpInstPtr + 6;
    if ((*movInstPtr & 0x7F800000) == 0x52800000) {
        // mov imm (64-bit) + add + ldr
        uint32_t imm16 = (*movInstPtr & 0x1FFFE0) >> 5;
        vtableFunctionPtr = (char *)vtablePtr + imm16;
    } else if ((*movInstPtr & 0xFFE00C00) == 0xF8400C00) {
        // ldr immediate pre-index (64-bit)
        uint32_t imm9 = (*movInstPtr & 0x1FF000) >> 12;
        vtableFunctionPtr = (char *)vtablePtr + imm9;
    } else {
        // plain arm64: ldr w16, [x16, #imm]
        uint32_t *ldrInstPtr2 = adrpInstPtr + 3;
        if ((*ldrInstPtr2 & 0xBFC00000) != 0xB9400000) {
            KGGuestLogf("sdk-spoof: vtable slot pattern not found in %s", functionName);
            return false;
        }
        uint32_t size2 = (*ldrInstPtr2 & 0xC0000000) >> 30;
        uint32_t imm12_2 = (*ldrInstPtr2 & 0x3FFC00) >> 10;
        vtableFunctionPtr = (char *)vtablePtr + (imm12_2 << size2);
    }

    kern_return_t ret = builtin_vm_protect(mach_task_self(), (mach_vm_address_t)vtableFunctionPtr, sizeof(uintptr_t), false, PROT_READ | PROT_WRITE | VM_PROT_COPY);
    if (ret != KERN_SUCCESS) {
        os_thread_self_restrict_tpro_to_rw();
    }
    if (origFunction) {
        *origFunction = (void *)*(void **)vtableFunctionPtr;
    }
    *(uint64_t *)vtableFunctionPtr = (uint64_t)hookFunction;
    builtin_vm_protect(mach_task_self(), (mach_vm_address_t)vtableFunctionPtr, sizeof(uintptr_t), false, PROT_READ);
    if (ret != KERN_SUCCESS) {
        os_thread_self_restrict_tpro_to_ro();
    }

    KGGuestLogf("sdk-spoof: hooked %s slot=%p orig=%p", functionName, vtableFunctionPtr, origFunction ? *origFunction : NULL);
    return true;
}

#pragma mark - Guest executable SDK version

// Reads the SDK version a Mach-O was built against (LC_BUILD_VERSION.sdk / LC_VERSION_MIN_IPHONEOS.sdk).
uint32_t KGGuestAppSDKVersionAtPath(const char *path) {
    if (!path) {
        return 0;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    struct stat fileInfo;
    if (fstat(fd, &fileInfo) != 0 || fileInfo.st_size < (off_t)sizeof(struct mach_header_64)) {
        close(fd);
        return 0;
    }
    size_t mapSize = (size_t)fileInfo.st_size;
    void *map = mmap(NULL, mapSize, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        return 0;
    }

    uint32_t sdkVersion = 0;
    struct mach_header_64 *header = (struct mach_header_64 *)map;
    if (header->magic == MH_MAGIC_64 && header->cputype == CPU_TYPE_ARM64) {
        struct load_command *command = (struct load_command *)(header + 1);
        for (uint32_t i = 0; i < header->ncmds; i++) {
            if (command->cmd == LC_BUILD_VERSION) {
                sdkVersion = ((struct build_version_command *)command)->sdk;
                break;
            }
            if (command->cmd == LC_VERSION_MIN_IPHONEOS) {
                sdkVersion = ((struct version_min_command *)command)->sdk;
                break;
            }
            command = (struct load_command *)((char *)command + command->cmdsize);
        }
    }
    munmap(map, mapSize);
    return sdkVersion;
}

#pragma mark - Entry point used by LCBootstrap

void DyldHooksInit(bool hideLiveContainer, bool hookDlopen, uint32_t spoofSDKVersion) {
    if (!spoofSDKVersion) {
        return;
    }
    guestAppSDKVersion = spoofSDKVersion;
    if (!initGuestSDKVersionSet()) {
        KGGuestLogf("sdk-spoof: version set unavailable, 'any platform' queries report the spoofed version");
        guestAppSDKVersionSet = guestAppSDKVersion;
    }

    bool hookedProgramSDK = performHookDyldApi("dyld_program_sdk_at_least", 1, (void **)&orig_dyld_program_sdk_at_least, (void *)hook_dyld_program_sdk_at_least);
    bool hookedSDKVersion = performHookDyldApi("dyld_get_program_sdk_version", 0, (void **)&orig_dyld_get_program_sdk_version, (void *)hook_dyld_get_program_sdk_version);
    KGGuestLogf("sdk-spoof: spoof=%#x program_sdk_at_least=%d get_program_sdk_version=%d", spoofSDKVersion, hookedProgramSDK, hookedSDKVersion);

    if (hookedProgramSDK) {
        // Probe through the same libSystem stubs UIKit uses, to prove the patch is live.
        bool atLeast27 = dyld_program_sdk_at_least((KGDyldBuildVersion){KG_DYLD_PLATFORM_IOS, 0x1B0000});
        bool atLeast15 = dyld_program_sdk_at_least((KGDyldBuildVersion){KG_DYLD_PLATFORM_IOS, 0x0F0000});
        KGGuestLogf("sdk-spoof: probe >=27.0=%d >=15.0=%d", atLeast27, atLeast15);
    }
}
