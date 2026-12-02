//
//  main.m
//  LiveProcess (KAGURA)
//
//  A separate-process app extension that runs a guest app (Sileo) and hands its UI back to the
//  KAGURA host process, which hosts the guest's scene fullscreen.
//
//  Ported and adapted from LiveContainer's LiveProcess/main.m (Apache-2.0; see LICENSE upstream).
//  Differences from upstream:
//    * KAGURA keeps the guest runtime sources (LCBootstrap etc.) compiled directly into the
//      extension target instead of a shared framework.
//    * The guest payload ships inside the host bundle as `SileoPayload`; the extension copies it
//      into its own container so no cross-process security-scoped bookmark is needed.
//    * No SideStore/XPC server support.
//
#import <dlfcn.h>
#import "KGRuntime.h"
#import "../Sources/Signing/KGGuestSigning.h"
#import "../Sources/Signing/KGCSigner.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/fat.h>
#import <mach-o/loader.h>
#import <os/log.h>
#import <errno.h>
#import <pthread.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <sys/resource.h>
#import <poll.h>
#import <xpc/xpc.h>
#import "LiveProcess-Swift.h"
// iOS hides the bootstrap/XPC pipe entry points; the symbols still exist.
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern kern_return_t bootstrap_check_in(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern xpc_object_t KGPipeCreateFromPort(mach_port_t port, uint32_t flags)
    __asm("_xpc_pipe_create_from_port");
extern int KGPipeRoutine(xpc_object_t pipe, xpc_object_t message, xpc_object_t *reply)
    __asm("_xpc_pipe_routine");
extern int KGPipeReceive(mach_port_t port, xpc_object_t *message, uint64_t flags)
    __asm("_xpc_pipe_receive");
extern int KGPipeRoutineReply(xpc_object_t reply)
    __asm("_xpc_pipe_routine_reply");

#import <notify.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>

#import "../Sources/LC/utils.h"
#import "../Sources/LC/LCMachOUtils.h"
#import "../Sources/LC/Tweaks.h"
#import "../Sources/LC/FoundationPrivate.h"
#import "KGAppexBindfs.h"
#import "KGGuestSupportLoader.h"
#import "../Sources/Home/KGImagePaths.h"
#import "../Sources/Environment/KGAPTPayload.h"
#import "../Sources/Guest/KGExecBridge.h"
#import "../Sources/Runtime/KGDarwinJIT.h"
#import "../Sources/Package/KGJITWorkerAdmission.h"
#include <sys/wait.h>
#import "../Sources/Package/KGPackageGroup.h"

// Logging helpers. The launch request carries signing credentials (signingP12 /
// signingPass) and URLs can carry callback tokens, so NEVER log those containers whole:
// log an allowlist of non-secret fields, and only the scheme/host of a URL.
static NSString *KGAppInfoLogSummary(NSDictionary *info) {
    if (![info isKindOfClass:NSDictionary.class]) return @"(none)";
    static NSArray<NSString *> *allowed;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        allowed = @[@"selected", @"selectedContainer", @"hostUrlScheme", @"launchAppUrlScheme",
                    @"noExecBridge", @"execProbe", @"urlBridgePort", @"customPayloadEntry",
                    @"hostIdentifier"];
    });
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *key in allowed) {
        id value = info[key];
        if ([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class])
            [parts addObject:[NSString stringWithFormat:@"%@=%@", key, value]];
    }
    [parts addObject:[NSString stringWithFormat:@"signing=%@", info[@"signingP12"] ? @"present" : @"absent"]];
    [parts addObject:[NSString stringWithFormat:@"keys=%lu", (unsigned long)info.count]];
    return [parts componentsJoinedByString:@" "];
}

static const char *KGURLLogSummary(NSURL *url) {
    NSString *s = [NSString stringWithFormat:@"%@://%@/…", url.scheme ?: @"?", url.host ?: @""];
    return s.UTF8String;
}

// KGGuestLogf is printf-family: NSString arguments must be converted here,
// a %@ in its format string prints a bare "@" and loses the value.
static const char *KGLogStr(NSString *value) {
    return value.UTF8String ?: "";
}

// Package-process diagnostics live in the extension's own temporary directory.
// The appex sandbox is separate from the host; devicectl can copy this file
// from the appex data container after a probe.
static void KGAppexPkgLog(NSString *format, ...) {
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-pkg.log"];
    FILE *file = fopen(path.fileSystemRepresentation, "a");
    if (!file) return;
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    fprintf(file, "%s\n", message.UTF8String ?: "");
    fclose(file);
}

extern NSString *KGAppexHostIdentifier;

@interface LiveProcessHandler : NSObject<NSExtensionRequestHandling>
@end
@implementation LiveProcessHandler
static NSExtensionContext *extensionContext;
static NSDictionary *retrievedAppInfo;
+ (NSExtensionContext *)extensionContext {
    return extensionContext;
}

+ (NSDictionary *)retrievedAppInfo {
    return retrievedAppInfo;
}

- (void)beginRequestWithExtensionContext:(NSExtensionContext *)context {
    extensionContext = context;
    retrievedAppInfo = [context.inputItems.firstObject userInfo];
    KGAppexPkgLog(@"handler keys=%lu package=%d", (unsigned long)retrievedAppInfo.count,
                  [retrievedAppInfo[@"packageCommand"] isKindOfClass:NSArray.class]);
    {
        NSString *hostIdentifier = retrievedAppInfo[@"hostIdentifier"];
        if ([hostIdentifier isKindOfClass:NSString.class] && hostIdentifier.length)
            KGAppexHostIdentifier = hostIdentifier;
    }
    NSString *exitNotification = retrievedAppInfo[@"exitNotification"];
    if ([exitNotification isKindOfClass:NSString.class] && exitNotification.length) {
        int token = 0;
        uint32_t status = notify_register_dispatch(exitNotification.UTF8String, &token,
            dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(int unused) {
                _exit(0);
            });
        KGGuestLogf("handler: exit observer status=%u", status);
    }
    KGGuestLogf("handler: beginRequest appInfo: %s", KGLogStr(KGAppInfoLogSummary(retrievedAppInfo)));
    // Return control to LiveProcessMain
    CFRunLoopStop(CFRunLoopGetMain());
}
@end

extern int LiveContainerMain(int argc, char *argv[]);
extern void KGSetGuestSigningCredentials(NSData *p12, NSString *pass);
static char **_envp, **_apple = NULL;

static BOOL gPayloadReused = NO;
static NSString *KGPathSignature(NSString *path) {
    NSDictionary *attributes = [NSFileManager.defaultManager attributesOfItemAtPath:path error:nil];
    if (!attributes) return nil;
    NSDate *modificationDate = attributes[NSFileModificationDate] ?: [NSDate dateWithTimeIntervalSince1970:0];
    unsigned long long size = [attributes[NSFileSize] unsignedLongLongValue];
    return [NSString stringWithFormat:@"%@|%llu|%.3f", path, size, modificationDate.timeIntervalSince1970];
}
static NSString *KGSourcePayloadSignature(NSString *source, NSString *appName) {
    NSString *directory = KGPathSignature(source);
    if (!directory) return nil;
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
        [source stringByAppendingPathComponent:@"Info.plist"]];
    NSString *executable = info[@"CFBundleExecutable"] ?: appName.stringByDeletingPathExtension;
    NSString *executablePath = [source stringByAppendingPathComponent:executable ?: @""];
    NSString *infoPath = [source stringByAppendingPathComponent:@"Info.plist"];
    NSString *signature = [NSString stringWithFormat:@"%@\n%@\n%@", directory,
            KGPathSignature(infoPath) ?: @"no-info",
            KGPathSignature(executablePath) ?: @"no-executable"];
    NSDictionary *prepared = [NSDictionary dictionaryWithContentsOfFile:[source stringByAppendingPathComponent:@".kagura-prepared.plist"]];
    if ([prepared[@"generation"] isKindOfClass:NSString.class])
        signature = [signature stringByAppendingFormat:@"\nprepared=%@", prepared[@"generation"]];
    // The host re-stages preference bundles and their support libraries as
    // packages come and go. Those changes are nested, so none of the paths above
    // notice them and the guest would keep a stale copy.
    NSString *bundles = [KGGuestSigning contentSignatureOfDirectoryAt:
        [source stringByAppendingPathComponent:@"PreferenceBundles"]];
    signature = bundles ? [signature stringByAppendingFormat:@"\n%@", bundles] : signature;
    NSString *support = [KGGuestSigning contentSignatureOfDirectoryAt:
        [source stringByAppendingPathComponent:@"Support"]];
    return support ? [signature stringByAppendingFormat:@"\n%@", support] : signature;
}

// iOS 27 raises from -[UIApplication statusBar] / -statusBarWindow, and frameworks a guest
// uses still reach them (Preferences does on scene changes). Answer with detached, hidden
// stand-ins, created on first use; the real status bar is unaffected.
static void KGGuestInstallStatusBarStubs(void) {
    Class application = NSClassFromString(@"UIApplication");
    Method status = class_getInstanceMethod(application, NSSelectorFromString(@"statusBar"));
    Method window = class_getInstanceMethod(application, NSSelectorFromString(@"statusBarWindow"));
    if (status) method_setImplementation(status, imp_implementationWithBlock(^id(id app) {
        static UIView *stub; if (!stub) { stub = [[UIView alloc] initWithFrame:CGRectZero]; stub.hidden = YES; }
        return stub;
    }));
    if (window) method_setImplementation(window, imp_implementationWithBlock(^id(id app) {
        static UIWindow *stub; if (!stub) { stub = [[UIWindow alloc] initWithFrame:CGRectZero]; stub.hidden = YES; }
        return stub;
    }));
}

// The guest runtime can only dlopen an MH_DYLIB. Apps installed outside
// KAGURA's IPA flow (Sileo packages, manual copies) are still MH_EXECUTE, so
// convert the staged copy here, before it is signed.
static void KGPatchStagedExecutableIfNeeded(NSString *appPath) {
    if (!appPath.length) return;
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
        [appPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *executable = info[@"CFBundleExecutable"];
    if (!executable.length) return;
    NSString *path = [appPath stringByAppendingPathComponent:executable];
    NSData *head = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
    struct mach_header_64 header = {0};
    if (head.length < sizeof(header)) {
        KGGuestLogf("payload: exec check %s head=%lu (too small)", KGLogStr(path),
                    (unsigned long)head.length);
        return;
    }
    [head getBytes:&header length:sizeof(header)];
    // Fat/universal binaries (Filza is one) start with a fat header, so the
    // mach_header_64 fields are meaningless there; LCParseMachO walks the slices.
    BOOL fat = header.magic == 0xcafebabe || header.magic == 0xbebafeca ||
               header.magic == 0xcafebabf || header.magic == 0xbfbafeca;
    KGGuestLogf("payload: exec check %s head=%lu magic=%08x type=%u fat=%d", KGLogStr(path),
                (unsigned long)head.length, header.magic, header.filetype, fat);
    if (!fat && (header.magic != MH_MAGIC_64 || header.filetype != MH_EXECUTE)) return;

    NSString *target = path;
    NSString *thinPath = nil;
    if (fat) {
        // LCPatchExecSlice patches relative to the file base, so it cannot be
        // used on a slice inside a fat file. Keep the arm64 slice, patch that
        // thin file, and replace the fat binary with it.
        const struct fat_header *fh = (const struct fat_header *)head.bytes;
        const struct fat_arch *arch = (const void *)((const char *)head.bytes + sizeof(*fh));
        uint32_t count = OSSwapInt32(fh->nfat_arch);
        for (uint32_t i = 0; i < count; i++, arch++) {
            if ((int32_t)OSSwapInt32(arch->cputype) != CPU_TYPE_ARM64) continue;
            uint32_t offset = OSSwapInt32(arch->offset);
            uint32_t size = OSSwapInt32(arch->size);
            if (offset + size > head.length) break;
            NSData *slice = [head subdataWithRange:NSMakeRange(offset, size)];
            thinPath = [NSTemporaryDirectory() stringByAppendingPathComponent:
                [@"kagura-slice-" stringByAppendingString:NSUUID.UUID.UUIDString]];
            if (![slice writeToFile:thinPath atomically:NO]) { thinPath = nil; break; }
            break;
        }
        if (!thinPath) {
            KGGuestLogf("payload: fat extract failed for %s", KGLogStr(path));
            return;
        }
        target = thinPath;
    }
    NSString *error = LCParseMachO(target.fileSystemRepresentation, false,
        ^(const char *slicePath, struct mach_header_64 *mh, int fd, void *filePtr) {
            LCPatchExecSlice(slicePath, mh, false);
        });
    if (!error && thinPath) {
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm removeItemAtPath:path error:nil];
        error = [fm moveItemAtPath:thinPath toPath:path error:nil]
            ? nil : @"replace failed";
    }
    if (thinPath) [NSFileManager.defaultManager removeItemAtPath:thinPath error:nil];
    KGGuestLogf("payload: exec->dylib %s %s", KGLogStr(path),
                error ? KGLogStr(error) : "ok");
}

// BigBoss (and other Cydia-era repos) only serve plain HTTP, and its HTTPS
// certificate is expired. ATS would block those downloads inside the guest, so
// relax ATS in the staged copy before it is signed.
static void KGAllowGuestInsecureHTTP(NSString *appPath) {
    if (!appPath.length) return;
    NSString *plistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![plist isKindOfClass:NSDictionary.class]) return;
    NSDictionary *existing = plist[@"NSAppTransportSecurity"];
    if ([existing isKindOfClass:NSDictionary.class] &&
        [existing[@"NSAllowsArbitraryLoads"] boolValue]) return;
    NSMutableDictionary *info = [plist mutableCopy];
    NSMutableDictionary *ats = [existing isKindOfClass:NSDictionary.class]
        ? [existing mutableCopy] : [NSMutableDictionary dictionary];
    ats[@"NSAllowsArbitraryLoads"] = @YES;
    info[@"NSAppTransportSecurity"] = ats;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:info
        format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    if (data && [data writeToFile:plistPath atomically:YES])
        KGGuestLogf("payload: ATS relaxed for %s", KGLogStr(appPath.lastPathComponent));
}

// The guest executable is dlopen()ed, so @executable_path points at the KAGURA
// appex rather than the guest bundle. Rewrite those load commands to
// @loader_path (which dyld resolves against the loaded image) before signing.
static void KGRewriteStagedExecutablePaths(NSString *path) {
    if (!path.length) return;
    NSMutableData *data = [NSMutableData dataWithContentsOfFile:path];
    if (data.length < sizeof(struct mach_header_64)) return;
    struct mach_header_64 *header = (struct mach_header_64 *)data.mutableBytes;
    if (header->magic != MH_MAGIC_64 ||
        header->sizeofcmds > data.length - sizeof(*header)) return;
    uint8_t *base = (uint8_t *)data.mutableBytes + sizeof(*header);
    uint8_t *end = base + header->sizeofcmds;
    BOOL changed = NO;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *command = (struct load_command *)base;
        if (command->cmdsize < sizeof(*command) || base + command->cmdsize > end) break;
        if (command->cmd == LC_RPATH) {
            struct rpath_command *rpath = (struct rpath_command *)command;
            char *value = (char *)command + rpath->path.offset;
            size_t capacity = command->cmdsize - rpath->path.offset;
            if (!strncmp(value, "@executable_path/", 17)) {
                NSString *replacement = [@"@loader_path/" stringByAppendingString:@(value + 17)];
                if (replacement.length + 1 <= capacity) {
                    memset(value, 0, capacity);
                    strlcpy(value, replacement.UTF8String, capacity);
                    changed = YES;
                }
            }
        } else if (command->cmd == LC_LOAD_DYLIB || command->cmd == LC_LOAD_WEAK_DYLIB ||
                   command->cmd == LC_REEXPORT_DYLIB || command->cmd == LC_LOAD_UPWARD_DYLIB) {
            struct dylib_command *dep = (void *)command;
            uint32_t offset = dep->dylib.name.offset;
            if (offset < command->cmdsize) {
                char *value = (char *)command + offset;
                size_t capacity = command->cmdsize - offset;
                if (memchr(value, 0, capacity) && !strncmp(value, "@executable_path/", 17)) {
                    NSString *replacement = [@"@loader_path/" stringByAppendingString:@(value + 17)];
                    if (replacement.length + 1 <= capacity) {
                        memset(value, 0, capacity);
                        strlcpy(value, replacement.UTF8String, capacity);
                        changed = YES;
                    }
                }
            }
        }
        base += command->cmdsize;
    }
    if (changed) {
        [data writeToFile:path atomically:YES];
        KGGuestLogf("payload: rewrote @executable_path in %s", KGLogStr(path));
    }
}

// Copy the guest payload shipped in the host bundle into this extension's container so the guest
// runtime can load it from $LC_HOME_PATH/Documents/Applications. Returns the destination path.
static NSString *KGInstallGuestPayload(NSString *appName) {
    NSFileManager *fm = NSFileManager.defaultManager;
    // Source: the host's data container (reached through security-scoped bookmarks).
    const char *hostHomeEnv = getenv("LC_HOME_PATH");
    NSString *hostHome = [NSString stringWithUTF8String:hostHomeEnv ?: "/tmp"];
    NSString *sourcePath = [[hostHome stringByAppendingPathComponent:@"Documents/Applications"]
        stringByAppendingPathComponent:appName];
    NSString *bindfsSourcePath = [[hostHome stringByAppendingPathComponent:
        @"Documents/bindfs/var/jb/Applications"] stringByAppendingPathComponent:appName];
    // Destination: this extension's own container. An app binary mapped from the host
    // container is rejected by the extension sandbox ("sandbox blocked mmap"); a local
    // copy is executable after signing.
    NSString *home = [NSString stringWithUTF8String:getenv("HOME") ?: "/tmp"];
    NSString *appsDir = [home stringByAppendingPathComponent:@"Documents/Applications"];
    NSString *appPath = [appsDir stringByAppendingPathComponent:appName];
    [fm createDirectoryAtPath:appsDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSURL *appexURL = NSBundle.mainBundle.bundleURL;
    NSURL *hostURL = appexURL.URLByDeletingLastPathComponent.URLByDeletingLastPathComponent;
    NSString *payloadPath = [hostURL URLByAppendingPathComponent:@"SileoPayload"].path;

    NSString *source = nil;
    if ([appName hasPrefix:@"Sileo"] && [fm fileExistsAtPath:payloadPath]) {
        // Keep Sileo's own built payload (with the corrected sandbox dpkg path)
        // authoritative over a stale copy in the host bindfs.
        source = payloadPath;
    } else if ([fm fileExistsAtPath:sourcePath]) source = sourcePath;
    else if ([fm fileExistsAtPath:bindfsSourcePath]) source = bindfsSourcePath;
    else if ([fm fileExistsAtPath:payloadPath]) source = payloadPath;
    if (!source) {
        KGGuestLogf("payload: no guest app at %s, %s or %s", KGLogStr(sourcePath),
            KGLogStr(bindfsSourcePath), KGLogStr(payloadPath));
        return appPath;
    }
    NSString *stampPath = [appsDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@".KAGURA-%@.stamp", appName]];
    NSString *signature = KGSourcePayloadSignature(source, appName);
    BOOL forceCopy = [retrievedAppInfo[@"guestReset"] boolValue];
    NSString *existingSignature = forceCopy ? nil : [NSString stringWithContentsOfFile:stampPath
                                                           encoding:NSUTF8StringEncoding error:nil];
    NSDictionary *destinationInfo = [NSDictionary dictionaryWithContentsOfFile:
        [appPath stringByAppendingPathComponent:@"Info.plist"]];
    NSString *destinationExecutable = destinationInfo[@"CFBundleExecutable"];
    BOOL destinationReady = destinationExecutable.length &&
        [fm fileExistsAtPath:[appPath stringByAppendingPathComponent:destinationExecutable]];
    if (signature.length && [existingSignature isEqualToString:signature] && destinationReady) {
        gPayloadReused = YES;
        KGGuestLogf("payload: reused cached %s (%s)", KGLogStr(appPath), KGLogStr(source));
        KGPatchStagedExecutableIfNeeded(appPath);
        KGRewriteStagedExecutablePaths([appPath stringByAppendingPathComponent:
            [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"] ?: @""]);
        KGAllowGuestInsecureHTTP(appPath);
        return appPath;
    }

    gPayloadReused = NO;
    // A fresh copy carries its source's signatures, not ours: drop the signing receipt.
    [fm removeItemAtPath:[appsDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@".KAGURA-%@.signed", appName]] error:nil];
    NSError *error = nil;
    NSString *candidate = [appsDir stringByAppendingPathComponent:[@".kagura-copy-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    BOOL copied = [fm copyItemAtPath:source toPath:candidate error:&error];
    if (copied) {
        copied = [KGGuestSigning publishCandidate:candidate atPath:appPath keepPrevious:NO error:&error];
    }
    if (!copied) {
        KGGuestLogf("payload: copy failed %s -> %s: %s", KGLogStr(source), KGLogStr(appPath),
            KGLogStr(error.localizedDescription));
        [fm removeItemAtPath:stampPath error:nil];
        [fm removeItemAtPath:candidate error:nil];
        return nil; // Never load an old generation after a failed refresh.
    } else {
        if (signature.length) [signature writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        KGGuestLogf("payload: copied %s -> %s", KGLogStr(source), KGLogStr(appPath));
    }
    KGPatchStagedExecutableIfNeeded(appPath);
    KGRewriteStagedExecutablePaths([appPath stringByAppendingPathComponent:
        [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"] ?: @""]);
    KGAllowGuestInsecureHTTP(appPath);
    return appPath;
}

// Team ID this extension is signed with: the one a guest must carry for library validation.
extern NSString *KGAppexHostIdentifier;

static NSString *KGProcessIdentifier(void) {
    if (KGAppexHostIdentifier.length) return KGAppexHostIdentifier;
    NSString *executable = NSBundle.mainBundle.executablePath;
    NSString *identifier = executable.length ? [KGCSigner identifierOfFileAt:executable] : nil;
    return identifier.length ? identifier : NSBundle.mainBundle.bundleIdentifier;
}

static NSString *KGProcessTeamID(void) {
    NSString *executable = NSBundle.mainBundle.executablePath;
    return executable.length ? [KGCSigner teamIDOfFileAt:executable] : nil;
}

// Last gate before the guest runtime dlopens anything from `appPath`: whichever source the
// copy came from (host Applications, dpkg bindfs, Sileo payload, a cached earlier copy),
// every Mach-O must verify and carry this process's team, re-signed with the imported
// identity when needed. Returns NO (with the reason logged) when it cannot be guaranteed.
static BOOL KGFinalizeGuestSignatures(NSString *appPath, NSString *appName, NSDictionary *appInfo, NSString **reason) {
    NSData *p12 = [appInfo[@"signingP12"] isKindOfClass:NSData.class] ? appInfo[@"signingP12"] : nil;
    NSString *pass = [appInfo[@"signingPass"] isKindOfClass:NSString.class] ? appInfo[@"signingPass"] : @"";
    if ([appInfo[@"preparedIPA"] boolValue] && ![appInfo[@"guestReset"] boolValue]) {
        NSDictionary *identity = p12.length ? [KGCSigner identityInfoForP12:p12 pass:pass error:nil] : nil;
        NSDate *expires = [appInfo[@"signingExpires"] isKindOfClass:NSDate.class] ? appInfo[@"signingExpires"] : nil;
        NSDictionary *receipt = appPath ? [KGGuestSigning preparedReceiptAt:appPath team:KGProcessTeamID()
            identifier:KGProcessIdentifier() fingerprint:identity[@"fingerprint"] ?: @""] : nil;
        if (!receipt || ![receipt[@"generation"] isEqual:appInfo[@"preparedGeneration"]] ||
            (expires && expires.timeIntervalSinceNow <= 0)) {
            // The host prepared the app, but this appex stages its own copy under
            // PluginKitPlugin and the copy's file identity no longer matches the
            // receipt. Re-run the signing gate on the staged copy instead of
            // refusing to launch: the current identity can sign it, and the
            // finalize stamp keeps later launches cheap.
            KGGuestLogf("signing: prepared receipt stale for %s; re-signing staged copy",
                        KGLogStr(appName));
        } else {
            KGGuestLogf("signing: prepared IPA generation reused (no integrity scan)");
            return YES;
        }
    }
    NSString *stamp = [[appPath stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:[NSString stringWithFormat:@".KAGURA-%@.signed", appName]];
    NSString *report = nil; NSError *error = nil;
    BOOL ok = [KGGuestSigning finalizeGuestAt:appPath stampPath:stamp p12:p12 pass:pass
                                  processTeam:KGProcessTeamID() processIdentifier:KGProcessIdentifier()
                                       report:&report error:&error];
    if (ok) {
        KGGuestLogf("signing: %s identity=%d gen=%lu id=%s %s", KGLogStr(appName), p12.length > 0,
                    (unsigned long)KGCSigner.signerGeneration, KGLogStr(KGProcessIdentifier()),
                    KGLogStr(report ?: @""));
        return YES;
    }
    if (reason) *reason = error.localizedDescription ?: @"signing failed";
    KGGuestLogf("signing: FAILED for %s identity=%d: %s", KGLogStr(appName), p12.length > 0,
                KGLogStr(error.localizedDescription ?: @"-"));
    return NO;
}

// Guest apps (and the Swift runtime) write diagnostics such as `Fatal error: ...` to stderr. As an
// app extension we have no console attached, so tee stderr into the unified log (public) where
// idevicesyslog can read it.
static void KGRedirectStderrToOSLog(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        return;
    }
    dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    int readFd = fds[0];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        char buffer[1024];
        ssize_t count;
        while ((count = read(readFd, buffer, sizeof(buffer) - 1)) > 0) {
            buffer[count] = '\0';
            os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGStderr] %{public}s", buffer);
        }
    });
}

// Diagnostic: log window lifecycle so we can see whether the guest's storyboard window is ever
// created and made key/visible in this process.
static IMP o_window_makeKeyAndVisible;
static BOOL h_wantsApplicationBehaviorAsExtension(id self, SEL _cmd) {
    return YES;
}
static void h_window_makeKeyAndVisible(UIWindow *self, SEL _cmd) {
    if (KGRGetenv("KAGURA_GUEST_PROBE")) {
        KGGuestLogf("probe: makeKeyAndVisible win=%s scene=%s root=%s",
                     NSStringFromClass([self class]).UTF8String,
                     self.windowScene ? NSStringFromClass([self.windowScene class]).UTF8String : "nil",
                     self.rootViewController ? NSStringFromClass([self.rootViewController class]).UTF8String : "nil");
    }
    ((void (*)(id, SEL))o_window_makeKeyAndVisible)(self, _cmd);
}
static void KGInstallWindowProbe(void) {
    Class windowClass = NSClassFromString(@"UIWindow");
    if (windowClass && KGRGetenv("KAGURA_GUEST_PROBE")) {
        Method makeKey = class_getInstanceMethod(windowClass, @selector(makeKeyAndVisible));
        if (makeKey) {
            o_window_makeKeyAndVisible = method_getImplementation(makeKey);
            method_setImplementation(makeKey, (IMP)h_window_makeKeyAndVisible);
        }
    }
    // LiveContainer's TweakLoader injects this into the guest: without it UIKit treats the guest's
    // UIApplication as a pure extension and skips the normal application/window lifecycle, so the
    // guest's own window (loaded from UIMainStoryboardFile) never appears and apps that check
    // UIApplication.shared.windows (e.g. Sileo) abort.
    Class appClass = NSClassFromString(@"UIApplication");
    SEL wantsSel = sel_registerName("_wantsApplicationBehaviorAsExtension");
    Method wantsMethod = class_getClassMethod(appClass, wantsSel);
    if (wantsMethod) {
        method_setImplementation(wantsMethod, (IMP)h_wantsApplicationBehaviorAsExtension);
        KGGuestLogf("fix: overrode _wantsApplicationBehaviorAsExtension -> YES");
    } else if (class_addMethod(object_getClass(appClass), wantsSel, (IMP)h_wantsApplicationBehaviorAsExtension, "B@:")) {
        KGGuestLogf("fix: added _wantsApplicationBehaviorAsExtension -> YES");
    } else {
        KGGuestLogf("fix: could not install _wantsApplicationBehaviorAsExtension");
    }
}

static NSString *gAppexGuestPath;
static NSString *gStageReadyNotification;
// State 1/2 = ready (reused/copied payload), 3 = the guest cannot be loaded (see the log).
static void KGPostStageState(uint64_t state) {
    if (!gStageReadyNotification.length) return;
    int token = 0;
    if (notify_register_check(gStageReadyNotification.UTF8String, &token) == NOTIFY_STATUS_OK) {
        notify_set_state(token, state);
        notify_cancel(token);
    }
    notify_post(gStageReadyNotification.UTF8String);
    KGGuestLogf("liveprocess: stageReady posted state=%llu", (unsigned long long)state);
}
static void KGPostStageReady(void) { KGPostStageState(gPayloadReused ? 1ULL : 2ULL); }

// The guest's Foundation reads bypass the C-level bindfs hooks. The appex exports the
// real bindfs dpkg directory through KAGURA_DPKG_DIR, and also materializes a fallback
// snapshot in the guest bundle. Keep both views synced from the host's dpkg database.
static void KGSyncDpkgIntoSileoBundle(NSString *appPath, NSString *bindfsRoot) {
    KGGuestLogf("dpkg view: app=%s bindfs=%s", appPath.UTF8String ?: "(nil)",
                bindfsRoot.UTF8String ?: "(nil)");
    if (appPath.length == 0 || bindfsRoot.length == 0) return;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *dpkg = [bindfsRoot stringByAppendingPathComponent:@"var/jb/var/lib/dpkg"];
    NSString *status = [dpkg stringByAppendingPathComponent:@"status"];
    KGGuestLogf("dpkg view: status=%s exists=%d", status.UTF8String,
                [fm fileExistsAtPath:status]);
    if (![fm fileExistsAtPath:status]) return;
    [fm removeItemAtPath:[appPath stringByAppendingPathComponent:@"status"] error:nil];
    [fm copyItemAtPath:status toPath:[appPath stringByAppendingPathComponent:@"status"] error:nil];
    NSString *statusOld = [dpkg stringByAppendingPathComponent:@"status-old"];
    if ([fm fileExistsAtPath:statusOld])
        [fm copyItemAtPath:statusOld toPath:[appPath stringByAppendingPathComponent:@"status-old"] error:nil];
    NSString *info = [dpkg stringByAppendingPathComponent:@"info"];
    NSString *infoDest = [appPath stringByAppendingPathComponent:@"info"];
    if ([fm fileExistsAtPath:info]) {
        [fm removeItemAtPath:infoDest error:nil];
        [fm copyItemAtPath:info toPath:infoDest error:nil];
    }
    NSString *guestUpdates = [appPath stringByAppendingPathComponent:@"updates"];
    [fm removeItemAtPath:guestUpdates error:nil];
    [fm createDirectoryAtPath:guestUpdates
        withIntermediateDirectories:YES attributes:nil error:nil];
    // Sileo's CommandPath.dpkgDir uses <prefix>/Library/dpkg, which the bootstrap
    // exposes as a symlink to var/lib/dpkg. Keep that symlink intact: KGDpkgDatabase
    // requires it to report a unified database, otherwise startup reports
    // "Firmware setup required" after every launch.
    NSString *libDpkg = [bindfsRoot stringByAppendingPathComponent:@"var/jb/Library/dpkg"];
    NSString *wantLink = @"../var/lib/dpkg";
    NSString *existingLink = [fm destinationOfSymbolicLinkAtPath:libDpkg error:nil];
    if (![existingLink isEqualToString:wantLink]) {
        [fm removeItemAtPath:libDpkg error:nil];
        [fm createDirectoryAtPath:[libDpkg stringByDeletingLastPathComponent]
            withIntermediateDirectories:YES attributes:nil error:nil];
        if (symlink(wantLink.fileSystemRepresentation, libDpkg.fileSystemRepresentation) == 0)
            KGGuestLogf("dpkg view: restored Library/dpkg -> var/lib/dpkg");
    }
}

static void KGProbeAppexExecIsolated(void) {
    NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-exec-isolated.out"];
    posix_spawn_file_actions_t fa;
    KGExecBridgeFaInit(&fa);
    KGExecBridgeFaAddOpen(&fa, 1, outPath.fileSystemRepresentation,
                          O_CREAT | O_TRUNC | O_WRONLY, 0644);
    KGExecBridgeFaAddOpen(&fa, 2, outPath.fileSystemRepresentation,
                          O_CREAT | O_APPEND | O_WRONLY, 0644);
    char *argv[] = { (char *)"/var/jb/usr/bin/dpkg-deb", (char *)"--version", NULL };
    char *envp[] = { (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin", NULL };
    pid_t pid = -1;
    int rc = KGExecBridgePosixSpawn(&pid, "/var/jb/usr/bin/dpkg-deb", &fa, NULL, argv, envp);
    KGExecBridgeFaDestroy(&fa);
    int status = 0;
    if (rc == 0 && pid > 0) KGExecBridgeWaitPid(pid, &status, 0);
    NSData *data = [NSData dataWithContentsOfFile:outPath];
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
    KGGuestLogf("exec-probe isolated: rc=%d pid=%d status=%d bytes=%lu output=%s",
                rc, pid, status, (unsigned long)data.length,
                text.length > 300 ? [[text substringToIndex:300] UTF8String] : text.UTF8String);
}

static void KGProbeAptInstallOnly(void) {
    NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-apt-install-probe.out"];
    int fd = open(outPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) return;
    char *envp[] = { (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin", NULL };
    char *argv[] = {
        (char *)"apt-get",
        (char *)"-sqf",
        (char *)"--allow-remove-essential",
        (char *)"--allow-change-held-packages",
        (char *)"--allow-downgrades",
        (char *)"-oquiet::NoUpdate=true",
        (char *)"-oApt::Get::HideAutoRemove=true",
        (char *)"-oquiet::NoProgress=true",
        (char *)"-oquiet::NoStatistic=true",
        (char *)"-oDir::State::lists=/var/lib/apt/sileolists/",
        (char *)"-oAcquire::AllowUnsizedPackages=true",
        (char *)"-oAPT::Get::Show-User-Simulation-Note=False",
        (char *)"-oAPT::Format::for-sileo=true",
        (char *)"-oAPT::Format::JSON=true",
        (char *)"install",
        (char *)"--reinstall",
        (char *)"com.yves.nextup3=1.0",
        NULL
    };
    int status = KGExecBridgeRunCaptured("/var/jb/usr/bin/apt-get", argv, envp, fd, fd);
    NSData *data = [NSData dataWithContentsOfFile:outPath];
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
    KGGuestLogf("apt-install-probe: status=%d bytes=%lu output=%s", status,
                (unsigned long)data.length,
                text.length > 4000 ? [[text substringToIndex:4000] UTF8String] : text.UTF8String);
    close(fd);

    NSString *realPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-apt-real-probe.out"];
    int realFd = open(realPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (realFd >= 0) {
        char *realArgv[] = {
            (char *)"apt-get",
            (char *)"install",
            (char *)"--reinstall",
            (char *)"--allow-unauthenticated",
            (char *)"--allow-downgrades",
            (char *)"--no-download",
            (char *)"--allow-remove-essential",
            (char *)"-oDir::State::lists=/var/lib/apt/sileolists/",
            (char *)"-y",
            (char *)"neofetch=7.1.0+20220216.ccd5d9f",
            NULL
        };
        int realStatus = KGExecBridgeRunCaptured("/var/jb/usr/bin/apt-get", realArgv, envp, realFd, realFd);
        close(realFd);
        NSData *realData = [NSData dataWithContentsOfFile:realPath];
        NSString *realText = [[NSString alloc] initWithData:realData encoding:NSUTF8StringEncoding] ?: @"";
        KGGuestLogf("apt-real-probe: status=%d bytes=%lu output=%s", realStatus,
                    (unsigned long)realData.length,
                    realText.length > 4000 ? [[realText substringToIndex:4000] UTF8String] : realText.UTF8String);
    }
}

static void KGProbeAppexExec(void) {
    NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-exec-probe.out"];
    int fd = open(outPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        KGGuestLogf("exec-probe: open failed errno=%d", errno);
        return;
    }
    char *argv[] = { (char *)"/var/jb/usr/bin/dpkg", (char *)"--version", NULL };
    char *envp[] = { (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin",
                     (char *)"HOME=/var/jb/var/mobile", NULL };
    int status = KGExecBridgeRunCaptured("/var/jb/usr/bin/dpkg", argv, envp, fd, fd);
    close(fd);
    NSData *data = [NSData dataWithContentsOfFile:outPath];
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
    KGGuestLogf("exec-probe: status=%d bytes=%lu output=%s", status,
                (unsigned long)data.length,
                text.length > 300 ? [[text substringToIndex:300] UTF8String] : text.UTF8String);

    for (NSString *argument in @[@"--print-architecture", @"--print-foreign-architectures"]) {
        NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
                          [NSString stringWithFormat:@"apex-dpkg%@.out", argument]];
        int probeFd = open(path.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (probeFd < 0) continue;
        char *probeArgv[] = { (char *)"/var/jb/usr/bin/dpkg", (char *)argument.UTF8String, NULL };
        int probeStatus = KGExecBridgeRunCaptured("/var/jb/usr/bin/dpkg", probeArgv, envp, probeFd, probeFd);
        close(probeFd);
        NSData *probeData = [NSData dataWithContentsOfFile:path];
        NSString *probeText = [[NSString alloc] initWithData:probeData encoding:NSUTF8StringEncoding] ?: @"";
        KGGuestLogf("dpkg-probe %s: status=%d output=%s", argument.UTF8String, probeStatus,
                    probeText.UTF8String);
    }

    {
        NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-dpkg-query.out"];
        int probeFd = open(path.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (probeFd >= 0) {
            char *queryArgv[] = { (char *)"/var/jb/usr/bin/dpkg-query", (char *)"-W", NULL };
            int queryStatus = KGExecBridgeRunCaptured("/var/jb/usr/bin/dpkg-query", queryArgv, envp, probeFd, probeFd);
            close(probeFd);
            NSData *queryData = [NSData dataWithContentsOfFile:path];
            NSString *queryText = [[NSString alloc] initWithData:queryData encoding:NSUTF8StringEncoding] ?: @"";
            KGGuestLogf("dpkg-query probe: status=%d output=%s", queryStatus, queryText.UTF8String);
        }
    }

    NSString *aptOutPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-apt-probe.out"];
    int aptFd = open(aptOutPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (aptFd >= 0) {
        char *aptArgv[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"--version", NULL };
        int aptStatus = KGExecBridgeRunCaptured("/var/jb/usr/bin/apt-get", aptArgv, envp, aptFd, aptFd);
        close(aptFd);
        NSData *aptData = [NSData dataWithContentsOfFile:aptOutPath];
        NSString *aptText = [[NSString alloc] initWithData:aptData encoding:NSUTF8StringEncoding] ?: @"";
        KGGuestLogf("apt-probe: status=%d bytes=%lu output=%s", aptStatus,
                    (unsigned long)aptData.length,
                    aptText.length > 200 ? [[aptText substringToIndex:200] UTF8String] : aptText.UTF8String);

        NSString *simPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"apex-apt-sim.out"];
        int simFd = open(simPath.fileSystemRepresentation, O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (simFd >= 0) {
            char *simArgv[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"-s", (char *)"-q",
                                (char *)"-f", (char *)"--allow-remove-essential",
                                (char *)"--allow-change-held-packages",
                                (char *)"--allow-downgrades",
                                (char *)"-oDir::State::lists=/var/lib/apt/sileolists/",
                                (char *)"-oAPT::Format::for-sileo=true",
                                (char *)"-oAPT::Format::JSON=true",
                                (char *)"install", (char *)"--reinstall",
                                (char *)"com.yves.nextup3=1.0", NULL };
            int simStatus = KGExecBridgeRunCaptured("/var/jb/usr/bin/apt-get", simArgv, envp, simFd, simFd);
            close(simFd);
            NSData *simData = [NSData dataWithContentsOfFile:simPath];
            NSString *simText = [[NSString alloc] initWithData:simData encoding:NSUTF8StringEncoding] ?: @"";
            KGGuestLogf("apt-sim: status=%d bytes=%lu output=%s", simStatus,
                        (unsigned long)simData.length,
                        simText.length > 500 ? [[simText substringToIndex:500] UTF8String] : simText.UTF8String);
        }
    }
}

// Exercise the same spawn/wait boundary used by Sileo, without modifying the
// package database. Each command uses a fresh one-shot JIT worker.
static void KGProbeSileoJIT(void) {
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"kagura-sileo-jit-probe-%d.txt", getpid()]];
    int fd = open(path.fileSystemRepresentation, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) return;
    char *envp[] = { (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin", NULL };
    char *version[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"--version", NULL };
    char *invalid[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"--kagura-invalid-option", NULL };
    char *simulate[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"-s", (char *)"-q",
        (char *)"-f", (char *)"--allow-remove-essential", (char *)"--allow-change-held-packages",
        (char *)"--allow-downgrades", (char *)"-oquiet::NoUpdate=true",
        (char *)"-oApt::Get::HideAutoRemove=true", (char *)"-oquiet::NoProgress=true",
        (char *)"-oquiet::NoStatistic=true", (char *)"-oDir::State::lists=/var/jb/var/lib/apt/sileolists/",
        (char *)"-oAcquire::AllowUnsizedPackages=true", (char *)"install", (char *)"hello", NULL };
    int first = KGExecBridgeRunCaptured(version[0], version, envp, fd, fd);
    int second = KGExecBridgeRunCaptured(invalid[0], invalid, envp, fd, fd);
    int third = KGExecBridgeRunCaptured(simulate[0], simulate, envp, fd, fd);
    NSString *fd5Path = [path stringByAppendingString:@".fd5"];
    NSString *fd6Path = [path stringByAppendingString:@".fd6"];
    int fd5 = open(fd5Path.fileSystemRepresentation, O_CREAT | O_TRUNC | O_RDWR, 0600);
    int fd6 = open(fd6Path.fileSystemRepresentation, O_CREAT | O_TRUNC | O_RDWR, 0600);
    int progressStatus = -1;
    NSString *testRoot = [@"/var/jb/tmp/kagura-sileo-jit-probe-"
        stringByAppendingString:NSUUID.UUID.UUIDString];
    NSString *lists = [testRoot stringByAppendingPathComponent:@"lists"];
    NSString *source = [testRoot stringByAppendingPathComponent:@"sources.list"];
    BOOL prepared = [NSFileManager.defaultManager createDirectoryAtPath:
        [lists stringByAppendingPathComponent:@"partial"] withIntermediateDirectories:YES
        attributes:nil error:nil] &&
        [@"deb https://apt.procurs.us/ 1900 main\n" writeToFile:source atomically:YES
            encoding:NSUTF8StringEncoding error:nil];
    if (fd5 >= 0 && fd6 >= 0 && prepared) {
        NSString *listsOption = [@"-oDir::State::lists=" stringByAppendingString:lists];
        NSString *sourceOption = [@"-oDir::Etc::sourcelist=" stringByAppendingString:source];
        char *progress[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"-q",
            (char *)"-oAPT::Status-Fd=5", (char *)"-oDpkg::Status-Fd=6",
            (char *)listsOption.UTF8String, (char *)sourceOption.UTF8String,
            (char *)"-oDir::Etc::sourceparts=-", (char *)"-oDir::Cache::pkgcache=",
            (char *)"-oDir::Cache::srcpkgcache=", (char *)"update", NULL };
        posix_spawn_file_actions_t actions;
        KGExecBridgeFaInit(&actions);
        KGExecBridgeFaAddDup2(&actions, fd, 1);
        KGExecBridgeFaAddDup2(&actions, fd, 2);
        KGExecBridgeFaAddDup2(&actions, fd5, 5);
        KGExecBridgeFaAddDup2(&actions, fd6, 6);
        pid_t child = -1;
        int result = KGExecBridgePosixSpawn(&child, progress[0], &actions, NULL, progress, envp);
        KGExecBridgeFaDestroy(&actions);
        int waitStatus = 0;
        if (!result && KGExecBridgeWaitPid(child, &waitStatus, 0) == child && WIFEXITED(waitStatus))
            progressStatus = WEXITSTATUS(waitStatus);
    }
    off_t fd5Bytes = fd5 >= 0 ? lseek(fd5, 0, SEEK_END) : -1;
    off_t fd6Bytes = fd6 >= 0 ? lseek(fd6, 0, SEEK_END) : -1;
    if (fd5 >= 0) close(fd5);
    if (fd6 >= 0) close(fd6);
    int wrongKeyStatus = -1;
    if (progressStatus == 0) {
        NSString *wrongLists = [testRoot stringByAppendingPathComponent:@"wrong-key-lists"];
        NSString *wrongSource = [testRoot stringByAppendingPathComponent:@"wrong-key.sources.list"];
        BOOL wrongReady = [NSFileManager.defaultManager createDirectoryAtPath:
            [wrongLists stringByAppendingPathComponent:@"partial"] withIntermediateDirectories:YES
            attributes:nil error:nil] &&
            [@"deb [signed-by=/var/jb/etc/apt/trusted.gpg.d/havoc.gpg] https://apt.procurs.us/ 1900 main\n"
                writeToFile:wrongSource atomically:YES encoding:NSUTF8StringEncoding error:nil];
        if (wrongReady) {
            NSString *listsOption = [@"-oDir::State::lists=" stringByAppendingString:wrongLists];
            NSString *sourceOption = [@"-oDir::Etc::sourcelist=" stringByAppendingString:wrongSource];
            char *wrongKey[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"-q",
                (char *)listsOption.UTF8String, (char *)sourceOption.UTF8String,
                (char *)"-oDir::Etc::sourceparts=-", (char *)"-oDir::Cache::pkgcache=",
                (char *)"-oDir::Cache::srcpkgcache=", (char *)"update", NULL };
            wrongKeyStatus = KGExecBridgeRunCaptured(wrongKey[0], wrongKey, envp, fd, fd);
        }
    }
    // Test installation into an isolated temporary dpkg root. This package has
    // no maintainer scripts; the real Sileo status database is never changed.
    int isolatedStatus = -1;
    BOOL isolatedInstalled = NO;
    off_t install5Bytes = -1, install6Bytes = -1;
    if (progressStatus == 0) {
        NSString *isolated = [testRoot stringByAppendingPathComponent:@"isolated"];
        NSString *admin = [isolated stringByAppendingPathComponent:@"admin"];
        NSString *archives = [isolated stringByAppendingPathComponent:@"archives"];
        NSString *instdir = [isolated stringByAppendingPathComponent:@"instdir"];
        BOOL ready = YES;
        for (NSString *directory in @[[admin stringByAppendingPathComponent:@"info"],
                                      [admin stringByAppendingPathComponent:@"updates"],
                                      [admin stringByAppendingPathComponent:@"triggers"],
                                      [archives stringByAppendingPathComponent:@"partial"], instdir]) {
            if (![NSFileManager.defaultManager createDirectoryAtPath:directory
                    withIntermediateDirectories:YES attributes:nil error:nil]) ready = NO;
        }
        NSString *statusPath = [admin stringByAppendingPathComponent:@"status"];
        NSString *initial = @"Package: libiosexec1\nStatus: install ok installed\n"
                             "Architecture: iphoneos-arm64\nVersion: 1.3.1\n"
                             "Maintainer: KAGURA test\nDescription: isolated test prerequisite\n\n";
        if (![initial writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:nil]) ready = NO;
        int install5 = open([[path stringByAppendingString:@".install5"] fileSystemRepresentation],
                            O_CREAT | O_TRUNC | O_RDWR, 0600);
        int install6 = open([[path stringByAppendingString:@".install6"] fileSystemRepresentation],
                            O_CREAT | O_TRUNC | O_RDWR, 0600);
        if (ready && install5 >= 0 && install6 >= 0) {
            NSString *listsOption = [@"-oDir::State::lists=" stringByAppendingString:lists];
            NSString *sourceOption = [@"-oDir::Etc::sourcelist=" stringByAppendingString:source];
            NSString *statusOption = [@"-oDir::State::status=" stringByAppendingString:statusPath];
            NSString *archiveOption = [@"-oDir::Cache::archives=" stringByAppendingString:archives];
            NSString *adminOption = [@"-oDpkg::Options::=--admindir=" stringByAppendingString:admin];
            NSString *instOption = [@"-oDpkg::Options::=--instdir=" stringByAppendingString:instdir];
            char *install[] = { (char *)"/var/jb/usr/bin/apt-get", (char *)"-y",
                (char *)listsOption.UTF8String, (char *)sourceOption.UTF8String,
                (char *)"-oDir::Etc::sourceparts=-", (char *)statusOption.UTF8String,
                (char *)archiveOption.UTF8String, (char *)adminOption.UTF8String,
                (char *)instOption.UTF8String, (char *)"-oDpkg::Options::=--force-script-chrootless",
                (char *)"-oDpkg::Options::=--status-fd=6", (char *)"-oAPT::Status-Fd=5",
                (char *)"install", (char *)"hello", NULL };
            posix_spawn_file_actions_t actions;
            KGExecBridgeFaInit(&actions);
            KGExecBridgeFaAddDup2(&actions, fd, 1);
            KGExecBridgeFaAddDup2(&actions, fd, 2);
            KGExecBridgeFaAddDup2(&actions, install5, 5);
            KGExecBridgeFaAddDup2(&actions, install6, 6);
            pid_t child = -1;
            int result = KGExecBridgePosixSpawn(&child, install[0], &actions, NULL, install, envp);
            KGExecBridgeFaDestroy(&actions);
            int waitStatus = 0;
            if (!result && KGExecBridgeWaitPid(child, &waitStatus, 0) == child && WIFEXITED(waitStatus))
                isolatedStatus = WEXITSTATUS(waitStatus);
        }
        if (install5 >= 0) { install5Bytes = lseek(install5, 0, SEEK_END); close(install5); }
        if (install6 >= 0) { install6Bytes = lseek(install6, 0, SEEK_END); close(install6); }
        NSString *finalStatus = [NSString stringWithContentsOfFile:statusPath
            encoding:NSUTF8StringEncoding error:nil];
        isolatedInstalled = [finalStatus containsString:@"Package: hello\nStatus: install ok installed\n"] &&
            [NSFileManager.defaultManager fileExistsAtPath:
                [instdir stringByAppendingPathComponent:@"var/jb/usr/bin/hello"]];
    }
    dprintf(fd, "\nfirst=%d second=%d simulation=%d update=%d fd5=%lld fd6=%lld "
                "wrongkey=%d isolated=%d installed=%d install5=%lld install6=%lld\n", first, second, third,
            progressStatus, (long long)fd5Bytes, (long long)fd6Bytes, wrongKeyStatus, isolatedStatus,
            isolatedInstalled, (long long)install5Bytes, (long long)install6Bytes);
    close(fd);
    // This directory was created with a fresh UUID by this probe only.
    if (prepared) [NSFileManager.defaultManager removeItemAtPath:testRoot error:nil];
}

// Minimal appex-side UI driver for guests whose main() returns without handing a
// persistent run loop to UIKit (YouTube). Build the guest's delegate/window in this
// extension and promote it as the scene the host will display.
static void KGBuildGuestUIInAppex(void) {
    @try {
        NSBundle *bundle = gAppexGuestPath ? [NSBundle bundleWithPath:gAppexGuestPath] : NSBundle.mainBundle;
        NSDictionary *info = bundle.infoDictionary;
        Class delegateClass = NSClassFromString(@"YTAppDelegate");
        if (!delegateClass) {
            unsigned int count = 0;
            Class *classes = objc_copyClassList(&count);
            for (unsigned int i = 0; i < count && !delegateClass; i++) {
                Class c = classes[i];
                if (!class_conformsToProtocol(c, @protocol(UIApplicationDelegate))) continue;
                const char *image = class_getImageName(c);
                if (gAppexGuestPath && (!image || !strstr(image, gAppexGuestPath.UTF8String))) continue;
                if ([c isSubclassOfClass:UIResponder.class]) delegateClass = c;
            }
            free(classes);
        }
        if (!delegateClass) {
            // Scene-manifest guests (NewTerm 3, and most modern apps) have no
            // UIApplicationDelegate application class at all: their window is
            // built by a UISceneDelegate from UIApplicationSceneManifest.
            NSDictionary *manifest = info[@"UIApplicationSceneManifest"];
            NSArray *roleApps = manifest[@"UISceneConfigurations"][@"UIWindowSceneSessionRoleApplication"];
            NSDictionary *config = [roleApps isKindOfClass:NSArray.class] ? roleApps.firstObject : nil;
            NSString *sceneName = config[@"UISceneDelegateClassName"];
            Class sceneClass = sceneName.length ? NSClassFromString(sceneName) : Nil;
            if (!sceneClass && sceneName.length)
                sceneClass = NSClassFromString(sceneName.lastPathComponent);
            if (!sceneClass) {
                KGGuestLogf("ui-driver: no UIApplicationDelegate or scene delegate class (%s)",
                            sceneName.UTF8String ?: "nil");
                return;
            }
            KGGuestLogf("ui-driver: scene delegate %s (no application delegate)",
                        class_getName(sceneClass));
            id sceneDelegate = [[sceneClass alloc] init];
            id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
            UIWindowScene *windowScene = nil;
            for (UIScene *scene in [app performSelector:@selector(connectedScenes)])
                if ([scene isKindOfClass:UIWindowScene.class]) { windowScene = (UIWindowScene *)scene; break; }
            if (!windowScene) {
                KGGuestLogf("ui-driver: no window scene for the scene delegate");
                return;
            }
            SEL willConnect = @selector(scene:willConnectToSession:options:);
            if (![sceneDelegate respondsToSelector:willConnect]) {
                KGGuestLogf("ui-driver: scene delegate %s has no willConnect",
                            class_getName(sceneClass));
                return;
            }
            @try {
                ((void (*)(id, SEL, id, id, id))objc_msgSend)(sceneDelegate, willConnect,
                                                             windowScene, nil, nil);
            } @catch (NSException *exception) {
                KGGuestLogf("ui-driver: scene willConnect threw %s", exception.reason.UTF8String);
                return;
            }
            id sceneWindow = nil;
            @try { sceneWindow = [sceneDelegate valueForKey:@"window"]; } @catch (__unused NSException *e) {}
            if (![sceneWindow isKindOfClass:UIWindow.class]) {
                KGGuestLogf("ui-driver: scene delegate did not create a window");
                return;
            }
            UIWindow *window = sceneWindow;
            if (!window.windowScene) window.windowScene = windowScene;
            [window makeKeyAndVisible];
            KGGuestLogf("ui-driver: scene window=%p root=%s key=%d",
                        window, window.rootViewController ? class_getName(window.rootViewController.class) : "nil",
                        (int)window.isKeyWindow);
            return;
        }
        id delegate = [[delegateClass alloc] init];
        NSString *storyboardName = info[@"UIMainStoryboardFile"];
        UIWindow *window = nil;
        if (storyboardName.length) {
            UIStoryboard *storyboard = [UIStoryboard storyboardWithName:storyboardName bundle:bundle];
            UIViewController *root = [storyboard instantiateInitialViewController];
            window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
            window.rootViewController = root;
        }
        if (!window) window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
        for (UIScene *scene in [app performSelector:@selector(connectedScenes)]) {
            if ([scene isKindOfClass:UIWindowScene.class]) { window.windowScene = (UIWindowScene *)scene; break; }
        }
        @try { [delegate setValue:window forKey:@"window"]; } @catch (__unused NSException *e) {}
        if ([delegate respondsToSelector:@selector(application:willFinishLaunchingWithOptions:)])
            [delegate application:app willFinishLaunchingWithOptions:@{}];
        if ([delegate respondsToSelector:@selector(application:didFinishLaunchingWithOptions:)])
            [delegate application:app didFinishLaunchingWithOptions:@{}];
        id candidate = nil;
        if ([delegate respondsToSelector:@selector(window)]) candidate = [delegate performSelector:@selector(window)];
        if ([candidate isKindOfClass:UIWindow.class] && candidate != window) window = candidate;
        if (!window.windowScene) {
            for (UIScene *scene in [app performSelector:@selector(connectedScenes)])
                if ([scene isKindOfClass:UIWindowScene.class]) { window.windowScene = (UIWindowScene *)scene; break; }
        }
        [window makeKeyAndVisible];
        KGGuestLogf("ui-driver: delegate=%s screen=%s window=%p root=%s scene=%s",
                    class_getName(delegateClass), NSStringFromCGRect(UIScreen.mainScreen.bounds).UTF8String,
                    window,
                    window.rootViewController ? class_getName(window.rootViewController.class) : "nil",
                    window.windowScene ? class_getName(window.windowScene.class) : "nil");
    } @catch (NSException *exception) {
        KGGuestLogf("ui-driver: exception %s", exception.reason.UTF8String);
    }
}

// ---------------------------------------------------------------------------------------------
// Guest URL interception
//
// The guest runs in this extension process. Instead of letting UIApplication hand a URL to
// SpringBoard (which would leave KAGURA), write a small request into the host's Documents
// directory and post a Darwin notification. The host decides whether to route it to another
// guest, to a KAGURA-internal browser, or to show an explicit external-open choice.
// ---------------------------------------------------------------------------------------------
static NSString *gKGURLRequestDirectory;
static NSString *gKGURLDeliveryDirectory;
static NSString *gKGURLNotification;
static IMP gKGOriginalOpenURL;
static IMP gKGOriginalOpenURLLegacy;
static IMP gKGOriginalCanOpenURL;
static BOOL gKGDeliveringURL;
static NSURL *gKGDeliveredURL;
static uint16_t gKGURLBridgePort;

// The host container is readable from the guest sandbox but not writable, so the
// primary transport is a loopback connection to the host's listener. Writing a
// request file is only a fallback for builds where the listener is unavailable.
static BOOL KGURLBridgeSendTCP(NSData *data) {
    if (!gKGURLBridgePort || !data.length) return NO;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return NO;
    struct timeval timeout = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(gKGURLBridgePort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    BOOL written = NO;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        NSMutableData *framed = [data mutableCopy];
        uint8_t newline = '\n';
        [framed appendBytes:&newline length:1];
        const uint8_t *bytes = framed.bytes;
        size_t remaining = framed.length;
        while (remaining) {
            ssize_t count = write(fd, bytes, remaining);
            if (count <= 0) break;
            bytes += count;
            remaining -= (size_t)count;
        }
        written = remaining == 0;
        if (written) {
            char ack[8];
            (void)read(fd, ack, sizeof(ack));
        }
    }
    close(fd);
    return written;
}

static BOOL KGURLBridgeWritePayload(NSURL *url, NSDictionary *extra) {
    if (!url.absoluteString.length) return NO;
    NSMutableDictionary *payload = [@{@"url": url.absoluteString,
                                      @"source": NSBundle.mainBundle.bundleIdentifier ?: @"guest"} mutableCopy];
    if (extra) [payload addEntriesFromDictionary:extra];
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!data.length || data.length > 16384) return NO;
    if (KGURLBridgeSendTCP(data)) {
        KGGuestLogf("url: request %s via tcp port=%u", KGURLLogSummary(url),
                    (unsigned)gKGURLBridgePort);
        return YES;
    }
    if (!gKGURLRequestDirectory.length) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:gKGURLRequestDirectory withIntermediateDirectories:YES attributes:nil error:nil]) return NO;
    NSString *path = [gKGURLRequestDirectory stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.json", NSUUID.UUID.UUIDString]];
    if (![data writeToFile:path atomically:YES]) return NO;
    uint32_t status = notify_post("jp.amania.kagura.guest.openURL");
    KGGuestLogf("url: request %s fallback status=%u", KGURLLogSummary(url), status);
    return status == NOTIFY_STATUS_OK;
}

static BOOL KGURLBridgeWriteRequest(NSURL *url) {
    return KGURLBridgeWritePayload(url, nil);
}

// Hand a delivered URL to the guest app the same way UIKit would for an inbound
// URL: the app delegate first, then scene delegates. -openURL: must not be used
// as a fallback because it sends the URL back out to the system and leaves KAGURA.
static BOOL KGSetObjectIvar(id object, const char *name, id value) {
    if (!object) return NO;
    Ivar ivar = class_getInstanceVariable(object_getClass(object), name);
    if (!ivar) return NO;
    @try {
        object_setIvar(object, ivar, value);
        return YES;
    } @catch (__unused NSException *e) {
        return NO;
    }
}

static id KGURLOptionsObject(NSString *source) {
    Class optionsClass = NSClassFromString(@"UISceneOpenURLOptions");
    if (!optionsClass) return nil;
    id options = [[optionsClass alloc] init];
    if (![source isKindOfClass:NSString.class] || !source.length) return options;
    @try {
        [options setValue:source forKey:@"sourceApplication"];
        return options;
    } @catch (__unused NSException *e) {}
    // UISceneOpenURLOptions is not KVC-compliant on current iOS; write the ivar
    // the same way UIKit would populate it.
    KGSetObjectIvar(options, "_sourceApplication", source);
    return options;
}

static BOOL KGURLBridgeDeliverToApp(id app, NSURL *url, NSString *source) {
    id delegate = nil;
    @try { delegate = [app delegate]; } @catch (__unused NSException *e) {}
    if (delegate) {
        SEL modern = @selector(application:openURL:options:);
        if ([delegate respondsToSelector:modern]) {
            NSMutableDictionary *options = [NSMutableDictionary dictionary];
            if (source.length) options[UIApplicationOpenURLOptionsSourceApplicationKey] = source;
            @try {
                BOOL handled = ((BOOL(*)(id, SEL, id, id, id))objc_msgSend)(
                    delegate, modern, app, url, options);
                KGGuestLogf("url: app delegate handled=%d", handled);
                if (handled) return YES;
            } @catch (NSException *exception) {
                KGGuestLogf("url: app delegate threw %s", exception.reason.UTF8String);
            }
        }
        SEL legacy = @selector(application:openURL:sourceApplication:annotation:);
        if ([delegate respondsToSelector:legacy]) {
            @try {
                BOOL handled = ((BOOL(*)(id, SEL, id, id, id, id))objc_msgSend)(
                    delegate, legacy, app, url, source, nil);
                KGGuestLogf("url: legacy delegate handled=%d", handled);
                if (handled) return YES;
            } @catch (NSException *exception) {
                KGGuestLogf("url: legacy delegate threw %s", exception.reason.UTF8String);
            }
        }
    }
    // Scene-based apps receive inbound URLs through their scene delegate. Both
    // UIOpenURLContext and UISceneOpenURLOptions are readonly, so populate them
    // directly; a KVC failure must not discard the whole context.
    Class contextClass = NSClassFromString(@"UIOpenURLContext");
    id context = contextClass ? [[contextClass alloc] init] : nil;
    if (context) {
        BOOL hasURL = NO;
        @try { [context setValue:url forKey:@"URL"]; hasURL = YES; }
        @catch (__unused NSException *e) {}
        if (!hasURL) hasURL = KGSetObjectIvar(context, "_URL", url);
        if (!hasURL) {
            KGGuestLogf("url: could not build an open-URL context");
            context = nil;
        } else {
            id options = KGURLOptionsObject(source);
            if (options) {
                BOOL hasOptions = NO;
                @try { [context setValue:options forKey:@"options"]; hasOptions = YES; }
                @catch (__unused NSException *e) {}
                if (!hasOptions) KGSetObjectIvar(context, "_options", options);
            }
        }
    }
    if (context) {
        NSSet *contexts = [NSSet setWithObject:context];
        NSSet *scenes = nil;
        @try { scenes = [app connectedScenes]; } @catch (__unused NSException *e) {}
        NSUInteger seen = 0;
        for (UIScene *scene in scenes) {
            id sceneDelegate = scene.delegate;
            SEL openContexts = @selector(scene:openURLContexts:);
            if (![sceneDelegate respondsToSelector:openContexts]) continue;
            seen++;
            @try {
                ((void(*)(id, SEL, id, id))objc_msgSend)(sceneDelegate, openContexts, scene, contexts);
                KGGuestLogf("url: scene delegate accepted on %s", class_getName([sceneDelegate class]));
                return YES;
            } @catch (NSException *exception) {
                KGGuestLogf("url: scene delegate threw %s", exception.reason.UTF8String);
            }
        }
        KGGuestLogf("url: no scene delegate accepted (%lu candidates)", (unsigned long)seen);
    }
    return NO;
}

static void KGURLBridgeDeliver(void) {
    if (!gKGURLDeliveryDirectory.length) return;
    static NSMutableSet *consumed;
    if (!consumed) consumed = [NSMutableSet set];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *names = [[fm contentsOfDirectoryAtPath:gKGURLDeliveryDirectory error:nil]
        sortedArrayUsingSelector:@selector(compare:)];
    for (NSString *name in names) {
        if (![name.pathExtension.lowercaseString isEqualToString:@"json"]) continue;
        // The sandbox cannot delete host files, so remember consumed names instead;
        // otherwise every notification replays the whole directory.
        if ([consumed containsObject:name]) continue;
        [consumed addObject:name];
        NSString *path = [gKGURLDeliveryDirectory stringByAppendingPathComponent:name];
        NSData *data = [NSData dataWithContentsOfFile:path options:0 error:nil];
        [fm removeItemAtPath:path error:nil];
        if (!data.length || data.length > 16384) continue;
        NSDictionary *payload = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSString *string = payload[@"url"];
        NSURL *url = [string isKindOfClass:NSString.class] ? [NSURL URLWithString:string] : nil;
        if (!url.scheme.length) continue;
        NSString *source = payload[@"source"];
        if (![source isKindOfClass:NSString.class]) source = nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
            if (!app) return;
            gKGDeliveringURL = YES;
            gKGDeliveredURL = url;
            KGGuestLogf("url: delivering %s", KGURLLogSummary(url));
            BOOL handled = KGURLBridgeDeliverToApp(app, url, source);
            if (!handled) {
                // Never hand the URL to the system automatically: that leaves
                // KAGURA. Ask the host for an explicit external/cancel choice.
                KGGuestLogf("url: no delegate accepted %s; asking the host", KGURLLogSummary(url));
                KGURLBridgeWritePayload(url, @{@"unhandled": @YES});
            }
            // Some apps deliver asynchronously and never settle; never leave URL
            // interception permanently disabled.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ gKGDeliveringURL = NO; gKGDeliveredURL = nil; });
        });
    }
}

// The delivery window exists only to break handler recursion: when an app's
// open-URL handler calls -openURL: back with the URL that was just delivered,
// the call must be swallowed - never forwarded to the system (that would leave
// KAGURA) and never re-bridged (that would loop host -> guest forever). Any
// OTHER url during the window is bridged like a normal request.
static BOOL KGURLBridgeLoopGuardURL(NSURL *url) {
    return gKGDeliveringURL && url && [url isEqual:gKGDeliveredURL];
}

static void hKGOpenURL(id self, SEL _cmd, NSURL *url, NSDictionary *options, void (^completion)(BOOL)) {
    if (KGURLBridgeLoopGuardURL(url)) {
        if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(YES); });
        return;
    }
    if (!url || url.isFileURL) {
        if (gKGOriginalOpenURL)
            ((void(*)(id, SEL, id, id, id))gKGOriginalOpenURL)(self, _cmd, url, options, completion);
        else if (completion) completion(NO);
        return;
    }
    BOOL accepted = KGURLBridgeWriteRequest(url);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(accepted); });
}

static BOOL hKGOpenURLLegacy(id self, SEL _cmd, NSURL *url) {
    if (KGURLBridgeLoopGuardURL(url)) return YES;
    if (!url || url.isFileURL) {
        return gKGOriginalOpenURLLegacy
            ? ((BOOL(*)(id, SEL, id))gKGOriginalOpenURLLegacy)(self, _cmd, url) : NO;
    }
    return KGURLBridgeWriteRequest(url);
}

static BOOL hKGCanOpenURL(id self, SEL _cmd, NSURL *url) {
    if (!url || url.isFileURL) {
        return gKGOriginalCanOpenURL
            ? ((BOOL(*)(id, SEL, id))gKGOriginalCanOpenURL)(self, _cmd, url) : NO;
    }
    // KAGURA accepts the request and decides where it goes. Reporting NO here
    // makes apps silently skip links that the host could still route.
    return YES;
}

// Some apps hand links to SFSafariViewController instead of -openURL:. Its
// "open in Safari" action runs inside the system's SafariViewService process,
// which no hook in this process can reach, so an in-app Safari sheet is a live
// path out of KAGURA. Bridge the URL at init time: the link goes to the KAGURA
// browser and the sheet is never created.
static IMP gKGOriginalSafariViewInit;
static IMP gKGOriginalSafariViewConfigInit;

static id hKGSafariViewInit(id self, SEL _cmd, NSURL *url) {
    if (url && !url.isFileURL) {
        KGGuestLogf("url: safari view controller bridged %s", KGURLLogSummary(url));
        KGURLBridgeWriteRequest(url);
        return nil;
    }
    return gKGOriginalSafariViewInit
        ? ((id(*)(id, SEL, id))gKGOriginalSafariViewInit)(self, _cmd, url) : nil;
}

static id hKGSafariViewConfigInit(id self, SEL _cmd, NSURL *url, id configuration) {
    if (url && !url.isFileURL) {
        KGGuestLogf("url: safari view controller (configured) bridged %s", KGURLLogSummary(url));
        KGURLBridgeWriteRequest(url);
        return nil;
    }
    return gKGOriginalSafariViewConfigInit
        ? ((id(*)(id, SEL, id, id))gKGOriginalSafariViewConfigInit)(self, _cmd, url, configuration) : nil;
}

// A few apps bypass UIApplication entirely and open through LSApplicationWorkspace.
static IMP gKGOriginalWSOpenURL;
static IMP gKGOriginalWSOpenURLOptions;

static BOOL hKGWSOpenURL(id self, SEL _cmd, NSURL *url) {
    if (url && !url.isFileURL) {
        KGGuestLogf("url: workspace openURL bridged %s", KGURLLogSummary(url));
        return KGURLBridgeWriteRequest(url);
    }
    return gKGOriginalWSOpenURL ? ((BOOL(*)(id, SEL, id))gKGOriginalWSOpenURL)(self, _cmd, url) : NO;
}

static BOOL hKGWSOpenURLOptions(id self, SEL _cmd, NSURL *url, NSDictionary *options, void *error) {
    if (url && !url.isFileURL) {
        KGGuestLogf("url: workspace openURL:options bridged %s", KGURLLogSummary(url));
        return KGURLBridgeWriteRequest(url);
    }
    return gKGOriginalWSOpenURLOptions
        ? ((BOOL(*)(id, SEL, id, id, void *))gKGOriginalWSOpenURLOptions)(self, _cmd, url, options, error) : NO;
}

static void KGURLBridgeInstallSecondaryHooks(void) {
    static BOOL safariDone = NO;
    static BOOL workspaceDone = NO;
    if (!safariDone) {
        Class safariView = NSClassFromString(@"SFSafariViewController");
        if (!safariView) {
            // SafariServices loads lazily in many processes; pull it in so the
            // class exists before an app builds its first in-app Safari sheet.
            dlopen("System/Library/Frameworks/SafariServices.framework/SafariServices", RTLD_LAZY);
            safariView = NSClassFromString(@"SFSafariViewController");
        }
        Method modernInit = safariView ? class_getInstanceMethod(safariView, @selector(initWithURL:)) : NULL;
        Method configInit = safariView ? class_getInstanceMethod(safariView, @selector(initWithURL:configuration:)) : NULL;
        if (modernInit) gKGOriginalSafariViewInit = method_setImplementation(modernInit, (IMP)hKGSafariViewInit);
        if (configInit) gKGOriginalSafariViewConfigInit = method_setImplementation(configInit, (IMP)hKGSafariViewConfigInit);
        safariDone = (modernInit != NULL || configInit != NULL);
        KGGuestLogf("url: secondary hooks safari=%d/%d", modernInit != NULL, configInit != NULL);
        // The class image can still appear late; retry a few times.
        if (!safariDone) {
            static int retries = 0;
            if (retries++ < 3)
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ KGURLBridgeInstallSecondaryHooks(); });
        }
    }
    if (!workspaceDone) {
        Class workspace = NSClassFromString(@"LSApplicationWorkspace");
        Method wsOpen = workspace ? class_getInstanceMethod(workspace, @selector(openURL:)) : NULL;
        Method wsOpenOptions = workspace ? class_getInstanceMethod(workspace, NSSelectorFromString(@"openURL:withOptions:error:")) : NULL;
        if (wsOpen) gKGOriginalWSOpenURL = method_setImplementation(wsOpen, (IMP)hKGWSOpenURL);
        if (wsOpenOptions) gKGOriginalWSOpenURLOptions = method_setImplementation(wsOpenOptions, (IMP)hKGWSOpenURLOptions);
        workspaceDone = (wsOpen != NULL || wsOpenOptions != NULL);
        KGGuestLogf("url: secondary hooks workspace=%d/%d", wsOpen != NULL, wsOpenOptions != NULL);
    }
}

static void KGURLBridgeInstall(NSDictionary *appInfo) {
    NSString *hostHome = appInfo[@"lcHomePath"];
    if ([hostHome isKindOfClass:NSString.class] && hostHome.length)
        gKGURLRequestDirectory = [hostHome stringByAppendingPathComponent:@"Documents/Library/KAGURA/URLRequests"];
    NSString *delivery = appInfo[@"urlDeliveryDirectory"];
    if ([delivery isKindOfClass:NSString.class] && delivery.length)
        gKGURLDeliveryDirectory = [delivery copy];
    NSNumber *bridgePort = appInfo[@"urlBridgePort"];
    if ([bridgePort isKindOfClass:NSNumber.class] && bridgePort.unsignedShortValue > 0)
        gKGURLBridgePort = bridgePort.unsignedShortValue;
    KGURLBridgeInstallSecondaryHooks();
    NSString *notification = appInfo[@"urlNotification"];
    if ([notification isKindOfClass:NSString.class] && notification.length) {
        gKGURLNotification = [notification copy];
        int token = 0;
        uint32_t status = notify_register_dispatch(gKGURLNotification.UTF8String, &token,
            dispatch_get_main_queue(), ^(int unused) { KGURLBridgeDeliver(); });
        KGGuestLogf("url: delivery observer status=%u", status);
    }
    Class appClass = NSClassFromString(@"UIApplication");
    Method modern = class_getInstanceMethod(appClass, @selector(openURL:options:completionHandler:));
    Method legacy = class_getInstanceMethod(appClass, @selector(openURL:));
    Method canOpen = class_getInstanceMethod(appClass, @selector(canOpenURL:));
    if (modern) gKGOriginalOpenURL = method_setImplementation(modern, (IMP)hKGOpenURL);
    if (legacy) gKGOriginalOpenURLLegacy = method_setImplementation(legacy, (IMP)hKGOpenURLLegacy);
    if (canOpen) gKGOriginalCanOpenURL = method_setImplementation(canOpen, (IMP)hKGCanOpenURL);
    KGGuestLogf("url: hooks modern=%d legacy=%d canOpen=%d tcpPort=%u",
                modern != NULL, legacy != NULL, canOpen != NULL, (unsigned)gKGURLBridgePort);
}

// An app extension starts with a lower descriptor limit than a normal app. A
// guest that opens many parallel connections at launch (X) then fails to get
// sockets for the first minutes, which looks like an unstable network. Raise the
// soft limit to the hard limit this process is already allowed, and never lower
// it.
static void KGApplyGuestFileLimit(void) {
    struct rlimit limit = {0, 0};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) return;
    rlim_t original = limit.rlim_cur;
    if (limit.rlim_cur < limit.rlim_max) {
        limit.rlim_cur = limit.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
            KGGuestLogf("fd limit: raise failed errno=%d (soft=%llu hard=%llu)", errno,
                        (unsigned long long)original, (unsigned long long)limit.rlim_max);
    }
    struct rlimit applied = {0, 0};
    getrlimit(RLIMIT_NOFILE, &applied);
    KGGuestLogf("fd limit: soft=%llu->%llu hard=%llu",
                (unsigned long long)original, (unsigned long long)applied.rlim_cur,
                (unsigned long long)applied.rlim_max);
}

static int KGOpenDescriptorCount(void) {
    DIR *dir = opendir("/dev/fd");
    if (!dir) return -1;
    struct dirent *entry;
    int count = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        count++;
    }
    closedir(dir);
    return count;
}

// KAGURA_GUEST_DIAG=1 only: report descriptor pressure while the guest warms up.
static void KGReportGuestResources(const char *when) {
    KGGuestLogf("diag %s: fd=%d", when, KGOpenDescriptorCount());
}

// KAGURA_GUEST_DIAG=1 only: compare a plain GET with a POST that carries a body.
// Reads working while posts fail points at the upload path inside this process,
// not at the network as a whole.
static void KGNetworkProbe(NSString *tag) {
    NSString *cacheDirectory = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
    KGGuestLogf("net %s cache=%s disk=%lu", tag.UTF8String, KGLogStr(cacheDirectory),
                (unsigned long)NSURLCache.sharedURLCache.currentDiskUsage);

    NSMutableURLRequest *get = [NSMutableURLRequest requestWithURL:
        [NSURL URLWithString:@"https://httpbingo.org/get"]];
    get.timeoutInterval = 20;
    NSDate *getStart = [NSDate date];
    [[NSURLSession.sharedSession dataTaskWithRequest:get completionHandler:
      ^(NSData *data, NSURLResponse *response, NSError *error) {
        const char *message = error ? error.localizedDescription.UTF8String : "-";
        KGGuestLogf("net %s GET status=%ld bytes=%lu ms=%.0f error=%s", tag.UTF8String,
                    (long)[(NSHTTPURLResponse *)response statusCode], (unsigned long)data.length,
                    -[getStart timeIntervalSinceNow] * 1000.0, message);
    }] resume];

    NSMutableURLRequest *post = [NSMutableURLRequest requestWithURL:
        [NSURL URLWithString:@"https://httpbingo.org/post"]];
    post.HTTPMethod = @"POST";
    post.timeoutInterval = 25;
    [post setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    post.HTTPBody = [NSMutableData dataWithLength:64 * 1024];
    NSDate *postStart = [NSDate date];
    [[NSURLSession.sharedSession dataTaskWithRequest:post completionHandler:
      ^(NSData *data, NSURLResponse *response, NSError *error) {
        const char *message = error ? error.localizedDescription.UTF8String : "-";
        KGGuestLogf("net %s POST64k status=%ld bytes=%lu ms=%.0f error=%s", tag.UTF8String,
                    (long)[(NSHTTPURLResponse *)response statusCode], (unsigned long)data.length,
                    -[postStart timeIntervalSinceNow] * 1000.0, message);
    }] resume];
}

static void KGScheduleGuestDiagnostics(void) {
    if (!KGRGetenv("KAGURA_GUEST_DIAG")) return;
    KGReportGuestResources("start");
    const double moments[] = {5, 20, 60, 120};
    for (unsigned i = 0; i < sizeof(moments) / sizeof(moments[0]); i++) {
        double delay = moments[i];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            char label[32];
            snprintf(label, sizeof(label), "t+%.0fs", delay);
            KGReportGuestResources(label);
        });
    }
    for (NSString *moment in @[@"20", @"90"]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)(moment.doubleValue * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            KGNetworkProbe([@"t+" stringByAppendingString:moment]);
        });
    }
}

// Phase-2 package boundary. The host launches this extension with a command
// instead of a guest app. The command and its children run here, so apt/dpkg
// globals, stdio and crashes never touch the KAGURA host process.
static void KGWritePackageStatus(NSString *path, NSString *value) {
    KGAppexPkgLog(@"status %@", value);
    if (![path isKindOfClass:NSString.class] || !path.length) return;
    NSError *error = nil;
    if (![value writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error]) {
        KGGuestLogf("pkg: status write failed %s: %s", value.UTF8String,
                    error.localizedDescription.UTF8String ?: "-");
        KGAppexPkgLog(@"status write FAILED value=%@ path=%@ err=%@", value, path,
                      error.localizedDescription ?: @"-");
    }
}

static void KGWritePackageFD(int fd, NSString *value) {
    if (fd < 0) return;
    const char *bytes = value.UTF8String ?: "";
    size_t length = strlen(bytes);
    ftruncate(fd, 0);
    lseek(fd, 0, SEEK_SET);
    ssize_t ignored = write(fd, bytes, length);
    (void)ignored;
    fsync(fd);
}

static int KGReadWithTimeout(int fd, void *buf, size_t cap, int timeoutMs) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int ready = poll(&pfd, 1, timeoutMs);
    if (ready <= 0) return ready;
    return (int)read(fd, buf, cap);
}

// Diagnostic: exercise the in-process apt method exactly as apt does (caps banner,
// then a 600 URI Acquire request) without needing Sileo. A failure here means the
// bridge's pipe wiring is wrong; a success means libapt's fork path is.
static void KGRunAptMethodProbe(NSString *bindfsRoot) {
    const char *method = "/var/jb/usr/libexec/apt/methods/https";
    char *argv[] = {(char *)method, NULL};
    char *envp[] = {
        (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/bin:/usr/bin:/bin",
        (char *)"HOME=/var/jb/var/mobile",
        NULL
    };
    int inFd = -1, outFd = -1, errFd = -1;
    pid_t pid = -1;
    int spawn = KGExecBridgeSpawnShell(method, argv, envp, &inFd, &outFd, &errFd, &pid);
    KGAppexPkgLog(@"apt-method-probe spawn=%d pid=%d in=%d out=%d err=%d",
                  spawn, pid, inFd, outFd, errFd);
    if (spawn != 0) return;

    char banner[4096] = {0};
    int got = KGReadWithTimeout(outFd, banner, sizeof(banner) - 1, 5000);
    KGAppexPkgLog(@"apt-method-probe banner got=%d %.800s", got, banner);
    if (got <= 0) return;

    NSString *dest = [bindfsRoot stringByAppendingPathComponent:
        @"var/jb/var/cache/apt/archives/probe-iconorder.deb"];
    const char *uri = "https://havoc.app/api/download/package/6ad380a84ed1977c0adfebac/com.ichitaso.iconorder_1.0.5_iphoneos-arm64.deb";
    NSString *request = [NSString stringWithFormat:
        @"600 URI Acquire\nURI: %s\nFilename: /var/jb/var/cache/apt/archives/probe-iconorder.deb\n\n",
        uri];
    ssize_t wrote = write(inFd, request.UTF8String, strlen(request.UTF8String));
    KGAppexPkgLog(@"apt-method-probe request wrote=%ld dest=%@", (long)wrote, dest);

    char response[8192] = {0};
    int total = 0;
    for (int i = 0; i < 120 && total < (int)sizeof(response) - 1; i++) {
        int n = KGReadWithTimeout(outFd, response + total,
                                  sizeof(response) - 1 - (size_t)total, 1000);
        if (n <= 0) continue;
        total += n;
    }
    KGAppexPkgLog(@"apt-method-probe response bytes=%d %.3000s", total, response);
    if (inFd >= 0) close(inFd);
    if (outFd >= 0) close(outFd);
    if (errFd >= 0) close(errFd);
}

// Diagnostic: reproduce libapt's exact fork+exec method launch. The direct-spawn
// probe above can succeed while this fails, which isolates the fork fd wiring.
static void KGRunAptMethodForkProbe(NSString *bindfsRoot) {
    KGExecBridgeStart();
    const char *method = "/var/jb/usr/libexec/apt/methods/https";
    int inPipe[2] = {-1, -1}, outPipe[2] = {-1, -1};
    if (pipe(inPipe) != 0 || pipe(outPipe) != 0) {
        KGAppexPkgLog(@"apt-fork-probe pipe failed errno=%d", errno);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        dup2(inPipe[0], 0);
        dup2(outPipe[1], 1);
        char *argv[] = {(char *)method, NULL};
        char *envp[] = {
            (char *)"PATH=/var/jb/usr/bin:/usr/bin:/bin",
            (char *)"HOME=/var/jb/var/mobile",
            NULL
        };
        execve(method, argv, envp);
        _exit(127);
    }
    close(inPipe[0]);
    close(outPipe[1]);
    KGAppexPkgLog(@"apt-fork-probe pid=%d in=%d out=%d", pid, inPipe[1], outPipe[0]);

    char banner[4096] = {0};
    int got = KGReadWithTimeout(outPipe[0], banner, sizeof(banner) - 1, 5000);
    KGAppexPkgLog(@"apt-fork-probe banner got=%d %.800s", got, banner);
    const char *uri = "https://havoc.app/api/download/package/6ad380a84ed1977c0adfebac/com.ichitaso.iconorder_1.0.5_iphoneos-arm64.deb";
    NSString *request = [NSString stringWithFormat:
        @"600 URI Acquire\nURI: %s\nFilename: /var/jb/var/cache/apt/archives/probe-fork-iconorder.deb\n\n",
        uri];
    ssize_t wrote = write(inPipe[1], request.UTF8String, strlen(request.UTF8String));
    KGAppexPkgLog(@"apt-fork-probe request wrote=%ld root=%@", (long)wrote, bindfsRoot);
    char response[8192] = {0};
    int total = 0;
    for (int i = 0; i < 120 && total < (int)sizeof(response) - 1; i++) {
        int n = KGReadWithTimeout(outPipe[0], response + total,
                                  sizeof(response) - 1 - (size_t)total, 1000);
        if (n <= 0) continue;
        total += n;
    }
    KGAppexPkgLog(@"apt-fork-probe response bytes=%d %.3000s", total, response);
    close(inPipe[1]);
    close(outPipe[0]);
}

static void KGRunAptPrefetchProbe(void) {
    char *argv[] = {(char *)"apt-get", (char *)"install",
                    (char *)"com.nightwind.boldersreborn=1.0.0", NULL};
    KGExecBridgePrefetchAptInstall(argv);
}

// PoC: receive a pipe end from the host's App Group Mach service and run dpkg
// with it as stdout. This validates cross-appex FD transfer and a separate
// process running the command instead of the Sileo guest.
static void KGRunSpawnFDProbe(NSString *bindfsRoot) {
    KGAppexPkgLog(@"spawn-fd-probe start root=%@", bindfsRoot);
    mach_port_t service = MACH_PORT_NULL;
    kern_return_t lookup = bootstrap_look_up(bootstrap_port,
        "group.jp.amania.kagura.spawn", &service);
    KGAppexPkgLog(@"spawn-fd-probe look_up=%d port=%u", lookup, service);
    int fd = -1;
    if (lookup == KERN_SUCCESS) {
        xpc_object_t pipe = KGPipeCreateFromPort(service, 0);
        xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(request, "kind", "hello");
        xpc_object_t reply = NULL;
        int error = pipe ? KGPipeRoutine(pipe, request, &reply) : -1;
        KGAppexPkgLog(@"spawn-fd-probe routine=%d reply=%s", error,
                      reply ? xpc_type_get_name(xpc_get_type(reply)) : "nil");
        if (!error && reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY)
            fd = xpc_dictionary_dup_fd(reply, "fd");
    }
    KGAppexPkgLog(@"spawn-fd-probe fd=%d", fd);

    int status = -1;
    if (fd >= 0) {
        const char *banner = "spawn-fd-ok\n";
        ssize_t ignored = write(fd, banner, strlen(banner));
        (void)ignored;
        char *argv[] = {(char *)"/var/jb/usr/bin/dpkg", (char *)"--version", NULL};
        char *envp[] = {
            (char *)"PATH=/var/jb/usr/bin:/usr/bin:/bin",
            (char *)"HOME=/var/jb/var/mobile",
            NULL
        };
        status = KGExecBridgeRunCaptured(argv[0], argv, envp, fd, fd);
        char tail[80];
        int length = snprintf(tail, sizeof(tail), "\ndpkg-status=%d\n", status);
        if (length > 0) (void)write(fd, tail, (size_t)length);
        close(fd);
    }
    KGAppexPkgLog(@"spawn-fd-probe dpkg status=%d", status);
}

static int KGWorkerRunRequest(xpc_object_t request, NSString *bindfsRoot, BOOL jitWorker) {
    xpc_object_t argvValue = xpc_dictionary_get_value(request, "argv");
    if (!argvValue || xpc_get_type(argvValue) != XPC_TYPE_ARRAY) return -1;
    xpc_object_t envValue = xpc_dictionary_get_value(request, "env");
    xpc_object_t fdsValue = xpc_dictionary_get_value(request, "fds");
    xpc_object_t targetsValue = xpc_dictionary_get_value(request, "targets");
    xpc_object_t closedValue = xpc_dictionary_get_value(request, "closedTargets");
    const char *cwd = xpc_dictionary_get_string(request, "cwd");

    int applied[16];
    int nApplied = 0;
    int fdError = 0;
    int sources[16];
    int targets[16];
    int nSources = 0;
    BOOL closed[64] = {NO};
    if (closedValue) {
        if (xpc_get_type(closedValue) != XPC_TYPE_ARRAY || xpc_array_get_count(closedValue) > 5)
            return -1;
        for (size_t i = 0; i < xpc_array_get_count(closedValue); i++) {
            xpc_object_t item = xpc_array_get_value(closedValue, i);
            if (!item || xpc_get_type(item) != XPC_TYPE_INT64) return -1;
            int64_t target = xpc_array_get_int64(closedValue, i);
            if (target != 0 && target != 1 && target != 2 && target != 5 && target != 6)
                return -1;
            if (closed[target]) return -1;
            closed[target] = YES;
        }
    }
    if ((fdsValue || targetsValue) &&
        (!fdsValue || !targetsValue || xpc_get_type(fdsValue) != XPC_TYPE_ARRAY ||
         xpc_get_type(targetsValue) != XPC_TYPE_ARRAY ||
         xpc_array_get_count(fdsValue) != xpc_array_get_count(targetsValue) ||
         xpc_array_get_count(fdsValue) > 16)) return -1;
    if (fdsValue && targetsValue &&
        xpc_get_type(fdsValue) == XPC_TYPE_ARRAY && xpc_get_type(targetsValue) == XPC_TYPE_ARRAY) {
        size_t count = MIN(xpc_array_get_count(fdsValue), xpc_array_get_count(targetsValue));
        for (size_t i = 0; i < count && i < 16; i++) {
            xpc_object_t object = xpc_array_get_value(fdsValue, i);
            xpc_object_t targetObject = xpc_array_get_value(targetsValue, i);
            if (!object || xpc_get_type(object) != XPC_TYPE_FD || !targetObject ||
                xpc_get_type(targetObject) != XPC_TYPE_INT64) { fdError = EINVAL; break; }
            int64_t target = xpc_array_get_int64(targetsValue, i);
            if (target < 0 || target >= 64 || closed[target]) { fdError = EINVAL; break; }
            int fd = xpc_fd_dup(object);
            if (fd < 0) { fdError = errno ? errno : EBADF; break; }
            // Stage all sources outside the target range before dup2. Without
            // this, applying one target can overwrite a later source FD.
            int staged = fcntl(fd, F_DUPFD_CLOEXEC, 64);
            int savedErrno = errno;
            close(fd);
            if (staged < 0) { fdError = savedErrno ? savedErrno : EBADF; break; }
            sources[nSources] = staged;
            targets[nSources++] = (int)target;
        }
        if (!fdError) {
            for (int target = 0; target < 64; target++)
                if (closed[target]) close(target);
            for (int i = 0; i < nSources; i++) {
                if (dup2(sources[i], targets[i]) < 0) {
                    fdError = errno ? errno : EBADF;
                    break;
                }
                BOOL recorded = NO;
                for (int j = 0; j < nApplied; j++)
                    if (applied[j] == targets[i]) recorded = YES;
                if (!recorded) applied[nApplied++] = targets[i];
            }
        }
    }
    if (!fdsValue && !fdError)
        for (int target = 0; target < 64; target++)
            if (closed[target]) close(target);
    for (int i = 0; i < nSources; i++) close(sources[i]);
    if (fdError) {
        for (int i = 0; i < nApplied; i++) close(applied[i]);
        KGAppexPkgLog(@"worker rejected descriptor mapping: %d", fdError);
        return -1; // bridge treats a negative result as spawn failure, not exit status
    }

    size_t argc = xpc_array_get_count(argvValue);
    if (!argc || argc > 4096) {
        for (int i = 0; i < nApplied; i++) close(applied[i]);
        return -1;
    }
    char **argv = calloc(argc + 1, sizeof(char *));
    if (!argv) {
        for (int i = 0; i < nApplied; i++) close(applied[i]);
        return -1;
    }
    for (size_t i = 0; i < argc; i++) {
        const char *value = xpc_array_get_string(argvValue, i);
        if (!value || !(argv[i] = strdup(value))) {
            for (size_t j = 0; j < i; j++) free(argv[j]);
            free(argv);
            for (int j = 0; j < nApplied; j++) close(applied[j]);
            return -1;
        }
    }
    char **envp = NULL;
    size_t envc = 0;
    if (envValue && xpc_get_type(envValue) == XPC_TYPE_ARRAY) {
        size_t inputCount = xpc_array_get_count(envValue);
        if (inputCount <= 4096) envp = calloc(inputCount + 3, sizeof(char *));
        if (!envp) {
            for (size_t i = 0; i < argc; i++) free(argv[i]);
            free(argv);
            for (int i = 0; i < nApplied; i++) close(applied[i]);
            return -1;
        }
        for (size_t i = 0; i < xpc_array_get_count(envValue); i++) {
            const char *value = xpc_array_get_string(envValue, i);
            if (!value) continue;
            // Sileo's APT_CONFIG/TMPDIR name paths inside the *guest's*
            // container, which do not exist in this process. Let the bridge
            // inject the worker's own APT_CONFIG, and use the worker's TMPDIR.
            if (!strncmp(value, "APT_CONFIG=", 11)) continue;
            if (!strncmp(value, "TMPDIR=", 7)) continue;
            if (!strncmp(value, "CFFIXED_USER_HOME=", 18)) continue;
            envp[envc++] = strdup(value);
        }
        const char *tmpDir = getenv("TMPDIR");
        if (tmpDir && tmpDir[0]) {
            char temporary[PATH_MAX];
            snprintf(temporary, sizeof(temporary), "TMPDIR=%s", tmpDir);
            envp[envc++] = strdup(temporary);
        }
    }
    if (!envp) {
        envp = calloc(3, sizeof(char *));
        if (!envp) {
            for (size_t i = 0; i < argc; i++) free(argv[i]);
            free(argv);
            for (int i = 0; i < nApplied; i++) close(applied[i]);
            return -1;
        }
        envp[0] = strdup("PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/usr/bin:/bin");
        envp[1] = strdup("HOME=/var/jb/var/mobile");
        envc = 2;
    }
    if (cwd) chdir(cwd);
    int status = -1;
    if (jitWorker) {
        NSString *name = [NSString stringWithUTF8String:argv[0] ?: ""].lastPathComponent;
        if ([name isEqualToString:@"apt"] || [name isEqualToString:@"apt-get"]) {
            NSString *root = [bindfsRoot stringByAppendingPathComponent:@"var/jb"];
            NSString *program = [root stringByAppendingPathComponent:
                [@"usr/bin" stringByAppendingPathComponent:name]];
            // This worker is one-shot, so the supplied environment can be
            // installed without affecting another request. Do not let the
            // caller override JIT controls or the dynamic loader configuration.
            for (size_t i = 0; i < envc; i++) {
                const char *equal = envp[i] ? strchr(envp[i], '=') : NULL;
                if (!equal || equal == envp[i]) continue;
                size_t length = (size_t)(equal - envp[i]);
                if (length >= 256) continue;
                char key[256];
                memcpy(key, envp[i], length);
                key[length] = 0;
                if (!strncmp(key, "KAGURA_", 7) || !strncmp(key, "SBHOST_", 7) ||
                    !strncmp(key, "DYLD_", 5)) continue;
                setenv(key, equal + 1, 1);
            }
            setenv("KAGURA_GUEST_ROOT", root.fileSystemRepresentation, 1);
            setenv("KAGURA_GUEST_FORK", "inprocess", 1);
            setenv("KAGURA_JIT_APT_KEY_SHIM", "1", 1);
            int waitStatus = 0;
            if (KGDarwinJITRunCommandWithFDs(program.fileSystemRepresentation, (int)argc, argv,
                                             applied, (size_t)nApplied, &waitStatus) == 0) {
                if (WIFEXITED(waitStatus)) status = WEXITSTATUS(waitStatus);
                else if (WIFSIGNALED(waitStatus)) status = 128 + WTERMSIG(waitStatus);
            }
        }
    } else {
        status = KGExecBridgeRunCaptured(argv[0], argv, envp, 1, 2);
    }
    // Close the descriptors we borrowed from Sileo: the reader must see EOF
    // when the command finishes (this is also what ends the queued UI state).
    for (int i = 0; i < nApplied; i++) {
        if (applied[i] >= 0) close(applied[i]);
    }
    KGAppexPkgLog(@"worker run %s status=%d", argv[0], status);
    for (size_t i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    for (size_t i = 0; i < envc; i++) free(envp[i]);
    free(envp);
    return status;
}

// Persistent worker used by the Sileo guest for apt/dpkg. It owns its own fd
// table, so the status/progress descriptors Sileo passes reach apt without the
// guard/EOF problems of the in-process bridge.
static uint32_t KGRuntimeCSStatus(void);
static void KGRunPackageWorker(NSDictionary *appInfo, NSString *bindfsRoot) {
    setenv("KAGURA_REMOTE_PKG", "1", 1);
    BOOL jitWorker = [appInfo[@"jitWorker"] boolValue];
    if (jitWorker) {
        BOOL ready = NO;
        for (int attempt = 0; attempt < 300; attempt++) {
            if ((KGRuntimeCSStatus() >> 28) & 1) { ready = YES; break; }
            usleep(100000);
        }
        if (!ready) {
            KGAppexPkgLog(@"worker JIT attach timed out");
            return;
        }
    }
    mach_port_t service = MACH_PORT_NULL;
    NSString *jitService = appInfo[@"jitService"];
    if (jitWorker && (![jitService isKindOfClass:NSString.class] ||
                      ![jitService hasPrefix:@"group.jp.amania.kagura.jit."])) return;
    kern_return_t checkIn = bootstrap_check_in(bootstrap_port,
        jitWorker ? jitService.UTF8String : "group.jp.amania.kagura.pkg", &service);
    KGAppexPkgLog(@"worker check-in=%d port=%u root=%@", checkIn, service, bindfsRoot);
    if (checkIn != KERN_SUCCESS) return;
    if (jitWorker) {
        NSString *ready = KGJITWorkerReadyPath();
        NSString *directory = ready.stringByDeletingLastPathComponent;
        int made = directory ? (int)syscall(SYS_mkdir, directory.fileSystemRepresentation, 0700) : -1;
        if (!ready || (made != 0 && errno != EEXIST) ||
            !KGJITWorkerWriteCoordination(ready, jitService)) {
            KGAppexPkgLog(@"worker could not publish JIT readiness");
            return;
        }
    }
    for (;;) {
        xpc_object_t request = NULL;
        int receiveError = KGPipeReceive(service, &request, 0);
        if (receiveError || !request) {
            KGAppexPkgLog(@"worker receive ended error=%d", receiveError);
            break;
        }
        int status = KGWorkerRunRequest(request, bindfsRoot, jitWorker);
        xpc_object_t reply = xpc_dictionary_create_reply(request);
        xpc_dictionary_set_int64(reply, "status", status);
        int replyError = KGPipeRoutineReply(reply);
        if (replyError) KGAppexPkgLog(@"worker reply failed error=%d", replyError);
        // The extension host can stay alive after its request handler returns.
        // Exit the one-shot process after replying so the host can replace it.
        if (jitWorker) {
            if (!replyError) {
                NSString *directory = [KGPackageGroupURL().path stringByAppendingPathComponent:@"JITStatus"];
                BOOL recorded = KGJITWorkerWriteCoordination(
                    [directory stringByAppendingPathComponent:@"sileo-worker.completed"],
                    [NSString stringWithFormat:@"%d", getpid()]);
                KGAppexPkgLog(@"worker completion pid=%d recorded=%d path=%@", getpid(), recorded, directory);
            }
            _exit(replyError ? 1 : 0);
        }
    }
}

static int KGRunPackageCommand(NSDictionary *appInfo, NSString *resolvedBindfsRoot, NSString *resolvedDocumentsRoot) {    (void)resolvedDocumentsRoot;
    if ([appInfo[@"packageIOTrace"] boolValue]) {
        setenv("KAGURA_EBLOG_IO", "1", 1);
        setenv("KAGURA_CRASH_TRACE", "1", 1);
    }
    NSString *statusPath = appInfo[@"packageStatusPath"];
    NSString *bindfsRoot = appInfo[@"bindfsRoot"] ?: resolvedBindfsRoot;
    KGAppexPkgLog(@"branch root=%@ status=%@", bindfsRoot, statusPath);
    NSString *outputPath = appInfo[@"packageOutputPath"];
    int statusFD = statusPath.length ? open(statusPath.fileSystemRepresentation,
        O_CREAT | O_TRUNC | O_WRONLY, 0644) : -1;
    int outputFD = outputPath.length ? open(outputPath.fileSystemRepresentation,
        O_CREAT | O_TRUNC | O_RDWR, 0644) : -1;
    KGWritePackageFD(statusFD, @"RUNNING");
    if (statusFD < 0) KGWritePackageStatus(statusPath, @"RUNNING");
    if (!bindfsRoot.length || ![bindfsRoot isKindOfClass:NSString.class]) {
        KGGuestLogf("pkg: no bindfs root");
        KGWritePackageStatus(statusPath, @"-2");
        return 2;
    }
    setenv("KAGURA_BINDFS_ROOT", bindfsRoot.fileSystemRepresentation, 1);
    NSString *cwd = appInfo[@"packageCwd"];
    if ([cwd isKindOfClass:NSString.class] && cwd.length)
        chdir(cwd.fileSystemRepresentation);
    KGAppexBindfsSetHostHome(@(getenv("HOME") ?: "/tmp"));
    KGAppexBindfsStart(bindfsRoot, @(getenv("HOME") ?: "/tmp"),
                       appInfo[@"packageContainer"] ?: @"SileoData");
    KGWritePackageFD(statusFD, @"BINDFS");
    {
        // The worker must stage/sign the apt payload with the same identity as
        // this extension, or dlopen rejects it with a Team ID mismatch.
        NSData *p12 = appInfo[@"signingP12"];
        NSString *pass = appInfo[@"signingPass"];
        if ([p12 isKindOfClass:NSData.class]) {
            KGSetGuestSigningCredentials(p12, [pass isKindOfClass:NSString.class] ? pass : @"");
            KGAppexPkgLog(@"worker signing credentials applied bytes=%lu", (unsigned long)p12.length);
        }
    }
    KGAPTPayloadInstall();
    KGWritePackageFD(statusFD, @"APT");
    if ([appInfo[@"spawnWorker"] boolValue]) {
        KGRunPackageWorker(appInfo, bindfsRoot);
        if ([appInfo[@"jitWorker"] boolValue]) _exit(1);
        if (statusFD >= 0) close(statusFD);
        if (outputFD >= 0) close(outputFD);
        return 0;
    }
    if ([appInfo[@"spawnFDProbe"] boolValue]) {
        KGRunSpawnFDProbe(bindfsRoot);
        KGWritePackageFD(statusFD, @"0");
        if (statusFD >= 0) close(statusFD);
        if (outputFD >= 0) close(outputFD);
        return 0;
    }
    NSArray<NSString *> *command = appInfo[@"packageCommand"];
    if ([command isKindOfClass:NSArray.class] && command.count &&
        [command.firstObject isEqualToString:@"__apt_method_probe__"]) {
        KGRunAptMethodProbe(bindfsRoot);
        KGWritePackageFD(statusFD, @"0");
        if (statusFD >= 0) close(statusFD);
        if (outputFD >= 0) close(outputFD);
        return 0;
    }
    if ([command isKindOfClass:NSArray.class] && command.count &&
        [command.firstObject isEqualToString:@"__apt_prefetch_probe__"]) {
        KGRunAptPrefetchProbe();
        KGWritePackageFD(statusFD, @"0");
        if (statusFD >= 0) close(statusFD);
        if (outputFD >= 0) close(outputFD);
        return 0;
    }
    if ([command isKindOfClass:NSArray.class] && command.count &&
        [command.firstObject isEqualToString:@"__apt_method_forkprobe__"]) {
        KGRunAptMethodForkProbe(bindfsRoot);
        KGWritePackageFD(statusFD, @"0");
        if (statusFD >= 0) close(statusFD);
        if (outputFD >= 0) close(outputFD);
        return 0;
    }
    if (![command isKindOfClass:NSArray.class] || !command.count) {
        KGGuestLogf("pkg: empty command");
        KGWritePackageStatus(statusPath, @"-3");
        return 2;
    }
    NSUInteger count = command.count;
    char **argv = calloc(count + 1, sizeof(char *));
    if (!argv) return 2;
    for (NSUInteger i = 0; i < count; i++)
        argv[i] = strdup([command[i] isKindOfClass:NSString.class] ? command[i].UTF8String : "");
    char *envp[] = {
        (char *)"PATH=/var/jb/usr/bin:/var/jb/usr/sbin:/var/jb/bin:/usr/bin:/bin",
        (char *)"HOME=/var/jb/var/mobile",
        NULL
    };
    int fd = outputFD;
    KGGuestLogf("pkg: run %s", command.firstObject.UTF8String ?: "-");
    KGAppexPkgLog(@"run argv0=%@ fdexists=%d fd=%d dpkg_exists=%d", command.firstObject,
                  outputPath.length > 0, fd,
                  access("/var/jb/usr/bin/dpkg", F_OK) == 0);
    errno = 0;
    int status = KGExecBridgeRunCaptured(argv[0], argv, envp, fd, fd);
    int runErrno = errno;
    NSString *tools = [NSBundle.mainBundle.bundlePath
        stringByAppendingPathComponent:@"Frameworks/KGTools.framework/KGTools"];
    KGAppexPkgLog(@"run status=%d errno=%d tools_exists=%d tools=%@",
                  status, runErrno, access(tools.fileSystemRepresentation, F_OK) == 0, tools);
    {
        // The isolated guest path dlopens Frameworks/KGToolsEpochN.dylib. Report
        // why it failed instead of leaving only ENOEXEC: a wrong team, a stale
        // CodeResources seal and a missing file all look identical there.
        if (status < 0) {
            NSString *frameworks = [[tools stringByDeletingLastPathComponent] stringByDeletingLastPathComponent];
            for (int i = 1; i <= 3; i++) {
                NSString *epoch = [frameworks stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"KGToolsEpoch%d.dylib", i]];
                void *handle = dlopen(epoch.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
                KGAppexPkgLog(@"epoch%d exists=%d dlopen=%s err=%s", i,
                              access(epoch.fileSystemRepresentation, F_OK) == 0,
                              handle ? "ok" : "fail", handle ? "-" : (dlerror() ?: "-"));
                if (handle) dlclose(handle);
            }
        }
    }
    if (fd >= 0) {
        off_t end = lseek(fd, 0, SEEK_END);
        NSMutableData *captured = [NSMutableData data];
        if (end > 0) {
            lseek(fd, 0, SEEK_SET);
            uint8_t buffer[4096];
            off_t remaining = MIN(end, (off_t)8192);
            while (remaining > 0) {
                ssize_t got = read(fd, buffer, (size_t)MIN(remaining, (off_t)sizeof(buffer)));
                if (got <= 0) break;
                [captured appendBytes:buffer length:(NSUInteger)got];
                remaining -= got;
            }
        }
        NSString *text = [[NSString alloc] initWithData:captured encoding:NSUTF8StringEncoding] ?: @"";
        if (text.length > 2000) text = [[text substringToIndex:2000] stringByAppendingString:@"…"];
        KGAppexPkgLog(@"output status=%d bytes=%lu %@", status,
                      (unsigned long)captured.length, text);
        close(fd);
    }
    for (NSUInteger i = 0; i < count; i++) free(argv[i]);
    free(argv);
    KGWritePackageFD(statusFD, [NSString stringWithFormat:@"%d", status]);
    if (statusFD < 0) KGWritePackageStatus(statusPath, [NSString stringWithFormat:@"%d", status]);
    if (statusFD >= 0) close(statusFD);
    KGGuestLogf("pkg: status=%d", status);
    return 0;
}

// Run the Darwin user-mode runtime inside this helper process. The host
// enables JIT for this PID (a process cannot debug itself), so fork/exec here
// copies a process with only a few threads instead of KAGURA's UI threads.
static NSString *KGRuntimeStatusDirectory(void) {
    NSURL *group = KGPackageGroupURL();
    if (!group) return nil;
    NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
    [NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:YES attributes:nil error:nil];
    return directory;
}

// The appex container is readable from a Mac with devicectl, while the App
// Group container is not; mirror diagnostics there for device debugging.
static NSString *KGRuntimeTmpDirectory(void) {
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-runtime"];
    [NSFileManager.defaultManager createDirectoryAtPath:path
        withIntermediateDirectories:YES attributes:nil error:nil];
    return path;
}

static void KGRuntimeWriteStatus(NSString *directory, NSString *text) {
    if (!directory) return;
    [text writeToFile:[directory stringByAppendingPathComponent:@"runtime.status"]
           atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [text writeToFile:[KGRuntimeTmpDirectory() stringByAppendingPathComponent:@"runtime.status"]
           atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static uint32_t KGRuntimeCSStatus(void) {
    uint32_t status = 0;
    syscall(169 /* csops */, getpid(), 0 /* CS_OPS_STATUS */, &status, sizeof(status));
    return status;
}

extern volatile uint64_t KGDarwinJITSvcCount;
extern volatile uint64_t KGDarwinJITInHostCall;
extern volatile uint64_t KGDarwinJITHostCallPc;
extern char KGDarwinJITHostCallName[];

static volatile int gRuntimeHeartbeatStop = 1;

static void *KGRuntimeHeartbeat(void *context) {
    (void)context;
    NSString *path = [KGRuntimeTmpDirectory()
        stringByAppendingPathComponent:@"heartbeat.txt"];
    for (int tick = 0; !gRuntimeHeartbeatStop; tick++) {
        NSString *line = [NSString stringWithFormat:@"tick=%d svc=%llu inhost=%llu pc=%llx call=%s\n",
                          tick, (unsigned long long)KGDarwinJITSvcCount,
                          (unsigned long long)KGDarwinJITInHostCall,
                          (unsigned long long)KGDarwinJITHostCallPc,
                          KGDarwinJITHostCallName];
        FILE *file = fopen(path.fileSystemRepresentation, "a");
        if (file) {
            fputs(line.UTF8String, file);
            fclose(file);
        }
        usleep(250000);
    }
    return NULL;
}

static int KGRuntimeHelperMain(NSDictionary *appInfo) {
    (void)appInfo;
    NSString *directory = KGRuntimeStatusDirectory();
    if (!directory) return 1;
    [NSFileManager.defaultManager removeItemAtPath:
        [directory stringByAppendingPathComponent:@"runtime.status"] error:nil];
    [NSFileManager.defaultManager removeItemAtPath:
        [directory stringByAppendingPathComponent:@"kagura-darwin-jit.txt"] error:nil];
    [[NSString stringWithFormat:@"%d", getpid()] writeToFile:
        [directory stringByAppendingPathComponent:@"runtime.pid"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [@"waiting" writeToFile:[directory stringByAppendingPathComponent:@"runtime.waiting"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];

    NSString *goPath = [directory stringByAppendingPathComponent:@"runtime.go"];
    BOOL go = NO;
    for (int attempt = 0; attempt < 3000; attempt++) {
        if ([NSFileManager.defaultManager fileExistsAtPath:goPath]) { go = YES; break; }
        usleep(200000);
    }
    if (!go) {
        KGRuntimeWriteStatus(directory, @"timeout: host never wrote runtime.go");
        return 1;
    }
    [@"seen" writeToFile:[directory stringByAppendingPathComponent:@"runtime.go-seen"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];

    uint32_t status = 0;
    BOOL debugged = NO;
    for (int attempt = 0; attempt < 1200; attempt++) {
        status = KGRuntimeCSStatus();
        if ((status >> 28) & 1) { debugged = YES; break; }
        usleep(200000);
    }
    if (!debugged) {
        KGRuntimeWriteStatus(directory,
            [NSString stringWithFormat:@"timeout: not CS_DEBUGGED cs=%08x", status]);
        return 1;
    }
    [@"debugged" writeToFile:[directory stringByAppendingPathComponent:@"runtime.debugged"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];

    NSURL *group = KGPackageGroupURL();
    NSString *root = [group.path stringByAppendingPathComponent:@"var/jb"];
    NSString *report = [directory stringByAppendingPathComponent:@"kagura-darwin-jit.txt"];
    setenv("KAGURA_GUEST_ROOT", root.fileSystemRepresentation, 1);
    setenv("KAGURA_JIT_REPORT", report.fileSystemRepresentation, 1);
    NSString *reportMirror = [KGRuntimeTmpDirectory()
        stringByAppendingPathComponent:@"kagura-darwin-jit.txt"];
    [NSFileManager.defaultManager removeItemAtPath:reportMirror error:nil];
    setenv("KAGURA_JIT_REPORT2", reportMirror.fileSystemRepresentation, 1);
    // iOS denies fork(); the runtime emulates it inside this process.
    setenv("KAGURA_GUEST_FORK", "inprocess", 1);
    NSString *arguments = [NSString stringWithContentsOfFile:
        [directory stringByAppendingPathComponent:@"runtime.args"]
        encoding:NSUTF8StringEncoding error:nil];
    arguments = [arguments stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (arguments.length) setenv("KAGURA_JIT_ARGS", arguments.UTF8String, 1);
    NSString *macho = [NSString stringWithContentsOfFile:
        [directory stringByAppendingPathComponent:@"runtime.macho"]
        encoding:NSUTF8StringEncoding error:nil];
    macho = [macho stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (macho.length) setenv("KAGURA_JIT_MACHO", macho.UTF8String, 1);

    KGAppexPkgLog(@"jit-runtime: starting root=%@ cs=%08x", root, status);
    setenv("KAGURA_JIT_TRACE_IMPORTS", "4000", 1);
    // Optional device diagnostics: KAGURA_JIT_TRACE_PROG=dpkg traces that
    // program's calls and its stdio into the report.
    NSString *traceProgram = appInfo[@"jitTraceProgram"];
    if ([traceProgram isKindOfClass:NSString.class] && traceProgram.length) {
        setenv("KAGURA_TRACE_PROG", traceProgram.UTF8String, 1);
        setenv("KAGURA_PROC_TRACE", "1", 1);
    }
    // Capture the guest's stdio for device runs: the probe's own report uses a
    // separate descriptor, so redirecting stdout/stderr is safe.
    NSString *guestLog = [KGRuntimeTmpDirectory()
        stringByAppendingPathComponent:@"runtime.stdout"];
    [NSFileManager.defaultManager removeItemAtPath:guestLog error:nil];
    freopen(guestLog.fileSystemRepresentation, "a+", stdout);
    freopen(guestLog.fileSystemRepresentation, "a+", stderr);
    // apt and its methods look programs up through PATH; the loader has its own
    // built-in path for exec(), this one covers the host-side lookups.
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1);
    gRuntimeHeartbeatStop = 0;
    pthread_t heartbeat;
    if (pthread_create(&heartbeat, NULL, KGRuntimeHeartbeat, NULL) == 0)
        pthread_detach(heartbeat);
    int result = KGDarwinJITProbeRun();
    gRuntimeHeartbeatStop = 1;
    // Record what the unpack produced: the App Group container is not
    // readable from a Mac, but the appex's own tmp is.
    NSMutableString *produced = [NSMutableString string];
    NSString *instdir = [root stringByAppendingPathComponent:@"var/tmp/kgtest-root"];
    NSDirectoryEnumerator *walker = [NSFileManager.defaultManager
        enumeratorAtPath:instdir];
    NSUInteger seen = 0;
    for (NSString *entry in walker) {
        if (seen++ >= 40) break;
        [produced appendFormat:@"%@\n", entry];
    }
    NSString *statusText = [NSString stringWithContentsOfFile:
        [root stringByAppendingPathComponent:@"var/lib/dpkg/status"]
        encoding:NSUTF8StringEncoding error:nil];
    NSRange range = [statusText rangeOfString:@"Package: kg-test"];
    if (range.location == NSNotFound)
        range = [statusText rangeOfString:@"Package: eg.anubistweaks.neatmenu"];
    if (range.location != NSNotFound) {
        NSRange lineEnd = [statusText rangeOfString:@"\n"
            options:0 range:NSMakeRange(range.location, statusText.length - range.location)];
        if (lineEnd.location != NSNotFound) {
            NSRange block = NSMakeRange(range.location,
                MIN((NSUInteger)200, statusText.length - range.location));
            [produced appendFormat:@"--- status ---\n%@\n",
                [statusText substringWithRange:block]];
        }
    }
    NSString *postinst = [root stringByAppendingPathComponent:@"var/tmp/postinst-ran.txt"];
    NSString *postinstText = [NSString stringWithContentsOfFile:postinst
        encoding:NSUTF8StringEncoding error:nil];
    if (postinstText.length) [produced appendFormat:@"--- postinst ---\n%@\n", postinstText];
    if (!produced.length) [produced appendString:@"(no files)\n"];
    [produced writeToFile:[KGRuntimeTmpDirectory() stringByAppendingPathComponent:@"runtime.files"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [produced writeToFile:[directory stringByAppendingPathComponent:@"runtime.files"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    KGRuntimeWriteStatus(directory,
        [NSString stringWithFormat:@"result=%d cs=%08x", result, status]);
    KGAppexPkgLog(@"jit-runtime: result=%d", result);
    return 0;
}

static int KGJITHelperMain(NSDictionary *appInfo) {
    NSString *operation = appInfo[@"jitOperation"];
    NSData *pairing = appInfo[@"pairingData"];
    NSString *script = appInfo[@"jitScript"];
    NSNumber *targetPID = appInfo[@"jitTargetPID"];
    NSNumber *rsdPort = appInfo[@"rsdPort"];
    KGAppexPkgLog(@"jit-helper op=%@ pid=%@ pairing=%lu script=%lu", operation, targetPID,
                  (unsigned long)pairing.length, (unsigned long)script.length);
    if ([operation isEqualToString:@"runtime"]) return KGRuntimeHelperMain(appInfo);
    __block NSString *status = nil;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if ([operation isEqualToString:@"prepare"]) {
            status = [KAGURAJITHelper prepareWithPairingData:pairing rsdPort:rsdPort.intValue];
        } else {
            status = [KAGURAJITHelper enableWithTargetPID:targetPID.intValue
                pairingData:pairing scriptBase64:script rsdPort:rsdPort.intValue];
        }
        dispatch_semaphore_signal(semaphore);
    });
    dispatch_semaphore_wait(semaphore, DISPATCH_TIME_FOREVER);
    KGAppexPkgLog(@"jit-helper status=%@", status);
    NSURL *group = [NSFileManager.defaultManager
        containerURLForSecurityApplicationGroupIdentifier:@"group.jp.amania.kagura"];
    if (group) {
        NSString *directory = [group.path stringByAppendingPathComponent:@"JITStatus"];
        [NSFileManager.defaultManager createDirectoryAtPath:directory
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *path = [directory stringByAppendingPathComponent:@"status.txt"];
        [status writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    return 0;
}

// AltList normally enumerates device-wide LaunchServices records. Tweak
// Settings should instead offer precisely the host's managed home catalog.
@interface KGAltListApplication : NSObject
@property(nonatomic, copy) NSString *identifier;
@property(nonatomic, copy) NSString *name;
@property(nonatomic, copy) NSString *path;
@end
@implementation KGAltListApplication
- (NSString *)atl_bundleIdentifier { return self.identifier; }
- (NSString *)atl_fastDisplayName { return self.name; }
- (NSString *)atl_nameToDisplay { return self.name; }
- (BOOL)atl_isHidden { return NO; }
- (BOOL)atl_isSystemApplication { return NO; }
- (BOOL)atl_isUserApplication { return YES; }
- (NSString *)bundleIdentifier { return self.identifier; }
- (NSString *)applicationIdentifier { return self.identifier; }
- (NSString *)localizedName { return self.name; }
- (NSString *)applicationType { return @"User"; }
- (NSURL *)bundleURL { return [NSURL fileURLWithPath:self.path isDirectory:YES]; }
@end

static NSString *g_kgAltListCatalogPath;
static void (*g_kgAltListOriginalEnumerate)(id, SEL, NSUInteger, void (^)(id));
static id (*g_kgAltListOriginalAll)(id, SEL);
static UIImage *(*g_kgAltListOriginalIcon)(id, SEL, NSString *, int, CGFloat);
static BOOL KGAltListCaller(void *address) {
    Dl_info info = {0};
    return dladdr(address, &info) && info.dli_fname && strstr(info.dli_fname, "AltList");
}
static NSArray *KGAltListHomeApplications(void) {
    NSArray *records = [NSArray arrayWithContentsOfFile:g_kgAltListCatalogPath];
    if (![records isKindOfClass:NSArray.class]) {
        KGGuestLogf("altlist: home catalog unavailable");
        return @[];
    }
    NSMutableArray *result = [NSMutableArray array];
    for (id record in records) {
        if (![record isKindOfClass:NSDictionary.class] ||
            ![record[@"id"] isKindOfClass:NSString.class] || ![record[@"id"] length] ||
            ![record[@"name"] isKindOfClass:NSString.class] || ![record[@"name"] length] ||
            ![record[@"path"] isKindOfClass:NSString.class] || ![record[@"path"] length]) continue;
        KGAltListApplication *app = [KGAltListApplication new];
        app.identifier = record[@"id"];
        app.name = record[@"name"];
        app.path = record[@"path"];
        [result addObject:app];
    }
    KGGuestLogf("altlist: KAGURA home applications=%lu", (unsigned long)result.count);
    return result;
}
static void KGAltListEnumerate(id self, SEL selector, NSUInteger type, void (^block)(id)) {
    if (!KGAltListCaller(__builtin_return_address(0))) {
        g_kgAltListOriginalEnumerate(self, selector, type, block);
        return;
    }
    // AltList requests types 0 and 1 separately. Return managed apps once.
    if (type == 0 && block) for (id app in KGAltListHomeApplications()) block(app);
}
static id KGAltListAll(id self, SEL selector) {
    return KGAltListCaller(__builtin_return_address(0)) ? KGAltListHomeApplications() :
        g_kgAltListOriginalAll(self, selector);
}
static UIImage *KGAltListIcon(id self, SEL selector, NSString *identifier, int format, CGFloat scale) {
    if (KGAltListCaller(__builtin_return_address(0)) && [identifier isKindOfClass:NSString.class]) {
        NSArray *records = [NSArray arrayWithContentsOfFile:g_kgAltListCatalogPath];
        for (id record in records) {
            if (![record isKindOfClass:NSDictionary.class] || ![record[@"id"] isEqual:identifier]) continue;
            NSData *data = [record[@"iconPNG"] isKindOfClass:NSData.class] ? record[@"iconPNG"] : nil;
            UIImage *image = data.length ? [UIImage imageWithData:data scale:scale > 0 ? scale : 1] : nil;
            if (image) {
                KGGuestLogf("altlist: served managed icon %s", identifier.UTF8String);
                return image;
            }
            break;
        }
    }
    return g_kgAltListOriginalIcon ? g_kgAltListOriginalIcon(self, selector, identifier, format, scale) : nil;
}
static void KGInstallAltListHomeCatalog(NSString *documents) {
    if (!documents.length) return;
    g_kgAltListCatalogPath = [documents stringByAppendingPathComponent:@"Library/KAGURA/HomeCatalog/applications.plist"];
    Class cls = NSClassFromString(@"LSApplicationWorkspace");
    SEL enumerate = sel_registerName("enumerateApplicationsOfType:block:");
    Method method = class_getInstanceMethod(cls, enumerate);
    NSMethodSignature *sig = method ? [cls instanceMethodSignatureForSelector:enumerate] : nil;
    if (sig && sig.numberOfArguments == 4 && sig.methodReturnType[0] == 'v' &&
        [sig getArgumentTypeAtIndex:2][0] == 'Q' && [sig getArgumentTypeAtIndex:3][0] == '@') {
        IMP original = method_getImplementation(method);
        if (!class_addMethod(cls, enumerate, (IMP)KGAltListEnumerate, method_getTypeEncoding(method)))
            original = method_setImplementation(method, (IMP)KGAltListEnumerate);
        g_kgAltListOriginalEnumerate = (void *)original;
    }
    SEL all = sel_registerName("allInstalledApplications");
    method = class_getInstanceMethod(cls, all);
    sig = method ? [cls instanceMethodSignatureForSelector:all] : nil;
    if (sig && sig.numberOfArguments == 2 && sig.methodReturnType[0] == '@') {
        IMP original = method_getImplementation(method);
        if (!class_addMethod(cls, all, (IMP)KGAltListAll, method_getTypeEncoding(method)))
            original = method_setImplementation(method, (IMP)KGAltListAll);
        g_kgAltListOriginalAll = (void *)original;
    }
    SEL icon = sel_registerName("_applicationIconImageForBundleIdentifier:format:scale:");
    Class imageMeta = object_getClass(UIImage.class);
    method = class_getClassMethod(UIImage.class, icon);
    sig = method ? [UIImage methodSignatureForSelector:icon] : nil;
    if (sig && sig.numberOfArguments == 5 && sig.methodReturnType[0] == '@' &&
        [sig getArgumentTypeAtIndex:2][0] == '@' && [sig getArgumentTypeAtIndex:3][0] == 'i' &&
        [sig getArgumentTypeAtIndex:4][0] == 'd') {
        IMP original = method_getImplementation(method);
        if (!class_addMethod(imageMeta, icon, (IMP)KGAltListIcon, method_getTypeEncoding(method)))
            original = method_setImplementation(method, (IMP)KGAltListIcon);
        g_kgAltListOriginalIcon = (void *)original;
    }
    KGGuestLogf("altlist: KAGURA catalog bridge enumerate=%d fallback=%d icon=%d",
                g_kgAltListOriginalEnumerate != NULL, g_kgAltListOriginalAll != NULL, g_kgAltListOriginalIcon != NULL);
}

int LiveProcessMain(int argc, char *argv[]) {
    static int entries;
    int entry = ++entries;
    KGGuestLogf("liveprocess: enter #%d argc=%d", entry, argc);
    KGRedirectStderrToOSLog();
    KGInstallWindowProbe();
    // Let NSExtensionContext initialize, once it's done it will call CFRunLoopStop
    CFRunLoopRun();
    // Ensure app info is delivered
    NSDictionary *appInfo = LiveProcessHandler.retrievedAppInfo;
    KGGuestLogf("liveprocess: enter #%d appInfo=%s", entry, appInfo ? "present" : "nil");
    if (!appInfo) {
        KGGuestLogf("liveprocess: no app info delivered (entry #%d)", entry);
        KGAppexPkgLog(@"main no-appinfo entry=%d", entry);
        return 1;
    }
    if ([appInfo[@"jitHelper"] boolValue]) return KGJITHelperMain(appInfo);
    KGAppexPkgLog(@"main entry=%d keys=%lu package=%d", entry, (unsigned long)appInfo.count,
                  [appInfo[@"packageCommand"] isKindOfClass:NSArray.class]);

    NSString *customPayloadDylib = appInfo[@"customPayloadDylib"];
    if (customPayloadDylib) {
        void *handle = dlopen(customPayloadDylib.fileSystemRepresentation, RTLD_LAZY);
        NSString *customPayloadEntry = appInfo[@"customPayloadEntry"];
        if (handle && customPayloadEntry) {
            int (*payloadEntry)(int, char **, char **, char **) = dlsym(handle, customPayloadEntry.UTF8String);
            if (payloadEntry) {
                return payloadEntry(argc, argv, _envp, _apple);
            }
        }
    }

    KGGuestLogf("liveprocess: appInfo: %s", KGLogStr(KGAppInfoLogSummary(appInfo)));
    {
        // The host asks the guest process to drop its keyboard when it leaves the
        // screen; the host's own resign cannot reach a remote scene's responder.
        int keyboardToken = 0;
        notify_register_dispatch("jp.amania.kagura.guest.dismissKeyboard", &keyboardToken,
            dispatch_get_main_queue(), ^(int token) {
                (void)token;
                UIApplication *app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
                [app sendAction:@selector(resignFirstResponder) to:nil from:nil forEvent:nil];
                for (UIWindow *window in [app performSelector:@selector(windows)]) [window endEditing:YES];
                KGGuestLogf("keyboard: dismissed on host request");
            });
    }
    {
        void (*setSigning)(NSData *, NSString *) = (void (*)(NSData *, NSString *))KGSetGuestSigningCredentials;
        setSigning(appInfo[@"signingP12"], appInfo[@"signingPass"]);
    }
    NSString *stageReadyNotification = appInfo[@"stageReadyNotification"];
    if ([stageReadyNotification isKindOfClass:NSString.class] && stageReadyNotification.length)
        gStageReadyNotification = [stageReadyNotification copy];
    // The host and this extension have different sandboxes. Resolve the host's
    // security-scoped bookmarks before touching LC_HOME_PATH/Documents.
    static NSMutableArray<NSURL *> *accessedURLs;
    accessedURLs = [NSMutableArray array];
    NSString *resolvedBindfsRoot = nil;
    NSString *resolvedDocumentsRoot = nil;
    for (NSData *bookmark in appInfo[@"bookmarks"]) {
        if (![bookmark isKindOfClass:NSData.class]) continue;
        BOOL stale = NO;
        NSError *bookmarkError = nil;
        NSURL *url = [NSURL URLByResolvingBookmarkData:bookmark
                                              options:0
                                        relativeToURL:nil
                                  bookmarkDataIsStale:&stale
                                                error:&bookmarkError];
        if (!url) {
            KGGuestLogf("bookmark: resolve failed %s", KGLogStr(bookmarkError.localizedDescription));
            continue;
        }
        BOOL accessed = [url startAccessingSecurityScopedResource];
        KGGuestLogf("bookmark: path=%s last=%s accessed=%d stale=%d",
                    url.path.UTF8String, url.lastPathComponent.UTF8String, accessed, stale);
        KGAppexPkgLog(@"bookmark %@ -> %@", url.lastPathComponent, url.path);
        if ([url.lastPathComponent isEqualToString:@"bindfs"]) resolvedBindfsRoot = url.path;
        if ([url.lastPathComponent isEqualToString:@"Documents"]) resolvedDocumentsRoot = url.path;
        if (accessed) [accessedURLs addObject:url];
    }
    if (([appInfo[@"packageCommand"] isKindOfClass:NSArray.class] &&
         [appInfo[@"packageCommand"] count]) || [appInfo[@"spawnWorker"] boolValue]) {
        return KGRunPackageCommand(appInfo, resolvedBindfsRoot, resolvedDocumentsRoot);
    }
    [KGGuestSigning configureLaunchReport:appInfo];
    [KGGuestSigning reportLaunchStage:@"requestReceived" code:0];
    // Install URL interception before the guest's main runs. The host Documents
    // bookmark is active at this point, so requests and deliveries can use it.
    KGURLBridgeInstall(appInfo);
    NSString *urlSelftest = appInfo[@"urlSelftest"];
    if (![urlSelftest isKindOfClass:NSString.class]) {
        const char *envUrl = KGRGetenv("KAGURA_GUEST_URL_SELFTEST");
        if (envUrl && envUrl[0]) urlSelftest = @(envUrl);
    }
    if (urlSelftest.length) {
        NSString *at = appInfo[@"urlSelftestAt"];
        if (![at isKindOfClass:NSString.class]) {
            const char *envAt = KGRGetenv("KAGURA_GUEST_URL_SELFTEST_AT");
            if (envAt && envAt[0]) at = @(envAt);
        }
        double delay = at.length ? at.doubleValue : 8.0;
        // Integration test: exercise the intercepted UIApplication path exactly as
        // a link tap in the guest app would.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            NSURL *url = [NSURL URLWithString:urlSelftest];
            KGGuestLogf("url: selftest opening %s", KGURLLogSummary(url));
            id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
            ((void(*)(id, SEL, id, id, id))objc_msgSend)(app, @selector(openURL:options:completionHandler:),
                url, @{}, ^(BOOL ok) { KGGuestLogf("url: selftest result=%d", ok); });
        });
    }
    // Keep our own home so the guest runs entirely inside this extension's container.
    setenv("LP_HOME_PATH", getenv("HOME") ?: "/tmp", 1);
    const char *overrideHomePath = [appInfo[@"lcHomePath"] fileSystemRepresentation];
    setenv("LC_HOME_PATH", overrideHomePath ?: (getenv("HOME") ?: "/tmp"), 1);
    // iOS 26+ cannot use the dyld lib-validation bypass; the guest runs without a JIT certificate.
    setenv("KAGURA_SKIP_CERT_CHECK", "1", 1);
    if ([appInfo[@"guestDiagnostics"] boolValue]) setenv("KAGURA_GUEST_DIAG", "1", 1);
    if ([appInfo[@"newTermProbe"] boolValue]) setenv("KAGURA_NEWTERM_PROBE", "1", 1);
    if ([appInfo[@"sileoJIT"] boolValue]) setenv("KAGURA_SILEO_JIT", "1", 1);

    NSString *installDeb = appInfo[@"sileoInstallDeb"];
    if ([installDeb isKindOfClass:NSString.class] && installDeb.length) {
        NSString *probeDir = [@(getenv("HOME")) stringByAppendingPathComponent:@"Documents/InstallProbe"];
        NSFileManager *fm = NSFileManager.defaultManager;
        [fm createDirectoryAtPath:probeDir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *localDeb = [probeDir stringByAppendingPathComponent:@"install-probe.deb"];
        [fm removeItemAtPath:localDeb error:nil];
        NSError *copyError = nil;
        if ([fm copyItemAtPath:installDeb toPath:localDeb error:&copyError]) {
            setenv("KAGURA_SILEO_INSTALL_DEB", localDeb.fileSystemRepresentation, 1);
        } else {
            KGGuestLogf("install-probe: copy failed: %s", copyError.localizedDescription.UTF8String);
        }
    }

    // Pass selected app info to user defaults (LiveContainerMain reads these).
    NSUserDefaults *lcUserDefaults = NSUserDefaults.standardUserDefaults;
    [lcUserDefaults setObject:appInfo[@"hostUrlScheme"] forKey:@"hostUrlScheme"];
    [lcUserDefaults setObject:appInfo[@"launchAppUrlScheme"] forKey:@"launchAppUrlScheme"];
    [lcUserDefaults setObject:appInfo[@"selected"] forKey:@"selected"];
    [lcUserDefaults setObject:appInfo[@"selectedContainer"] forKey:@"selectedContainer"];

    NSDictionary *settingsConfig = appInfo[@"settingsConfig"];
    if ([settingsConfig isKindOfClass:NSDictionary.class] && settingsConfig.count) {
        NSString *home = [NSString stringWithUTF8String:getenv("HOME") ?: "/tmp"];
        NSString *path = [home stringByAppendingPathComponent:@"Documents/KAGURASettingsConfig.json"];
        NSData *data = [NSJSONSerialization dataWithJSONObject:settingsConfig options:NSJSONWritingPrettyPrinted error:nil];
        if ([data writeToFile:path atomically:YES]) {
            setenv("KAGURA_SETTINGS_CONFIG", path.fileSystemRepresentation, 1);
            KGGuestLogf("settings: config=%s", path.UTF8String);
        }
    }
    NSDictionary *guestEnvironment = appInfo[@"environment"];
    if ([guestEnvironment isKindOfClass:NSDictionary.class]) {
        [guestEnvironment enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *value, BOOL *stop) {
            if (key.length && value.length) setenv(key.UTF8String, value.UTF8String, 1);
        }];
    }
    NSString *appName = appInfo[@"selected"];
    if (appName.length) {
        KGGuestInstallStatusBarStubs();
        NSString *appPath = KGInstallGuestPayload(appName);
        if (!appPath) {
            [KGGuestSigning reportLaunchStage:@"failed" code:2];
            KGPostStageState(3ULL);
            return 1;
        }
        gAppexGuestPath = appPath;
        [KGGuestSigning reportLaunchStage:@"payloadCopied" code:0];
        {
            NSString *signingReason = nil;
            if (!KGFinalizeGuestSignatures(appPath, appName, appInfo, &signingReason)) {
                [KGGuestSigning reportLaunchStage:@"failed" code:1];
                KGGuestLogf("liveprocess: not loading %s: %s", KGLogStr(appName),
                    KGLogStr(signingReason ?: @"signing failed"));
                KGPostStageState(3ULL);
                return 1;
            }
        }
        [KGGuestSigning reportLaunchStage:@"payloadReady" code:0];
        // From this point the guest runtime must see the extension's local copy and data
        // container; the host container was only the source for the copy.
        setenv("LC_HOME_PATH", getenv("HOME") ?: "/tmp", 1);
        // Tell the guest loader which SDK the guest binary was built with. The process main
        // executable is the extension (built with the iOS 27 SDK), so without this UIKit would
        // refuse the guest's legacy (non-UIScene) lifecycle. See KGGuestDyldHooks.m.
        NSString *exeName = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]][@"CFBundleExecutable"]
            ?: appName.stringByDeletingPathExtension;
        uint32_t guestSDKVersion = KGGuestAppSDKVersionAtPath([appPath stringByAppendingPathComponent:exeName].fileSystemRepresentation);
        KGGuestLogf("liveprocess: guest=%s sdk=%#x", exeName.UTF8String, guestSDKVersion);

        NSDictionary *guestPlist = [NSDictionary dictionaryWithContentsOfFile:
            [appPath stringByAppendingPathComponent:@"Info.plist"]];
        NSString *guestBundleID = guestPlist[@"CFBundleIdentifier"] ?: @"org.coolstar.SileoStore";
        NSMutableDictionary *guestInfo = [@{
            @"LCDataUUID": appInfo[@"selectedContainer"] ?: @"SileoData",
            @"LCOrignalBundleIdentifier": guestBundleID,
        } mutableCopy];
        if (guestSDKVersion) {
            guestInfo[@"spoofSDKVersion"] = @(guestSDKVersion);
        }
        // YouTube's packaged executable has a chained-fixups segment count that dyld
        // rejects on iOS 27 unless the loader-side validation bypass is enabled.
        if ([guestBundleID isEqualToString:@"com.google.ios.youtube"]) {
            guestInfo[@"segCountMismatch"] = @YES;
            KGGuestLogf("liveprocess: enabled segCountMismatch for %s", guestBundleID.UTF8String);
        }
        [guestInfo writeToFile:[appPath stringByAppendingPathComponent:@"LCAppInfo.plist"] atomically:YES];

        NSString *container = [[getenv("LC_HOME_PATH") ? @(getenv("LC_HOME_PATH")) : @""
            stringByAppendingPathComponent:@"Documents/Data/Application"]
            stringByAppendingPathComponent:appInfo[@"selectedContainer"] ?: @"SileoData"];
        [NSFileManager.defaultManager createDirectoryAtPath:[container stringByAppendingPathComponent:@"Library/Preferences"] withIntermediateDirectories:YES attributes:nil error:nil];
        [NSFileManager.defaultManager createDirectoryAtPath:[container stringByAppendingPathComponent:@"Documents"] withIntermediateDirectories:YES attributes:nil error:nil];
    }

    // The host's /var/jb and /Applications live in its Documents/bindfs subtree. Install
    // the same namespace here before the guest starts; Sileo otherwise sees no apt lists,
    // no dpkg status, and reports every package as unavailable.
    // Bookmark resolution for the bindfs directory comes back as this extension's own
    // PluginKit container on iOS 27 (the host Documents bookmark still grants access to
    // the real path). Prefer the explicit host path from userInfo.
    NSString *bindfsRoot = appInfo[@"bindfsRoot"] ?: resolvedBindfsRoot;
    if (bindfsRoot.length) setenv("KAGURA_BINDFS_ROOT", bindfsRoot.fileSystemRepresentation, 1);
    KGGuestLogf("bindfs: resolved=%s fallback=%s chosen=%s",
                resolvedBindfsRoot.UTF8String ?: "(nil)",
                [appInfo[@"bindfsRoot"] UTF8String] ?: "(nil)",
                bindfsRoot.UTF8String ?: "(nil)");
    // Foundation reads in the guest bypass the C bindfs hooks. Point Sileo at the real
    // bindfs dpkg directory so its installed list stays live after apt/dpkg operations.
    NSString *physicalDpkg = [bindfsRoot stringByAppendingPathComponent:@"var/jb/var/lib/dpkg"];
    if (physicalDpkg.length) {
        setenv("KAGURA_DPKG_DIR", physicalDpkg.fileSystemRepresentation, 1);
        KGGuestLogf("dpkg env=%s", physicalDpkg.UTF8String);
    }
    KGSyncDpkgIntoSileoBundle(gAppexGuestPath, bindfsRoot);
    if ([appInfo[@"lcHomePath"] isKindOfClass:NSString.class])
        KGAppexBindfsSetHostHome(appInfo[@"lcHomePath"]);
    KGAppexBindfsStart(bindfsRoot,
                       @(getenv("HOME") ?: "/tmp"),
                       appInfo[@"selectedContainer"] ?: @"SileoData");
    if ([appInfo[@"selected"] isEqualToString:@"TweakSettingsGuest.app"]) {
        NSString *hostHome = [appInfo[@"lcHomePath"] isKindOfClass:NSString.class] ? appInfo[@"lcHomePath"] : nil;
        NSString *documents = hostHome.length ? [hostHome stringByAppendingPathComponent:@"Documents"] : resolvedDocumentsRoot;
        KGInstallAltListHomeCatalog(documents);
    }
    KGApplyGuestFileLimit();
    KGScheduleGuestDiagnostics();
    [KGGuestSigning reportLaunchStage:@"bindfsReady" code:0];

    if (!getenv("KAGURA_APEX_NO_EXEC") && ![appInfo[@"noExecBridge"] boolValue]) {
        KGAPTPayloadInstall();
        KGGuestLogf("liveprocess: exec bridge/apt payload ready");
        [KGGuestSigning reportLaunchStage:@"aptReady" code:0];
        if ([appInfo[@"sileoJITProbe"] boolValue] && [appInfo[@"sileoJIT"] boolValue])
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ KGProbeSileoJIT(); });
        if ([appInfo[@"execProbe"] boolValue]) {
            KGProbeAptInstallOnly();
            KGProbeAppexExec();
            KGProbeAppexExecIsolated();
        }
    }
    if (gStageReadyNotification.length) {
        [KGGuestSigning reportLaunchStage:@"stageReady" code:0];
        KGPostStageReady();
        gStageReadyNotification = nil;
    }

    // Diagnostic: the guest app's bundle swap happens inside LiveContainerMain -> invokeAppMain.
    // Poll quickly from a background thread to catch whether the swap / main-storyboard load took
    // effect in this process before the guest's own window check runs.
    if (KGRGetenv("KAGURA_GUEST_PROBE")) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < 150; i++) {
                usleep(1 * 1000);
                NSBundle *mainBundle = NSBundle.mainBundle;
                NSDictionary *info = mainBundle.infoDictionary;
                id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
                NSArray *windows = [app performSelector:@selector(windows)];
                NSMutableString *desc = [NSMutableString string];
                for (id w in windows) {
                    id rootVC = [w performSelector:@selector(rootViewController)];
                    [desc appendFormat:@"%s/%s ", NSStringFromClass([w class]).UTF8String, rootVC ? NSStringFromClass([rootVC class]).UTF8String : "nil"];
                }
                KGGuestLogf("probe[%d]: main=%s sb=%s scene=%d win=%lu [%s]", i,
                             mainBundle.bundleIdentifier.UTF8String ?: "(nil)",
                             [info[@"UIMainStoryboardFile"] UTF8String] ?: "(nil)",
                             info[@"UIApplicationSceneManifest"] != nil,
                             (unsigned long)windows.count, desc.UTF8String);
            }
        });
    }

    // The floating home button (host process) is the only navigation affordance
    // now; the in-app home strip was removed with it in place.
    // iOS 27 raises "Cannot display a nested UINavigationController with zero
    // viewControllers" when such a controller is nested. Tweak Settings builds
    // its root that way and dies during startup. Apply the workaround to that
    // guest ONLY: apps commonly treat "no view controllers yet" as "load the
    // first screen", and a placeholder would suppress that.
    if ([appInfo[@"selected"] hasPrefix:@"TweakSettings"]) {
        void (^fill)(UINavigationController *) = ^(UINavigationController *controller) {
            if (![controller isKindOfClass:UINavigationController.class]) return;
            if (controller.viewControllers.count != 0) return;
            UIViewController *placeholder = [UIViewController new];
            placeholder.view.backgroundColor = UIColor.systemBackgroundColor;
            [controller setViewControllers:@[placeholder] animated:NO];
            KGGuestLogf("navigation: added placeholder for empty UINavigationController");
        };
        NSArray *(^sanitize)(NSArray *) = ^NSArray *(NSArray *controllers) {
            if (![controllers isKindOfClass:NSArray.class]) return controllers;
            BOOL touched = NO;
            for (UIViewController *candidate in controllers)
                if ([candidate isKindOfClass:UINavigationController.class] &&
                    ((UINavigationController *)candidate).viewControllers.count == 0) { touched = YES; break; }
            if (!touched) return controllers;
            NSMutableArray *fixed = [controllers mutableCopy];
            for (NSUInteger i = 0; i < fixed.count; i++) {
                UIViewController *candidate = fixed[i];
                if (![candidate isKindOfClass:UINavigationController.class]) continue;
                UINavigationController *nav = (UINavigationController *)candidate;
                if (nav.viewControllers.count) continue;
                fill(nav);
                fixed[i] = nav;
            }
            return fixed;
        };
        // Hook every route a zero-VC navigation controller can be displayed by:
        // explicit viewControllers (also zero on self), tab-bar children, and
        // child-controller insertion.
        SEL setAnimated = @selector(setViewControllers:animated:);
        Class navigation = NSClassFromString(@"UINavigationController");
        Method m = navigation ? class_getInstanceMethod(navigation, setAnimated) : NULL;
        if (m) {
            IMP original = method_getImplementation(m);
            method_setImplementation(m, imp_implementationWithBlock(^(UINavigationController *self, NSArray *controllers, BOOL animated) {
                NSArray *fixed = sanitize(controllers);
                if (fixed.count == 0) { fill(self); fixed = self.viewControllers; }
                ((void (*)(id, SEL, NSArray *, BOOL))original)(self, setAnimated, fixed, animated);
            }));
        }
        SEL setPlain = @selector(setViewControllers:);
        for (Class cls in @[navigation ?: [NSNull null], NSClassFromString(@"UITabBarController") ?: [NSNull null]]) {
            if ((id)cls == [NSNull null]) continue;
            Method pm = class_getInstanceMethod(cls, setPlain);
            if (!pm) continue;
            IMP original = method_getImplementation(pm);
            method_setImplementation(pm, imp_implementationWithBlock(^(UIViewController *self, NSArray *controllers) {
                NSArray *fixed = sanitize(controllers);
                if (fixed.count == 0 && [self isKindOfClass:UINavigationController.class]) {
                    fill((UINavigationController *)self);
                    fixed = ((UINavigationController *)self).viewControllers;
                }
                ((void (*)(id, SEL, NSArray *))original)(self, setPlain, fixed);
            }));
        }
        // A freshly created navigation controller is empty until its first push;
        // UIKit may display it before that.
        SEL initSel = @selector(init);
        Method initm = navigation ? class_getInstanceMethod(navigation, initSel) : NULL;
        if (initm) {
            IMP original = method_getImplementation(initm);
            method_setImplementation(initm, imp_implementationWithBlock(^(UINavigationController *self) {
                id result = ((id (*)(id, SEL))original)(self, initSel);
                fill(self);
                return result;
            }));
        }
        Class plain = NSClassFromString(@"UIViewController");
        SEL addSel = @selector(addChildViewController:);
        Method addMethod = plain ? class_getInstanceMethod(plain, addSel) : NULL;
        if (addMethod) {
            IMP original = method_getImplementation(addMethod);
            method_setImplementation(addMethod, imp_implementationWithBlock(^(UIViewController *parent, UIViewController *child) {
                if ([child isKindOfClass:UINavigationController.class]) fill((UINavigationController *)child);
                ((void (*)(id, SEL, UIViewController *))original)(parent, addSel, child);
            }));
        }
    }
    KGImagePathsStart(gAppexGuestPath, KGAppexBindfsMapPath);
    // The appex path never installed the guest-bridge crash/heartbeat handlers
    // (only the in-process UI driver did), so a guest that took the whole
    // extension down left no diag.txt entry. Install them here, before the
    // guest's main runs.
    {
        extern void KGExecBridgeInstallCrashHandlers(void);
        KGExecBridgeInstallCrashHandlers();
    }
    KGGuestSupportLoaderStart(gAppexGuestPath);
    [KGGuestSigning reportLaunchStage:@"supportReady" code:0];
    int guestResult = LiveContainerMain(argc, argv);
    KGGuestLogf("liveprocess: LiveContainerMain returned %d", guestResult);
    // Some guests return from main without keeping a run loop (YouTube). Build
    // their delegate/window here; this is still the same appex process, not an
    // in-process fallback.
    KGBuildGuestUIInAppex();
    id app = [NSClassFromString(@"UIApplication") performSelector:@selector(sharedApplication)];
    NSArray *windows = [app performSelector:@selector(windows)];
    KGGuestLogf("liveprocess: post-main windows=%lu", (unsigned long)windows.count);
    for (UIWindow *window in windows) {
        KGGuestLogf("liveprocess: window=%s root=%s hidden=%d",
                    NSStringFromClass(window.class).UTF8String,
                    window.rootViewController ? NSStringFromClass(window.rootViewController.class).UTF8String : "nil",
                    window.hidden);
        if (!window.hidden && window.rootViewController) {
            [window makeKeyAndVisible];
            break;
        }
    }
    CFRunLoopRun();
    return guestResult;
}

// The appex-side home strip was removed: the floating home button in the host
// process is the single navigation affordance over guest apps.

// this is our fake UIApplicationMain called from _xpc_objc_uimain (xpc_main)
__attribute__((visibility("default")))
int UIApplicationMain(int argc, char * argv[], NSString * principalClassName, NSString * delegateClassName) {
    KGGuestLogf("UIApplicationMain entry argc=%d principal=%s delegate=%s",
                argc, principalClassName.UTF8String ?: "-", delegateClassName.UTF8String ?: "-");
    return LiveProcessMain(argc, argv);
}

// NSExtensionMain will load UIKit and call UIApplicationMain, so we need to redirect it to our fake one
static void* (*orig_dlopen)(void* dyldApiInstancePtr, const char* path, int mode);
static void* hook_dlopen(void* dyldApiInstancePtr, const char* path, int mode) {
    const char *UIKitFrameworkPath = "/System/Library/Frameworks/UIKit.framework/UIKit";
    if(path && !strncmp(path, UIKitFrameworkPath, strlen(UIKitFrameworkPath))) {
        // switch back to original dlopen
        performHookDyldApi("dlopen", 2, (void**)&orig_dlopen, orig_dlopen);
        return RTLD_MAIN_ONLY;
    } else {
        __attribute__((musttail)) return orig_dlopen(dyldApiInstancePtr, path, mode);
    }
}

// Extension entry point
int NSExtensionMain(int argc, char *argv[], char *envp[], char *apple[]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundeclared-selector"
    Class decoderClass = NSClassFromString(@"NSXPCDecoder");
    SEL validateSel = @selector(_validateAllowedClass:forKey:allowingInvocations:);
    if (decoderClass && [decoderClass instancesRespondToSelector:validateSel]) {
        method_setImplementation(class_getInstanceMethod(decoderClass, validateSel), (IMP)hook_do_nothing);
    }
#pragma clang diagnostic pop
    // hook dlopen UIKit
    performHookDyldApi("dlopen", 2, (void**)&orig_dlopen, hook_dlopen);
    // call the real one
    _envp = envp;
    _apple = apple;
    int (*orig_NSExtensionMain)(int argc, char * argv[]) = dlsym(RTLD_NEXT, "NSExtensionMain");
    return orig_NSExtensionMain(argc, argv);
}
