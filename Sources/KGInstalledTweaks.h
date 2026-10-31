#import <Foundation/Foundation.h>

/// Reconcile package-manager injection directories into host-prepared copies.
/// Original package files, imports and disabled state are never changed.
/// Returned managedNames includes removed/failed entries, preventing stale import
/// copies with the same name from silently shadowing package-manager operations.
NSDictionary *KGReconcileInstalledTweaks(NSArray<NSString *> *roots, NSString *cache, NSString *signingContext,
    BOOL (^prepare)(NSString *binary, NSError **error), void (^log)(NSString *message));

/// Host-prepared copy of a library a tweak loads at runtime, outside the injection
/// directories. The package's file is never changed. A copy is published only after
/// prepare succeeds and is reused until the source or signing context changes.
NSString *KGPrepareInstalledSupportLibrary(NSString *source, NSString *cache, NSString *signingContext,
    BOOL (^prepare)(NSString *binary, NSError **error), NSError **error);

/// Load commands of a thin 64-bit Mach-O: @"dylibs" (strong, weak and re-exported) and
/// @"rpaths". Both are empty for anything else, so callers can walk arbitrary files.
NSDictionary<NSString *, NSArray<NSString *> *> *KGMachOLoadInfo(NSString *path);

/// Package file a library name refers to, the way a jailbroken dyld would find it.
/// /var/jb and rootful paths map into the bootstrap, @rpath walks rpaths and
/// @loader_path is relative to sourceDirectory, the package location of the loader.
/// Returns nil for libraries the OS provides (systemProvides), for KAGURA's own adapter
/// links, and for names with no file, which are then left for dyld to report.
NSString *KGResolveBootstrapLibrary(NSString *name, NSArray<NSString *> *rpaths, NSString *sourceDirectory,
    NSString *bootstrap, NSString *root, BOOL (^systemProvides)(NSString *path));

/// Libraries binary needs from the bootstrap, each prepared by prepare, dependencies
/// first, so they are already loaded when dyld resolves binary's load commands by install
/// name. A library prepare refuses is skipped with a log line; cycles are tolerated.
NSArray<NSString *> *KGPrepareDependencyClosure(NSString *binary, NSString *sourceDirectory,
    NSString *bootstrap, NSString *root, BOOL (^systemProvides)(NSString *path),
    NSDictionary *(^inspect)(NSString *path), NSString *(^prepare)(NSString *source, NSError **error),
    void (^log)(NSString *message));
