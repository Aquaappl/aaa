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

/// The package file at absolutePath when the in-place manifest records it as signed
/// in the current context and its bytes still match what was signed, else nil (the
/// caller then falls back to a prepared copy).
NSString *KGInPlaceLoadablePath(NSString *manifestPath, NSString *bootstrap, NSString *absolutePath,
    NSString *signingContext);

/// Remembers a package library that was needed at run time (loaded by dlopen rather than
/// by a load command) so the next in-place pass signs it too.
void KGInPlaceRecordRuntimeTarget(NSString *manifestPath, NSString *bootstrap, NSString *absolutePath);

/// YES while dpkg holds its database locks (a transaction is running or was
/// interrupted); an in-place signing pass must wait for it to finish.
BOOL KGInstalledPackagesBusy(NSString *dpkgDirectory);

/// Sign the loadable libraries (.dylib under roots, bootstrap-relative) of completely
/// installed dpkg packages, and the package-owned libraries they depend on inside the
/// package tree, so they can be loaded in place. linkDirectory is called for the
/// directory of every published library that reaches a host shim through an
/// @loader_path link, so the links exist beside it. Originals are never written
/// to: each file is copied into workDirectory under its final name, prepared and
/// verified there, and only then renamed over the original while this process holds
/// dpkg's database locks (open file description locks). A file that changed after
/// planning is left for the next pass. Results are recorded per file in a versioned
/// JSON manifest (state, content hash, source hash, signing context), so passes are
/// resumable, a changed identity re-signs everything, and a failure is not retried
/// until the file or the context changes. Only one pass runs at a time; a request made
/// during a pass queues one rerun. Returns the number of files signed, or -1 with error
/// set when the pass could not complete (dpkg busy, manifest unwritable, pass running).
NSInteger KGInPlaceSignInstalledPackages(NSString *dpkgDirectory, NSString *bootstrap, NSArray<NSString *> *roots,
    NSString *workDirectory, NSString *manifestPath, NSString *signingContext,
    BOOL (^prepare)(NSString *candidate, NSError **error), BOOL (^verify)(NSString *candidate, NSError **error),
    void (^linkDirectory)(NSString *directory), void (^log)(NSString *message), NSError **error);
