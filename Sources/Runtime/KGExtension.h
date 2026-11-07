#import <Foundation/Foundation.h>

// A KAGURA Extension is a library KAGURA itself ships and loads before the
// tweak loader (the hook engine and the Substrate compatibility shim). Each one
// lives in <root>/<id>/ with an extension.json and its binary. Extensions are not
// tweaks: tweak filters and the disabled list never apply to them.
//
// extension.json:
//   schema    1
//   id        must equal the directory name
//   version   dotted version string
//   minHost   lowest host interface version the extension supports
//   binary    file name inside the directory
//   load      "eager" (dlopen at startup) or "link" (only linked to by tweaks)
//   required  YES when tweaks cannot run without it
//   after     ids that must be set up first
//   provides  link names created for tweaks: a name starting with "." goes into
//             every tweak directory, anything else is relative to the emulated root
//   scope     "host" (default), "appex" or "both"
//
// User extensions live in <userRoot>/<id>/current/. A valid user extension with
// the same id as a bundled one overrides the bundled copy; deleting the user
// copy restores it. Bundled extensions cannot be deleted.
//
// The load order is the user's order.json (array of ids), applied only as a
// tie-breaker after the `after` dependency graph.

/// Version of the interface between the host and extensions.
extern const NSInteger KGExtensionHostVersion;

@interface KGExtension : NSObject
@property (nonatomic, readonly) NSString *identifier;
@property (nonatomic, readonly) NSString *version;
@property (nonatomic, readonly) NSString *binaryPath;
@property (nonatomic, readonly) NSString *directory;
@property (nonatomic, readonly) NSString *scope;
@property (nonatomic, readonly) BOOL eager;
@property (nonatomic, readonly) BOOL required;
@property (nonatomic, readonly) BOOL system;
@property (nonatomic, readonly) BOOL overridden;
@property (nonatomic, readonly) NSInteger loadIndex;
@property (nonatomic, readonly) NSArray<NSString *> *after;
@property (nonatomic, readonly) NSArray<NSString *> *provides;
@end

/// Reads every extension under bundledRoot, in dependency order. userRoot
/// (<id>/current/ per extension; nil to disable) may replace a bundled extension
/// or add a new one only when it is valid and the host supports it. Invalid
/// user extensions are skipped; the bundled copy stays effective.
/// Returns nil with error set when the bundled set is invalid: a malformed
/// manifest, a missing binary, an unknown or cyclic dependency.
NSArray<KGExtension *> *KGExtensionsDiscover(NSString *bundledRoot, NSString *userRoot,
    NSInteger hostVersion, NSError **error);

/// Sets extensions up in order. loader is called for eager extensions and returns
/// NO on failure. A failing optional extension is skipped, as is anything that
/// comes after it; a failing required one stops the sequence. Returns the ids that
/// were set up; *blocked names the required extension that failed, if any.
NSArray<NSString *> *KGExtensionsLoad(NSArray<KGExtension *> *extensions,
    BOOL (^loader)(KGExtension *extension), NSString **blocked, void (^log)(NSString *message));

/// Reads one directory for the management UI. Reports invalid user copies
/// instead of skipping them. Keys: id, version, binary, scope, valid, error.
NSDictionary<NSString *, id> *KGExtensionInspect(NSString *directory, NSString *expectedId,
    NSInteger hostVersion);

/// order.json helpers. Missing file returns an empty array.
NSArray<NSString *> *KGExtensionReadOrder(NSString *userRoot);
BOOL KGExtensionWriteOrder(NSString *userRoot, NSArray<NSString *> *identifiers, NSError **error);

/// "Safe mode" disables every user extension without touching the files.
NSString *KGExtensionSafeModePath(NSString *userRoot);
BOOL KGExtensionSafeModeEnabled(NSString *userRoot);
void KGExtensionSetSafeMode(NSString *userRoot, BOOL enabled);
