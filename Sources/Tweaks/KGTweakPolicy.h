#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Pure policy shared by every injection directory, including bundled tweaks.
BOOL KGTweakNameIsEnabled(NSString *name, NSArray<NSString *> * _Nullable only,
                         NSArray<NSString *> *skip, NSSet<NSString *> *disabled);
NSArray<NSString *> *KGParseTweakNames(const char * _Nullable value);
/// Only versioned constructor-scope markers identify a failed injection.
NSString * _Nullable KGTweakNameFromCrashMarker(NSString * _Nullable marker);

/// A missing filter is allowed for explicitly supplied/manual tweaks. Malformed
/// or unsupported filters fail closed. Matching uses only host capabilities.
BOOL KGTweakFilterMatches(id _Nullable plist, NSSet<NSString *> *bundles,
                         NSSet<NSString *> *executables,
                         BOOL (^classExists)(NSString *name), double cfVersion);

/// Identifiers from a filter's Bundles list that are loaded in this process. Substrate
/// matches a Bundles entry against any loaded bundle, such as com.apple.UIKit, not only
/// against the host's own identity.
NSSet<NSString *> *KGTweakFilterLoadedBundles(id _Nullable plist);

/// Guest injection requires an explicit process/class target. Unlike manual
/// home injection, missing or version-only filters must never select every app.
/// Pass only the guest's real identity/capabilities, not SpringBoard or Settings
/// aliases. Enabled/disabled selection remains a separate policy check.
BOOL KGTweakGuestFilterMatches(id _Nullable plist, NSSet<NSString *> *bundles,
                              NSSet<NSString *> *executables,
                              BOOL (^classExists)(NSString *name), double cfVersion);

/// Deterministic path precedence: first directory wins, names sorted per dir.
NSArray<NSString *> *KGDiscoverTweakPaths(NSArray<NSString *> *directories);

NS_ASSUME_NONNULL_END
