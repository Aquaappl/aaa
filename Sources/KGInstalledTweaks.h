#import <Foundation/Foundation.h>

/// Reconcile package-manager injection directories into host-prepared copies.
/// Original package files, imports and disabled state are never changed.
/// Returned managedNames includes removed/failed entries, preventing stale import
/// copies with the same name from silently shadowing package-manager operations.
NSDictionary *KGReconcileInstalledTweaks(NSArray<NSString *> *roots, NSString *cache, NSString *signingContext,
    BOOL (^prepare)(NSString *binary, NSError **error), void (^log)(NSString *message));
