#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Defined public Objective-C class symbols in a thin arm64 dylib. Malformed,
/// unsupported, executable and undefined-symbol-only images return an empty set.
NSSet<NSString *> *KGSupportLibraryClasses(NSData * _Nullable data);
/// Resolve only traditional preference-bundle paths into a guest's staged copy.
NSString * _Nullable KGStagedPreferenceBundlePath(NSString *path, NSString *guestPath);
/// As above, also accepts a relative resource inside the bundle. Traversal and
/// empty resource components fail closed.
NSString * _Nullable KGStagedPreferenceResourcePath(NSString *path, NSString *guestPath);
NS_ASSUME_NONNULL_END
