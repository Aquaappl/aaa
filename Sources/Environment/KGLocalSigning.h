#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Password for the bundled P12/devidentity.p12 developer signing fallback.
///
/// The value comes from the build setting KAGURA_P12_PASSWORD, injected into
/// Info.plist, so it is never written in source or committed. Returns nil when
/// the build did not supply one (public builds ship no P12 at all).
FOUNDATION_EXPORT NSString * _Nullable KGLocalSigningPassword(void);

NS_ASSUME_NONNULL_END
