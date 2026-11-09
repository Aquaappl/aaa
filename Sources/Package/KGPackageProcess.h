#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Runs a package-manager command inside a separate LiveProcess extension.
///
/// This is the Phase-2 boundary: the host never dlopens apt/dpkg itself. The
/// command and its children (including maintainer scripts) run in the appex,
/// with its own address space and globals. The completion runs on the main
/// queue with the exit status and captured stdout/stderr.
@interface KGPackageProcess : NSObject

+ (void)runCommand:(NSArray<NSString *> *)argv
        completion:(void (^)(int status, NSString *output))completion;

@end

NS_ASSUME_NONNULL_END
