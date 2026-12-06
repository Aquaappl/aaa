// Escapist — unpacking tar archives (plain, or zstd-compressed: the bootstrap is a .tar.zst and
// iOS's own libarchive has no zstd).
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Unpacks `archive` into `dest`. With `ownership`, owners and set-id bits from the archive that
/// differ from the default for `jbroot` are recorded as virtual ownership. Returns nil or an error.
NSString *_Nullable EKExtractTarFile(NSString *archive, NSString *dest, BOOL ownership, NSString *_Nullable jbroot,
                                     NSUInteger *_Nullable entries, void (^_Nullable progress)(NSUInteger entries));

NS_ASSUME_NONNULL_END
