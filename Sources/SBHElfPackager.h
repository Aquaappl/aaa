//
//  SBHElfPackager.h
//  SBHost
//
//  ELF64(aarch64) -> Mach-O wrapper packer (runs on-device). The ELF bytes are embedded
//  VERBATIM — the input binary is never modified. The wrapper exists so the kernel can
//  validate a team-signed CodeDirectory over the whole file: page hashes cover the ELF
//  bytes too.
//
//  Layout:
//     [0..E)     mach-o header + load commands(E aligned 0x800)
//     [E..E+L)   the ELF file bytes, verbatim
//     [E+L..)    reserved blob space (LC_CODE_SIGNATURE)
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SBHElfPackager : NSObject
// Packs `elfPath` into a wrapper at `outPath` (unsigned; caller signs afterwards).
// Returns the embedded ELF offset (as NSNumber) or nil on failure with err populated.
+ (nullable NSNumber *)packElf:(NSString *)elfPath to:(NSString *)outPath error:(NSError **)errOut;
@end

NS_ASSUME_NONNULL_END
