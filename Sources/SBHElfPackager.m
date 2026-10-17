//
//  SBHElfPackager.m
//  SBHost
//
//  ELF64(aarch64) — Mach-O wrapper packer. Runs ON DEVICE.
//  Produces a minimal Mach-O that embeds the guest ELF **byte-for-byte** (verbatim copy —
//  the binary itself is never modified). The wrapper exists purely so the kernel sees a
//  team-signable object: the CodeDirectory pages cover the whole file contents, including
//  the embedded ELF at offset E. Our own loader (SBHLinuxRuntime) takes care of exec/w
//  mapping and relocation baking, so the wrapper carries only:
//     LC_SEGMENT_64 __TEXT (0..E)            ← required by Mach-O shape, tiny
//     LC_SEGMENT_64 __DATA (E..E+elfSize)    ← the embedded ELF
//     LC_CODE_SIGNATURE (reserved blob slot)
//
//  Layout:
//     [0..H)      mach-o header + load commands (H aligned 0x1000)
//     [E..E+L)    ELF bytes (L = ELF file length), E is page-aligned
//     [E+L..)     reserved blob space (CodeDirectory+CMS+requirements+pad)
//
//  The runner finds the embedded ELF at offset E (stored in the load commands) and maps it
//  with mmap(RX) for exec / mmap(RW) for writes; relocations are re-targeted per-window.
//

#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <mach-o/swap.h>

// Segment kinds derived from p_flags
static uint32_t elfProt(uint32_t flags) {
    uint32_t i = 0;
    if (flags & 0x4) i |= VM_PROT_READ;   // PF_R
    if (flags & 0x2) i |= VM_PROT_WRITE;  // PF_W
    if (flags & 0x1) i |= VM_PROT_EXECUTE;// PF_X
    if (i == 0) i = VM_PROT_READ;
    return i;
}

@interface SBHElfPackager : NSObject
// Packs `elfPath` into a wrapper at `outPath` (unsigned; caller signs afterwards).
// Returns the offset of the embedded ELF (as an NSNumber) or nil on failure.
+ (NSNumber *)packElf:(NSString *)elfPath to:(NSString *)outPath error:(NSError **)errOut;
@end

@implementation SBHElfPackager

+ (NSNumber *)packElf:(NSString *)elfPath to:(NSString *)outPath error:(NSError **)errOut {
    NSData *elf = [NSData dataWithContentsOfFile:elfPath];
    if (!elf || elf.length < 64) {
        if (errOut) *errOut = [NSError errorWithDomain:@"SBHElfPackager" code:1
            userInfo:@{NSLocalizedDescriptionKey: @"ELF too small or unreadable"}];
        return nil;
    }
    const uint8_t *e = elf.bytes;
    if (memcmp(e, "\x7f" "ELF", 4) != 0 || e[4] != 2 /*ELFCLASS64*/) {
        if (errOut) *errOut = [NSError errorWithDomain:@"SBHElfPackager" code:2
            userInfo:@{NSLocalizedDescriptionKey: @"not ELF64"}];
        return nil;
    }

    size_t elfLen = elf.length;
    // Mach-O header + 2 segment commands + LC_BUILD_VERSION + LC_UUID + LC_CODE_SIGNATURE
    size_t H = 0x4000;                   // 16K-page-aligned header area (device pages are 16K)
    size_t E = H;                        // ELF starts here
    size_t reservedBlob = ((elfLen + 4095) / 4096) * 32 /*page hashes*/ + 0x4000 /*CD+CMS+req+pad*/;
    // All segment file ranges must be 16K page-aligned and vmaddr ≡ fileoff (mod psize) —
    // the kernel's CS validation rejects dlopen otherwise ("code signature invalid").
    size_t linkOff = ((E + elfLen) + 0x3FFF) & ~((size_t)0x3FFF);   // __LINKEDIT + blob start
    size_t totalLen = linkOff + reservedBlob;

    NSMutableData *out = [NSMutableData dataWithCapacity:totalLen];
    [out increaseLengthBy:totalLen];
    uint8_t *B = out.mutableBytes;
    memset(B, 0, totalLen);

    // --- mach header ---
    struct mach_header_64 *mh = (struct mach_header_64 *)B;
    mh->magic = MH_MAGIC_64;
    mh->cputype = CPU_TYPE_ARM64;
    mh->cpusubtype = CPU_SUBTYPE_ARM64_ALL;
    mh->filetype = MH_BUNDLE;
    mh->flags = MH_NOUNDEFS | MH_DYLDLINK | MH_PIE;
    memset(&mh->reserved, 0, sizeof(mh->reserved));

    // --- load commands ---
    uint8_t *lc = B + sizeof(struct mach_header_64);
    struct linkedit_data_command relatedCmds[1];
    uint32_t ncmds = 0;

#define LC_APPEND(cmdptr) ((void)({ memcpy(lc, cmdptr, (cmdptr)->cmdsize); lc += (cmdptr)->cmdsize; ncmds++; }))

    // single __TEXT covering the WHOLE file (vmaddr 0, fileoff 0, RX):
    // dlopen maps the file-backed image once, and the embedded ELF bytes live inside it at
    // wrapper offset E. The guest's own segment layout is re-created by the runtime via
    // vm_remap from this image into the 0x400000 span (non-PIE requires absolute placement).
    {
        const uint32_t nSections = 0;
        size_t sz = sizeof(struct segment_command_64) + nSections * sizeof(struct section_64);
        struct segment_command_64 sc;
        memset(&sc, 0, sizeof(sc));
        sc.cmd = LC_SEGMENT_64;
        sc.cmdsize = (uint32_t)sz;
        strcpy(sc.segname, "__TEXT");
        sc.vmaddr = 0;
        sc.vmsize = ((uint64_t)(E + elfLen) + 0x3FFF) & ~0x3FFFULL;
        sc.fileoff = 0;
        sc.filesize = ((uint64_t)(E + elfLen) + 0x3FFF) & ~0x3FFFULL;   // 16K-aligned (kernel CS)
        sc.maxprot = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
        sc.initprot = VM_PROT_READ | VM_PROT_EXECUTE;
        sc.nsects = nSections;
        sc.flags = 0;
        LC_APPEND(&sc);
    }
    // LC_LOAD_DYLIB /usr/lib/libSystem.B.dylib (weak): dyld requires a dependency to attach
    // the image to the process context. No fixups/rebase info is emitted anywhere, so pages
    // stay pristine after dlopen (crucial for the vm_remap plan).
    {
        const char *libName = "/usr/lib/libSystem.B.dylib";
        uint32_t nmLen = (uint32_t)strlen(libName) + 1;
        uint32_t sz = (uint32_t)((sizeof(struct dylib_command) + nmLen + 0x7) & ~(uint32_t)0x7);   // 8-byte align
        struct dylib_command *dc = (struct dylib_command *)lc;
        memset(dc, 0, sz);
        dc->dylib.name.offset = (uint32_t)sizeof(struct dylib_command);
        dc->cmd = LC_LOAD_DYLIB;
        dc->cmdsize = sz;
        dc->dylib.timestamp = 1;
        dc->dylib.current_version = 0;
        dc->dylib.compatibility_version = 1;
        memcpy(lc + sizeof(struct dylib_command), libName, nmLen);
        lc += sz; ncmds++;
    }
    // LC_BUILD_VERSION (platform iOS)
    {
        struct build_version_command bv;
        memset(&bv, 0, sizeof(bv));
        bv.cmd = LC_BUILD_VERSION;
        bv.cmdsize = (uint32_t)sizeof(bv);
        bv.platform = 2;                                       // PLATFORM_IOS
        bv.minos = (uint32_t)((17 << 16) | (0 << 8) | 0);
        bv.sdk   = (uint32_t)((17 << 16) | (0 << 8) | 0);
        bv.ntools = 0;
        memcpy(lc, &bv, sizeof(bv));
        lc += sizeof(bv); ncmds++;
    }
    // __LINKEDIT segment (dyld requires it as the LAST segment; empty file range)
    {
        size_t sz = sizeof(struct segment_command_64);
        struct segment_command_64 sc;
        memset(&sc, 0, sizeof(sc));
        sc.cmd = LC_SEGMENT_64;
        sc.cmdsize = (uint32_t)sz;
        strcpy(sc.segname, "__LINKEDIT");
        sc.vmaddr = (uint64_t)linkOff;                               // == fileoff (congruent)
        sc.vmsize = (uint64_t)reservedBlob;                          // CS blob region
        sc.fileoff = (uint64_t)linkOff;   // 16K-aligned
        sc.filesize = (uint64_t)reservedBlob;
        sc.maxprot = VM_PROT_READ;
        sc.initprot = VM_PROT_READ;
        sc.nsects = 0;
        sc.flags = 0;
        LC_APPEND(&sc);
    }
    // LC_UUID
    {
        uint32_t usz = (uint32_t)((sizeof(struct uuid_command) + 7) & ~(uint32_t)0x7);  // 8-byte align (20→24)
        struct uuid_command *uu = (struct uuid_command *)lc;
        memset(uu, 0, usz);
        uu->cmd = LC_UUID;
        uu->cmdsize = usz;
        uint8_t seed[16]; arc4random_buf(seed, sizeof(seed));
        memcpy(uu->uuid, seed, 16);
        lc += usz; ncmds++;
    }
    // LC_CODE_SIGNATURE (the packager's job: reserve, sign later)
    uint32_t sigOff = (uint32_t)linkOff;
    {
        struct linkedit_data_command ldc;
        memset(&ldc, 0, sizeof(ldc));
        ldc.cmd = LC_CODE_SIGNATURE;
        ldc.cmdsize = (uint32_t)sizeof(ldc);
        ldc.dataoff = sigOff;
        ldc.datasize = (uint32_t)reservedBlob;
        relatedCmds[0] = ldc;
        memcpy(lc, &ldc, sizeof(ldc));
        lc += sizeof(ldc);
        ncmds++;
    }

    mh->ncmds = ncmds;
    mh->sizeofcmds = (uint32_t)((uintptr_t)lc - ((uintptr_t)B + sizeof(struct mach_header_64)));

    // --- embed the ELF verbatim at E ---
    memcpy(B + E, e, elfLen);

    BOOL ok = [out writeToFile:outPath atomically:YES];
    if (!ok) {
        if (errOut) *errOut = [NSError errorWithDomain:@"SBHElfPackager" code:3
            userInfo:@{NSLocalizedDescriptionKey: @"write failed"}];
        return nil;
    }
    return @(E);
}

@end
