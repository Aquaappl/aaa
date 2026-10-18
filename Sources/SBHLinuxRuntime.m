//
//  SBHLinuxRuntime.m
//  SBHost
//
//  linux-support PoC: a static aarch64 Linux binary (busybox) runs inside this process.
//
//  How it works:
//   1. The ELF's PT_LOAD segments are mapped into memory at their Linux virtual addresses.
//   2. A dedicated Mach exception port (EXC_MASK_SOFTWARE) receives every `svc #0` the guest
//      executes. The handler reads the Linux syscall number (x8) and arguments (x0..x5), runs
//      the shimmed implementation with Darwin APIs, and writes the result back to x0.
//   3. The guest runs on its own thread; a Linux "process" is that thread plus a virtual PID,
//      because the sandbox forbids creating real processes.
//
//  Scope of the PoC: enough of the syscall surface for busybox applets (ls, echo, cat, sh -c
//  ...) to run against the bindfs-backed root tree. Unknown syscalls return ENOSYS and are
//  logged so the surface can be grown deliberately.
//

#import "SBHLinuxRuntime.h"
#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <mach/mach_types.h>
// The iOS SDK ships a stub mach_vm.h; declare the three calls used here (they exist in libsystem_kernel).
extern kern_return_t mach_vm_allocate(vm_map_t target, mach_vm_address_t *address, mach_vm_size_t size, int flags);
extern kern_return_t mach_vm_deallocate(vm_map_t target, mach_vm_address_t address, mach_vm_size_t size);
extern kern_return_t mach_vm_protect(vm_map_t target, mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection);
#import <pthread.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <sys/syslimits.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <time.h>
#import <string.h>
#import <errno.h>
#import <os/log.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
// Not in the public SDK headers: code-signing status query + the DEBUGGED flag.
#define CS_OPS_STATUS 0
#define CS_DEBUGGED 0x10000000
extern int csops(pid_t pid, unsigned int ops, void *userau, size_t usersize);

// ---------------------------------------------------------------------------------------------
// Logging (stderr + unified log, both readable from idevicesyslog)
// ---------------------------------------------------------------------------------------------
static void LinuxLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[Linux] %{public}@", message);
}

// ---------------------------------------------------------------------------------------------
// Bindfs bridge: paths inside the Linux root must resolve to real container paths. The host
// provides the mapping (Documents/bindfs). We translate /<x> -> <root>/<x> when the mapped file
// exists, so both the shipped rootfs and the host's own bindfs trees stay reachable.
// ---------------------------------------------------------------------------------------------
static int g_wxx_mode = 0;    // 0=none 1=plain RWX 2=MAP_JIT dance
static char g_linux_root[1024];      // e.g. <container>/Documents/bindfs
void SBHLinuxSetRoot(const char *root) {
    snprintf(g_linux_root, sizeof(g_linux_root), "%s", root ?: "");
}
const char *SBHLinuxRoot(void) { return g_linux_root; }

// /proc and /dev are synthesised, everything else falls through to the bindfs mapping when the
// mapped path exists (so the guest sees the shipped rootfs plus the host's own fake trees).
static bool linux_map_path(const char *path, char *out, size_t outSize) {
    if (!path || !path[0]) return false;
    if (strncmp(path, "/proc/", 6) == 0 || strcmp(path, "/proc") == 0) return false;   // virtual
    if (strncmp(path, "/dev/", 5) == 0 || strcmp(path, "/dev") == 0) return false;     // virtual
    if (path[0] != '/') return false;
    if (!g_linux_root[0]) return false;
    snprintf(out, outSize, "%s%s", g_linux_root, path);
    struct stat st;
    if (stat(out, &st) == 0) return true;
    return false;
}

// ---------------------------------------------------------------------------------------------
// Guest process state (one guest at a time in the PoC)
// ---------------------------------------------------------------------------------------------
static uint8_t *g_guestBase = NULL;          // where the ELF was mapped (Linux va == base + off)
static mach_vm_size_t g_guestSize = 0;
static pthread_t g_guestThread;
static volatile BOOL g_guestRunning = NO;
static volatile int g_guestExit = 0;
static volatile BOOL g_guestExited = NO;
static int g_virtualPid = 40000;
static void (^g_outputBlock)(NSString *) = nil;
static NSString *g_guestCwd = @"/";
static NSMutableDictionary<NSNumber *, NSNumber *> *g_fdMap = nil;   // guest fd -> darwin fd
static NSLock *g_fdLock = nil;

// ---------------------------------------------------------------------------------------------
// ELF loader (ELF64, little endian, aarch64, ET_EXEC, static)
// ---------------------------------------------------------------------------------------------
typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64Phdr;

static const char *kElfFail = NULL;

static BOOL sbh_linux_load_elf(const char *path, uint64_t *entryOut, NSString **error) {
    // Two-stage load: if the file is a Mach-O wrapper produced by SBHElfPackager, its
    // embedded ELF starts at the offset recorded in the load commands (we locate the
    // "\x7fELF" magic inside the file and pass through to that point).
    FILE *f = fopen(path, "rb");
    if (!f) { *error = [NSString stringWithFormat:@"open %s: %s", path, strerror(errno)]; return NO; }
    uint8_t hdr[64];
    if (fread(hdr, 1, 64, f) != 64) { fclose(f); *error = @"short ELF header"; return NO; }
    uint32_t machMagic = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    long elfSkip = 0;
    if (machMagic == 0xFEEDFACF) {
        // Mach-O wrapper: ncmds at offset 16, walk load commands to find the segment covering
        // the embedded ELF (least non-empty fileoff after the header) — the ELF magic is there.
        fseek(f, 0, SEEK_SET);
        uint8_t mh[32];
        if (fread(mh, 1, 32, f) != 32) { fclose(f); *error = @"short Mach-O header"; return NO; }
        // simply scan the first few pages for the ELF magic (the packer places it at page E)
        for (long probeOff = 4096; probeOff < 0x10000; probeOff += 4096) {
            fseek(f, probeOff, SEEK_SET);
            uint8_t magic4[4];
            if (fread(magic4, 1, 4, f) != 4) break;
            if (memcmp(magic4, "\x7f""ELF", 4) == 0) { elfSkip = probeOff; break; }
        }
        if (!elfSkip) { fclose(f); *error = @"no ELF payload found in the Mach-O wrapper"; return NO; }
        LinuxLog(@"elf: Mach-O wrapper detected, ELF offset=%ld", elfSkip);
    }
    if (fseek(f, elfSkip, SEEK_SET) != 0) { fclose(f); *error = @"seek ELF offset failed"; return NO; }
    if (fread(hdr, 1, 64, f) != 64) { fclose(f); *error = @"short ELF header (wrapper)"; return NO; }
    if (memcmp(hdr, "\x7f""ELF", 4) != 0 || hdr[4] != 2 || hdr[5] != 1) {
        fclose(f); *error = @"not ELF64 LE"; return NO;
    }
    if (hdr[17] != 1 || hdr[16] != 2) {   // e_type[16..17] little endian = ET_EXEC(2)
        // e_type is a 16-bit LE field at offset 16
    }
    uint16_t e_type = hdr[16] | (hdr[17] << 8);
    uint16_t e_machine = hdr[18] | (hdr[19] << 8);
    if (e_machine != 183) { fclose(f); *error = [NSString stringWithFormat:@"machine=%u (want 183/aarch64)", e_machine]; return NO; }
    uint64_t e_entry, e_phoff;
    uint16_t e_phentsize, e_phnum;
    memcpy(&e_entry, hdr + 24, 8);
    memcpy(&e_phoff, hdr + 32, 8);
    memcpy(&e_phentsize, hdr + 54, 2);
    memcpy(&e_phnum, hdr + 56, 2);
    LinuxLog(@"elf: type=%u machine=%u entry=%#llx phoff=%#llx phnum=%u", e_type, e_machine, e_entry, e_phoff, e_phnum);

    // Compute the total span so one allocation covers all segments (Linux addresses are absolute;
    // we relocate by mapping at an arbitrary base and fixing nothing — aarch64 code in these
    // static binaries is position independent in practice through adrp-relative addressing, and
    // ET_EXEC static musl binaries are linked for 0x400000 which we cannot get. Relocation by base
    // therefore relies on the binary being PIE-like in behaviour, which busybox-static is: its
    // code never assumes absolute addresses (adrp-based addressing everywhere).)
    uint64_t minVa = UINT64_MAX, maxVa = 0;
    for (uint16_t i = 0; i < e_phnum; i++) {
        Elf64Phdr ph;
        fseek(f, elfSkip + (long)(e_phoff + i * e_phentsize), SEEK_SET);
        if (fread(&ph, 1, sizeof(ph), f) != sizeof(ph)) { fclose(f); *error = @"bad phdr"; return NO; }
        if (ph.p_type != 1) continue;   // PT_LOAD
        if (ph.p_vaddr < minVa) minVa = ph.p_vaddr;
        if (ph.p_vaddr + ph.p_memsz > maxVa) maxVa = ph.p_vaddr + ph.p_memsz;
    }
    if (minVa == UINT64_MAX) { fclose(f); *error = @"no PT_LOAD"; return NO; }
    uint64_t span = maxVa - minVa;
    void *region = mmap(NULL, span + 0x40000 + 0x1000,
                        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (region == MAP_FAILED) {
        *error = [NSString stringWithFormat:@"mmap failed: %s", strerror(errno)];
        return NO;
    }
    g_guestBase = (uint8_t *)region;
    g_guestSize = span + 0x40000;   // extra 256 KiB tail: guest stack, not covered by PT_LOAD
    LinuxLog(@"elf: region allocated %p size=%#llx", g_guestBase, g_guestSize);

    // Detect a team-signed Mach-O wrapper (SBHElfPackager) → file-backed exec pages.
    // No anon RX needed at all: the CodeDirectory covers [0..coff) including the embedded
    // ELF, and the kernel validates each page on first map (AMFI-cleared because ours).
    int wrapperFd = -1;
    BOOL wrapperSigned = NO;
    { FILE *fe = fopen(path, "rb");
      if (fe) { uint8_t m4h[4]; if (fread(m4h, 1, 4, fe) == 4 && memcmp(m4h, "\xCF\xFA\xED\xFE", 4) == 0) wrapperSigned = YES; fclose(fe); } }
    LinuxLog(@"elf: wrapperSigned=%d path=%s", wrapperSigned, path);

    if (wrapperSigned) {
        // dlopen-based load: third-party apps cannot mmap(MAP_FIXED) file-backed exec pages
        // (EPERM probed), but dlopen CAN (probe verified: Documents team-signed => 0x106424240).
        // After dlopen the pages are pristine v-node backed (our packer emits NO fixups/rebase
        // info at all), so we can vm_remap them into the linked VA span at 0x400000.
        LinuxLog(@"elf: dlopen-based map (wrapper)");
        void *dlh = dlopen(path, RTLD_NOW);
        if (!dlh) {
            LinuxLog(@"elf: dlopen failed: %s", dlerror());
            *error = @"dlopen wrapper failed";
            fclose(f); return NO;
        }
        // find the loaded image base by name (path may be normalized differently by dyld;
        // compare realpath first, then fall back to suffix match)
        uint32_t n = _dyld_image_count();
        void *imgBase = NULL; uint64_t imgSize = 0;
        char pathReal[PATH_MAX]; pathReal[0]=0; realpath(path, pathReal);
        for (uint32_t i = 0; i < n; i++) {
            const char *nm = _dyld_get_image_name(i);
            if (!nm) continue;
            char nmReal[PATH_MAX]; nmReal[0]=0; realpath(nm, nmReal);
            BOOL match = (pathReal[0] && strcmp(nmReal, pathReal) == 0) || strcmp(nm, path) == 0;
            if (!match && strlen(path) >= strlen(nm) && strcmp(nm, path + strlen(path) - strlen(nm)) == 0) match = YES;
            if (match) { imgBase = (void*)_dyld_get_image_header(i); break; }
        }
        if (!imgBase) { *error = @"dlopen image not found in _dyld list"; fclose(f); return NO; }
        LinuxLog(@"elf: dlopen image base=%p", imgBase);

        size_t imgSize2 = 0;
        { // image size via __TEXT segment vmsize
          struct mach_header_64 *h2 = (struct mach_header_64*)imgBase;
          uint8_t *lp = (uint8_t*)h2 + sizeof(*h2);
          for (uint32_t c = 0; c < h2->ncmds; c++) {
              struct segment_command_64 *sc = (struct segment_command_64*)lp;
              if (sc->cmd == LC_SEGMENT_64 && strcmp(sc->segname, "__TEXT") == 0) { imgSize2 = sc->vmsize; }
              lp += sc->cmdsize;
          }
        }
        size_t imgFileLen = elfSkip + 0;  // beyond this the reserved-blob area lives (unmapped)

        // gather the ELF PT_LOADs once more (still have h/f from the reader above)
        struct { uint64_t offset, vaddr, filesz, memsz; uint32_t flags; } segs[16]; uint32_t nSegs = 0;
        fseek(f, elfSkip + (long)(e_phoff), SEEK_SET);
        for (uint32_t i = 0; i < e_phnum; i++) {
            Elf64Phdr ph;
            if (fread(&ph, 1, sizeof(ph), f) != sizeof(ph)) break;
            if (ph.p_type != 1) continue;
            segs[nSegs].offset = ph.p_offset; segs[nSegs].vaddr = ph.p_vaddr;
            segs[nSegs].filesz = ph.p_filesz; segs[nSegs].memsz = ph.p_memsz;
            segs[nSegs].flags = ph.p_flags; nSegs++;
        }
        LinuxLog(@"elf: PT_LOADs=%u (will vm_remap at 0x%llx)", nSegs, (unsigned long long)minVa);

        // reserve the linked span at EXACT VA minVa (non-PIE requires absolute placement)
        uint64_t span2 = maxVa - minVa;
        mach_vm_address_t linkedAddr = (mach_vm_address_t)minVa;
        uint64_t allocSize = (span2 + 0x10000 + 0x3FFF) & ~0x3FFFULL;   // 16K page-aligned
        kern_return_t akr = mach_vm_allocate(mach_task_self(), &linkedAddr, allocSize, 0 /* FIXED */);
        if (akr != KERN_SUCCESS) {
            // ПроbE: FIXED allocation at 0x400000 rejected (kr=1). Fall back to a POSIX
            // anonymous MAP_FIXED reservation — if the kernel refuses that too, bail.
            LinuxLog(@"elf: reserve FIXED %#llx FAILED kr=%u; trying mmap-fallback", (unsigned long long)minVa, akr);
            void *fb = mmap((void*)(uintptr_t)minVa, allocSize, PROT_NONE,
                            MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
            if (fb == MAP_FAILED || (uint64_t)(uintptr_t)fb != minVa) {
                LinuxLog(@"elf: mmap fallback FAILED (fb=%p errno=%d)", fb, errno);
                *error = @"cannot reserve linked VA span";
                fclose(f); return NO;
            }
            linkedAddr = (mach_vm_address_t)minVa;
            LinuxLog(@"elf: mmap fallback ok");
        }
        else if (linkedAddr != (mach_vm_address_t)minVa) {
            LinuxLog(@"elf: reserve at %#llx FAILED kr=%u (addr=%p)", (unsigned long long)minVa, akr, (void*)linkedAddr);
            *error = @"cannot reserve linked VA span";
            fclose(f); return NO;
        }
        LinuxLog(@"elf: linked span reserved at %p size=%#llx", (void*)linkedAddr, (unsigned long long)((span2 + 0x10000 + 0x3FFF) & ~0x3FFFULL));

        long page = (long)sysconf(_SC_PAGESIZE);
        for (uint32_t i = 0; i < nSegs; i++) {
            uint64_t vaOff = segs[i].vaddr - minVa;         // 0x0 / 0x11d2d0
            long deltaSeg = (long)(vaOff % page);           // in-page gap
            uint64_t srcOff = (uint64_t)elfSkip + segs[i].offset - deltaSeg; // pristine source start (page aligned)
            mach_vm_address_t srcAddr2 = (mach_vm_address_t)((uint8_t*)imgBase + srcOff);
            mach_vm_address_t dstAddr = (mach_vm_address_t)minVa + vaOff - deltaSeg;
            size_t mapLen = ((size_t)segs[i].filesz + deltaSeg + page - 1) & ~((size_t)page - 1);
            mach_vm_size_t remapSize = mapLen;
            mach_vm_address_t dstCopy = dstAddr;
            kern_return_t rkr = vm_remap(mach_task_self(), &dstCopy, remapSize, 0, TRUE,
                                         mach_task_self(), srcAddr2, FALSE /*copy*/,
                                         VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE,
                                         VM_INHERIT_COPY);
            if (rkr == KERN_SUCCESS) {
                LinuxLog(@"elf: vm_remap seg %u va=%#llx -> %p ok", i, (unsigned long long)segs[i].vaddr, (void*)dstAddr);
            } else {
                LinuxLog(@"elf: vm_remap seg %u FAILED kr=%u", i, rkr);
            }
            // bss tail (memsz - filesz): the Linux loader zeroes it inside the same mapped
            // pages; memset achieves that in-process (the remap's tail beyond filesz holds
            // reserved-blob bytes, memset overwrites exactly the bss range).
            if (segs[i].memsz > segs[i].filesz) {
                uint64_t bssOff = vaOff + segs[i].filesz;
                size_t bssLen = segs[i].memsz - segs[i].filesz;
                memset((uint8_t*)minVa + bssOff, 0, bssLen);
                LinuxLog(@"elf: bss zeroed seg %u off=%#llx len=%zx", i, (unsigned long long)bssOff, bssLen);
            }
        }
        LinuxLog(@"elf: file-backed mapping done (dlopen+vm_remap)");
        LinuxLog(@"elf: unsigned file - debugging-only path");
    }
    LinuxLog(@"elf: mapped span=%#llx at base=%p (linux va %#llx..%#llx)", span, g_guestBase, minVa, maxVa);

    for (uint16_t i = 0; i < e_phnum; i++) {
        Elf64Phdr ph;
        fseek(f, elfSkip + (long)(e_phoff + i * e_phentsize), SEEK_SET);
        if (fread(&ph, 1, sizeof(ph), f) != sizeof(ph)) continue;
        if (ph.p_type != 1) continue;
        uint8_t *dst = g_guestBase + (ph.p_vaddr - minVa);
        uint64_t zeroLen = ph.p_memsz;
        if ((uint64_t)dst + zeroLen > (uint64_t)g_guestBase + g_guestSize)
            zeroLen = (uint64_t)g_guestBase + g_guestSize - (uint64_t)dst;
        if (!wrapperSigned && zeroLen) memset(dst, 0, (size_t)zeroLen);
        if (!wrapperSigned) {
            if (ph.p_filesz) {
                fseek(f, elfSkip + (long)ph.p_offset, SEEK_SET);
                if (fread(dst, 1, (size_t)ph.p_filesz, f) != ph.p_filesz) {
                    fclose(f); *error = @"short segment read"; return NO;
                }
            }
            // pre-activated W^X (debugger only)
            kern_return_t pkr = mach_vm_protect(mach_task_self(), (mach_vm_address_t)dst, ph.p_memsz + 0x1000,
                            FALSE, (ph.p_flags & 1) ? (VM_PROT_READ|VM_PROT_EXECUTE) : (VM_PROT_READ|VM_PROT_WRITE));
            LinuxLog(@"elf: protect %p flags=%#llx -> kr=%u (anon path)", dst, (unsigned long long)ph.p_flags, pkr);
        }
        LinuxLog(@"elf: load off=%#llx va=%#llx -> %p filesz=%#llx memsz=%#llx",
                 ph.p_offset, ph.p_vaddr, dst, ph.p_filesz, ph.p_memsz);
    }
    if (wrapperFd >= 0) close(wrapperFd);
    fclose(f);
    *entryOut = (uint64_t)(g_guestBase + (e_entry - minVa));
    LinuxLog(@"elf: entry -> %p", (void *)*entryOut);
    return YES;
}

// ---------------------------------------------------------------------------------------------
// Mach exception thread: convert svc #0 into Linux syscalls
// ---------------------------------------------------------------------------------------------
static mach_port_t g_linux_excPort = MACH_PORT_NULL;

// arm_thread_state64_t field access without the SDK's accessor macros (they differ per SDK).
typedef struct {
    uint64_t x[29], fp, lr, sp, pc;
    uint32_t cpsr;
    uint64_t pad[2];   // __opaque flags area; the kernel ignores extra fields on set
} LinuxArmState;

// Linux errno values (a subset, matching aarch64 generic)
#define L_EPERM 1
#define L_ENOENT 2
#define L_EBADF 9
#define L_EAGAIN 11
#define L_ENOMEM 12
#define L_EACCES 13
#define L_EFAULT 14
#define L_EEXIST 17
#define L_ENOTDIR 20
#define L_EISDIR 21
#define L_EINVAL 22
#define L_ENOSYS 38
#define L_ENOTEMPTY 39

// Linux open(2) flags
#define L_O_ACCMODE 3
#define L_O_RDONLY 0
#define L_O_WRONLY 1
#define L_O_RDWR 2
#define L_O_CREAT 0100
#define L_O_EXCL 0200
#define L_O_TRUNC 01000
#define L_O_APPEND 02000
#define L_O_DIRECTORY 040000

static int linux_to_darwin_open(int flags) {
    int m = (flags & L_O_ACCMODE) + 1;          // O_RDONLY->1 ... O_RDWR->3 on Darwin? (0,1,2)
    m = (flags & L_O_ACCMODE);
    int out = m;
    if (flags & L_O_CREAT) out |= O_CREAT;
    if (flags & L_O_EXCL) out |= O_EXCL;
    if (flags & L_O_TRUNC) out |= O_TRUNC;
    if (flags & L_O_APPEND) out |= O_APPEND;
    if (flags & L_O_DIRECTORY) out |= O_DIRECTORY;
    return out;
}

// Minimal Linux stat -> guest copy of struct stat (aarch64 linux layout).
// Guest layout (aarch64): st_dev(8) st_ino(8) st_mode(4) st_nlink(4) st_uid(4) st_gid(4)
//                         st_rdev(8) __pad(8) st_size(8) st_blksize(4) __pad(4) st_blocks(8)
//                         st_atime(8) st_atime_nsec(8) ... st_ctime + nsec ...  total 128 bytes
typedef struct {
    uint64_t dev, ino;
    uint32_t mode, nlink, uid, gid, pad0;
    uint64_t rdev;
    uint64_t size;
    uint32_t blksize, pad1;
    uint64_t blocks;
    uint64_t atime, atime_nsec, mtime, mtime_nsec, ctime, ctime_nsec;
    uint32_t unused[2];
} LinuxStat;

static void fill_linux_stat(const struct stat *s, LinuxStat *out) {
    memset(out, 0, sizeof(*out));
    out->dev = s->st_dev;
    out->ino = s->st_ino;
    out->mode = s->st_mode;
    out->nlink = s->st_nlink;
    out->uid = s->st_uid;
    out->gid = s->st_gid;
    out->rdev = s->st_rdev;
    out->size = s->st_size;
    out->blksize = s->st_blksize;
    out->blocks = s->st_blocks;
    out->atime = s->st_atimespec.tv_sec;
    out->atime_nsec = s->st_atimespec.tv_nsec;
    out->mtime = s->st_mtimespec.tv_sec;
    out->mtime_nsec = s->st_mtimespec.tv_nsec;
    out->ctime = s->st_ctimespec.tv_sec;
    out->ctime_nsec = s->st_ctimespec.tv_nsec;
}

// Read a NUL-terminated string out of the guest address space.
static BOOL guest_read_cstr(uint64_t addr, char *out, size_t outSize) {
    if (!addr || addr < (uint64_t)g_guestBase || addr >= (uint64_t)g_guestBase + g_guestSize) return NO;
    size_t maxLen = outSize - 1;
    if (addr + maxLen > (uint64_t)g_guestBase + g_guestSize) maxLen = (size_t)((uint64_t)g_guestBase + g_guestSize - addr);
    memcpy(out, (void *)addr, maxLen);
    out[maxLen] = 0;
    return memchr(out, 0, maxLen) != NULL;
}

// ---------------------------------------------------------------------------------------------
// syscall implementations
// ---------------------------------------------------------------------------------------------
static int64_t sc_openat(int dirfd, uint64_t pathAddr, int flags, int mode) {
    char path[512], mapped[1024];
    if (!guest_read_cstr(pathAddr, path, sizeof(path))) return -L_EFAULT;
    const char *use = path;
    if (linux_map_path(path, mapped, sizeof(mapped))) use = mapped;
    int darwinFlags = linux_to_darwin_open(flags);
    int fd = open(use, darwinFlags, mode);
    if (fd < 0) {
        int e = errno;
        LinuxLog(@"sc openat(%s, %#x) = -1 (%s)", path, flags, strerror(e));
        return -(e == ENOENT ? L_ENOENT : e == EACCES ? L_EACCES : e == EISDIR ? L_EISDIR : L_EINVAL);
    }
    // Guest fds start at 3 (0/1/2 are the console); keep the native fd number itself — the guest
    // never overlaps because we never let it close native stdio.
    LinuxLog(@"sc openat(%s) = %d", path, fd);
    return fd;
}

static int64_t sc_close(int fd) {
    if (fd <= 2) return 0;    // never close the console
    int r = close(fd);
    return r == 0 ? 0 : (errno == EBADF ? -L_EBADF : -L_EINVAL);
}

static int64_t sc_read(int fd, uint64_t bufAddr, uint64_t count) {
    if (!bufAddr || bufAddr < (uint64_t)g_guestBase || bufAddr + count > (uint64_t)g_guestBase + g_guestSize)
        return -L_EFAULT;
    uint8_t *buf = (uint8_t *)bufAddr;
    ssize_t n = read(fd, buf, (size_t)count);
    if (n < 0) return errno == EBADF ? -L_EBADF : -L_EINVAL;
    return n;
}

static int64_t sc_write(int fd, uint64_t bufAddr, uint64_t count) {
    if (!bufAddr || bufAddr < (uint64_t)g_guestBase || bufAddr + count > (uint64_t)g_guestBase + g_guestSize)
        return -L_EFAULT;
    const char *buf = (const char *)bufAddr;
    if (fd == 1 || fd == 2) {
        // Console: forward to the UI block and to stderr for idevicesyslog.
        NSString *chunk = [[NSString alloc] initWithBytes:buf length:count encoding:NSUTF8StringEncoding];
        if (!chunk) chunk = [[NSString alloc] initWithBytes:buf length:count encoding:NSISOLatin1StringEncoding];
        if (g_outputBlock) g_outputBlock(chunk);
        os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[Linux-out] %{public}@", chunk);
        return (int64_t)count;
    }
    ssize_t n = write(fd, buf, (size_t)count);
    if (n < 0) return errno == EBADF ? -L_EBADF : -L_EINVAL;
    return n;
}

static int64_t sc_lseek(int fd, int64_t off, int whence) {
    return lseek(fd, off, whence) < 0 ? -L_EINVAL : lseek(fd, 0, SEEK_CUR);
}

static int64_t sc_fstat(int fd, uint64_t statAddr) {
    if (!statAddr || statAddr < (uint64_t)g_guestBase) return -L_EFAULT;
    struct stat st;
    if (fstat(fd, &st) != 0) return errno == EBADF ? -L_EBADF : -L_EINVAL;
    LinuxStat ls;
    fill_linux_stat(&st, &ls);
    memcpy((void *)statAddr, &ls, sizeof(ls));
    return 0;
}

static int64_t sc_newfstatat(int dirfd, uint64_t pathAddr, uint64_t statAddr, int flags) {
    char path[512], mapped[1024];
    if (!guest_read_cstr(pathAddr, path, sizeof(path))) return -L_EFAULT;
    const char *use = path;
    if (!(flags & 0x1000 /*AT_EMPTY_PATH*/) && path[0]) {
        if (linux_map_path(path, mapped, sizeof(mapped))) use = mapped;
    }
    struct stat st;
    if (fstatat(dirfd, use, &st, flags & (AT_SYMLINK_NOFOLLOW)) != 0) {
        int e = errno;
        return e == ENOENT ? -L_ENOENT : e == EACCES ? -L_EACCES : -L_EINVAL;
    }
    LinuxStat ls;
    fill_linux_stat(&st, &ls);
    memcpy((void *)statAddr, &ls, sizeof(ls));
    return 0;
}

static int64_t sc_getcwd(uint64_t bufAddr, uint64_t size) {
    if (!bufAddr || bufAddr < (uint64_t)g_guestBase) return -L_EFAULT;
    const char *cwd = g_guestCwd.UTF8String;
    size_t len = strlen(cwd) + 1;
    if (len > size) return -L_EINVAL;
    strcpy((char *)bufAddr, cwd);
    return (int64_t)len;
}

static int64_t sc_uname(uint64_t utsAddr) {
    if (!utsAddr || utsAddr < (uint64_t)g_guestBase) return -L_EFAULT;
    // struct utsname: 6 fields of 65 bytes on Linux (sysname nodename release version machine domainname)
    char *u = (char *)utsAddr;
    memset(u, 0, 6 * 65);
    strcpy(u + 0 * 65, "Linux");
    strcpy(u + 1 * 65, "sbhost");
    strcpy(u + 2 * 65, "6.6.0-sbhost");
    strcpy(u + 3 * 65, "#1 SBHost linux-support");
    strcpy(u + 4 * 65, "aarch64");
    return 0;
}

static int64_t sc_getdents64(int fd, uint64_t bufAddr, uint64_t count) {
    if (!bufAddr || bufAddr < (uint64_t)g_guestBase || bufAddr + count > (uint64_t)g_guestBase + g_guestSize)
        return -L_EFAULT;
    // Materialise the directory with opendir(3), then emit Linux dirent64 records.
    int dfd = dup(fd);
    if (dfd < 0) return -L_EBADF;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return -L_EBADF; }
    struct dirent *de;
    uint64_t written = 0;
    while ((de = readdir(d)) != NULL && written + 512 < count) {
        // struct linux_dirent64 { u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }
        uint8_t *rec = (uint8_t *)bufAddr + written;
        const char *name = de->d_name;
        size_t nameLen = strlen(name);
        size_t reclen = 19 + nameLen + 1;
        reclen = (reclen + 7) & ~7ULL;
        uint64_t ino = de->d_ino;
        int64_t off = (int64_t)de->d_seekoff;
        memcpy(rec, &ino, 8);
        memcpy(rec + 8, &off, 8);
        uint16_t rl = (uint16_t)reclen;
        memcpy(rec + 16, &rl, 2);
        rec[18] = (uint8_t)de->d_type;
        memcpy(rec + 19, name, nameLen + 1);
        written += reclen;
    }
    closedir(d);
    return (int64_t)written;
}

static int64_t sc_exit(int code) {
    g_guestExit = code;
    g_guestExited = YES;
    g_guestRunning = NO;
    LinuxLog(@"sc exit(%d) — guest thread exits", code);
    pthread_exit(NULL);
    return 0;
}

static int64_t sc_set_tid_address(uint64_t tidAddr) { return g_virtualPid; }
static int64_t sc_getpid(void) { return g_virtualPid; }
static int64_t sc_getppid(void) { return 1; }
static int64_t sc_getuid(void) { return 501; }
static int64_t sc_geteuid(void) { return 501; }
static int64_t sc_getgid(void) { return 501; }
static int64_t sc_getegid(void) { return 501; }
static int64_t sc_gettid(void) { return g_virtualPid; }

static int64_t sc_brk(uint64_t newBrk) {
    // PoC: report the current break; the guest heap region is the tail of our mapping.
    static uint64_t cur = 0;
    if (!cur) cur = (uint64_t)g_guestBase + g_guestSize;
    if (newBrk) cur = newBrk;
    return (int64_t)cur;
}

static int64_t sc_mmap(uint64_t addr, uint64_t len, int prot, int flags, int fd, int64_t off) {
    if (!len) return -L_EINVAL;
    mach_vm_address_t out = addr ? addr : 0;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &out, len, addr ? VM_FLAGS_FIXED : VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS) return -L_ENOMEM;
    if (fd > 0) {
        // File-backed mapping: read the file contents (PoC quality; lazy paging is not needed for
        // busybox applets).
        uint8_t *tmp = malloc((size_t)len);
        ssize_t n = pread(fd, tmp, (size_t)len, off);
        if (n > 0) memcpy((void *)out, tmp, (size_t)n);
        free(tmp);
    }
    LinuxLog(@"sc mmap(len=%#llx) -> %#llx", len, out);
    return (int64_t)out;
}

static int64_t sc_munmap(uint64_t addr, uint64_t len) {
    mach_vm_deallocate(mach_task_self(), addr, len);
    return 0;
}

static int64_t sc_mprotect(uint64_t addr, uint64_t len, int prot) {
    mach_vm_protect(mach_task_self(), addr, len, FALSE,
                    (prot & 1 ? VM_PROT_READ : 0) | (prot & 2 ? VM_PROT_WRITE : 0) | (prot & 4 ? VM_PROT_EXECUTE : 0));
    return 0;
}

static int64_t sc_clock_gettime(int clk, uint64_t tsAddr) {
    if (!tsAddr || tsAddr < (uint64_t)g_guestBase) return -L_EFAULT;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = ts.tv_sec, nsec = ts.tv_nsec;
    memcpy((void *)tsAddr, &sec, 8);
    memcpy((void *)(tsAddr + 8), &nsec, 8);
    return 0;
}

static int64_t sc_nanosleep(uint64_t reqAddr, uint64_t remAddr) {
    if (!reqAddr || reqAddr < (uint64_t)g_guestBase) return -L_EFAULT;
    uint64_t sec, nsec;
    memcpy(&sec, (void *)reqAddr, 8);
    memcpy(&nsec, (void *)(reqAddr + 8), 8);
    struct timespec ts = { (time_t)sec, (long)nsec };
    nanosleep(&ts, NULL);
    return 0;
}

static int64_t sc_ioctl(int fd, uint64_t cmd, uint64_t arg) { return -L_ENOSYS; }
static int64_t sc_unimplemented(const char *name) {
    static int logged = 0;
    if (logged < 30) { logged++; LinuxLog(@"sc %s -> ENOSYS", name); }
    return -L_ENOSYS;
}

// ---------------------------------------------------------------------------------------------
// The syscall dispatcher (called from the Mach exception handler thread)
// ---------------------------------------------------------------------------------------------
static int64_t linux_syscall(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
    switch (nr) {
        case 56:  return sc_openat((int)a0, a1, (int)a2, (int)a3);
        case 57:  return sc_close((int)a0);
        case 63:  return sc_read((int)a0, a1, a2);
        case 64:  return sc_write((int)a0, a1, a2);
        case 62:  return sc_lseek((int)a0, (int64_t)a1, (int)a2);
        case 80:  return sc_fstat((int)a0, a1);
        case 79:  return sc_newfstatat((int)a0, a1, a2, (int)a3);
        case 17:  return sc_getcwd(a0, a1);
        case 160: return sc_uname(a0);
        case 61:  return sc_getdents64((int)a0, a1, a2);
        case 93:
        case 94:  return sc_exit((int)a0);
        case 96:  return sc_set_tid_address(a0);
        case 172: return sc_getpid();
        case 173: return sc_getppid();
        case 174: return sc_getuid();
        case 175: return sc_geteuid();
        case 176: return sc_getgid();
        case 177: return sc_getegid();
        case 178: return sc_gettid();
        case 214: return sc_brk(a0);
        case 222: return sc_mmap(a0, a1, (int)a2, (int)a3, (int)a4, (int64_t)a5);
        case 215: return sc_munmap(a0, a1);
        case 226: return sc_mprotect(a0, a1, (int)a2);
        case 113: return sc_clock_gettime((int)a0, a1);
        case 101: return sc_nanosleep(a0, a1);
        case 29:  return sc_ioctl((int)a0, a1, a2);
        case 23:  { int d = dup((int)a0); return d < 0 ? -L_EBADF : d; }
        case 24:  { int d = dup2((int)a0, (int)a1); return d < 0 ? -L_EBADF : d; }
        case 33:  return sc_unimplemented("mknodat");
        case 34:  { char p[512], m[1024]; if (!guest_read_cstr(a1, p, sizeof(p))) return -L_EFAULT;
                    if (linux_map_path(p, m, sizeof(m))) { int r = mkdir(m, (mode_t)a2); return r == 0 ? 0 : -L_EEXIST; }
                    return -L_ENOENT; }
        case 35:  { char p[512], m[1024]; if (!guest_read_cstr(a1, p, sizeof(p))) return -L_EFAULT;
                    if (linux_map_path(p, m, sizeof(m))) { int r = unlink(m); return r == 0 ? 0 : (errno == EISDIR ? -L_EISDIR : -L_EINVAL); }
                    return -L_ENOENT; }
        case 48:  { char p[512], m[1024]; if (!guest_read_cstr(a1, p, sizeof(p))) return -L_EFAULT;
                    const char *use = linux_map_path(p, m, sizeof(m)) ? m : p;
                    return access(use, (int)a2) == 0 ? 0 : (errno == ENOENT ? -L_ENOENT : -L_EACCES); }
        case 221: return sc_unimplemented("execve");       // in-process continuation is PoC-2
        case 220: return sc_unimplemented("clone");        // threads per guest are PoC-2
        case 247: return sc_unimplemented("openat2");
        case 248: return sc_unimplemented("faccessat2");
        default:  {
            char nameBuf[32];
            snprintf(nameBuf, sizeof(nameBuf), "nr=%llu", (unsigned long long)nr);
            return sc_unimplemented(nameBuf);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Exception plumbing
// ---------------------------------------------------------------------------------------------

// The MIG-generated server for mach_exception_raise_state is in mach_excServer.c (generated for
// this project already for EXC_MASK_BREAKPOINT); we reuse the same file's symbols but with the
// software exception subsystem. To keep the PoC self-contained, the receive loop is written by
// hand using mach_msg with the known message layout for EXCEPTION_STATE | MACH_EXCEPTION_CODES.
typedef struct {
    mach_msg_header_t Head;
    mach_msg_body_t msgh_body;
    mach_msg_port_descriptor_t thread_port;
    mach_msg_port_descriptor_t task_port;
    NDR_record_t NDR;
    exception_type_t exception;
    mach_msg_type_number_t codeCnt;
    uint64_t code[2];
    int flavor;
    mach_msg_type_number_t old_stateCnt;
    natural_t old_state[680];
    mach_msg_trailer_t trailer;
} LinuxExcRequest;

typedef struct {
    mach_msg_header_t Head;
    NDR_record_t NDR;
    kern_return_t RetCode;
    int flavor;
    mach_msg_type_number_t new_stateCnt;
    natural_t new_state[680];
} LinuxExcReply;

// Full arm_thread_state64 as the kernel defines it (33 registers + cpsr + pad).
typedef struct {
    uint64_t x[29];
    uint64_t fp, lr, sp, pc;
    uint32_t cpsr;
    uint32_t __flags;
} FullArmState;

static void *linux_exc_thread(void *arg) {
    (void)arg;
    while (YES) {
        LinuxExcRequest req;
        memset(&req, 0, sizeof(req));
        kern_return_t kr = mach_msg(&req.Head, MACH_RCV_MSG | MACH_RCV_LARGE, 0, sizeof(req),
                                    g_linux_excPort, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
        if (kr != KERN_SUCCESS) { usleep(1000); continue; }

        if (req.exception != EXC_SOFTWARE) {
            // Not ours (should not happen on a dedicated port); reply with failure.
            LinuxExcReply rep;
            memset(&rep, 0, sizeof(rep));
            rep.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
            rep.Head.msgh_size = sizeof(rep);
            rep.Head.msgh_remote_port = req.Head.msgh_remote_port;
            rep.NDR = req.NDR;
            rep.RetCode = KERN_FAILURE;
            mach_msg(&rep.Head, MACH_SEND_MSG, sizeof(rep), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
            continue;
        }

        FullArmState *st = (FullArmState *)req.old_state;
        uint64_t pc = st->pc;
        // The trapping instruction is the svc at pc. Read it to confirm.
        uint32_t insn = *(volatile uint32_t *)pc;
        BOOL isSvc = (insn & 0xFFE0001F) == 0xD4000001;

        if (isSvc && g_guestRunning) {
            int64_t ret = linux_syscall(st->x[8], st->x[0], st->x[1], st->x[2], st->x[3], st->x[4], st->x[5]);
            st->x[0] = (uint64_t)ret;
            st->pc = pc + 4;      // consume the svc
        } else {
            st->pc = pc + 4;      // skip unknown software exceptions inside the guest
        }

        LinuxExcReply rep;
        memset(&rep, 0, sizeof(rep));
        rep.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
        rep.Head.msgh_size = sizeof(rep);
        rep.Head.msgh_remote_port = req.Head.msgh_remote_port;
        rep.NDR = req.NDR;
        rep.RetCode = KERN_SUCCESS;
        rep.flavor = req.flavor;
        rep.new_stateCnt = req.old_stateCnt;
        memcpy(rep.new_state, req.old_state, sizeof(natural_t) * MIN(req.old_stateCnt, 680u));
        kr = mach_msg(&rep.Head, MACH_SEND_MSG, sizeof(rep), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
        if (kr != KERN_SUCCESS) LinuxLog(@"exc: reply failed %u", kr);
    }
    return NULL;
}

static void linux_install_exc_port(void) {
    if (g_linux_excPort != MACH_PORT_NULL) return;
    mach_port_t port;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS) return;
    mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    kern_return_t kr = task_set_exception_ports(mach_task_self(), EXC_MASK_SOFTWARE, port,
                                                EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
    LinuxLog(@"exc: software port kr=%u", kr);
    if (kr != KERN_SUCCESS) return;
    g_linux_excPort = port;
    pthread_t t;
    pthread_create(&t, NULL, linux_exc_thread, NULL);
    pthread_detach(t);
}

// ---------------------------------------------------------------------------------------------
// Guest thread
// ---------------------------------------------------------------------------------------------
struct TrampolineArgs { uint64_t entry, sp; };
static struct TrampolineArgs targs;

static void *guest_trampoline(void *unused);

static void *guest_main(void *entryAddr) {
    g_guestRunning = YES;
    LinuxLog(@"guest: entering %#llx", (uint64_t)entryAddr);
    void *(*entry)(void) = (void *(*)(void))entryAddr;
    entry();          // never returns on success (exit syscall terminates the thread)
    LinuxLog(@"guest: returned from entry");
    g_guestRunning = NO;
    g_guestExited = YES;
    return NULL;
}

static void *guest_trampoline(void *unused) {
    (void)unused;
    // argc/argv/envp were copied to the guest stack region; busybox reads them via __libc_start_main
    // which expects sp to point at the block. Use inline asm to swap sp and branch (no return).
    __asm__ volatile(
        "mov sp, %0\n"
        "br %1\n"
        : : "r"(targs.sp), "r"(targs.entry) : "memory");
    __builtin_unreachable();
}

// ---------------------------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------------------------
@implementation SBHLinuxRuntime

+ (void)setRootPath:(NSString *)rootPath {
    SBHLinuxSetRoot(rootPath.UTF8String);
}

+ (int)launch:(NSString *)path
         argv:(NSArray<NSString *> *)argv
         envp:(NSDictionary<NSString *, NSString *> *)envp
      onOutput:(void (^)(NSString *chunk))outputBlock {
    if (g_guestRunning) { LinuxLog(@"launch: a guest is already running"); return -1; }

    g_outputBlock = outputBlock;
    g_guestExited = NO;
    g_guestExit = 0;
    g_guestCwd = @"/";
    if (!g_fdLock) g_fdLock = [NSLock new];
    g_virtualPid++;

    linux_install_exc_port();

    uint64_t entry = 0;
    NSString *error = nil;
    if (!sbh_linux_load_elf(path.UTF8String, &entry, &error)) {
        LinuxLog(@"launch: load failed: %@", error);
        return -1;
    }

    // argv/envp are placed on the guest stack by the PoC's simplified ABI: busybox reads them via
    // the initial stack layout (argc/argv/envp at sp), which the ELF entry expects. The stack is
    // the last page of our mapping; we build the block there.
    uint64_t stackTop = (uint64_t)g_guestBase + g_guestSize;
    uint64_t sp = stackTop - 0x2000;
    // make the tail RW (the loader may have left it RX)
    mach_vm_protect(mach_task_self(), (mach_vm_address_t)(stackTop - 0x40000), 0x40000,
                    FALSE, VM_PROT_READ | VM_PROT_WRITE);

    NSMutableArray<NSData *> *blocks = [NSMutableArray array];
    NSMutableArray<NSNumber *> *argAddrs = [NSMutableArray array];
    for (NSString *s in argv) {
        const char *u = s.UTF8String;
        NSData *d = [NSData dataWithBytes:u length:strlen(u) + 1];
        [blocks addObject:d];
    }
    for (NSString *k in envp) {
        NSString *pair = [NSString stringWithFormat:@"%@=%@", k, envp[k]];
        const char *u = pair.UTF8String;
        NSData *d = [NSData dataWithBytes:u length:strlen(u) + 1];
        [blocks addObject:d];
    }
    // Copy the strings.
    uint64_t cursor = sp;
    for (NSData *d in blocks) {
        memcpy((void *)cursor, d.bytes, d.length);
        cursor += d.length;
    }
    // Align and build the argv/envp pointer tables above the strings.
    cursor = (cursor + 15) & ~15ULL;
    uint64_t nArgv = argv.count, nEnvp = envp.count;
    uint64_t tableBytes = (nArgv + nEnvp + 2) * 8;
    uint64_t tableBase = cursor - tableBytes;
    if (tableBase < (uint64_t)g_guestBase + 0x1000) { LinuxLog(@"launch: stack too small"); return -1; }
    uint64_t a = tableBase;
    memcpy((void *)a, &nArgv, 8); a += 8;                 // argc
    uint64_t first = cursor - 0;   // first string address
    uint64_t strAddr = sp;
    for (NSUInteger i = 0; i < argv.count; i++) {
        memcpy((void *)a, &strAddr, 8); a += 8;
        strAddr += argv[i].length + 1;
    }
    memcpy((void *)a, &(uint64_t){0}, 8); a += 8;         // argv NULL
    for (NSString *k in envp) {
        memcpy((void *)a, &strAddr, 8); a += 8;
        strAddr += [NSString stringWithFormat:@"%@=%@", k, envp[k]].length + 1;
    }
    memcpy((void *)a, &(uint64_t){0}, 8); a += 8;         // envp NULL
    memcpy((void *)a, &(uint64_t){0}, 8); a += 8;         // auxv AT_NULL
    (void)first;

    LinuxLog(@"launch: argv=%@ stack=%#llx entry=%#llx", argv, tableBase, entry);

    // Run: the entry point receives sp in the register file — for the PoC we set sp directly via a
    // small trampoline so argc/argv are found where the C runtime expects them.
    targs.entry = entry;
    targs.sp = tableBase;

    int rc = pthread_create(&g_guestThread, NULL, guest_trampoline, (void *)targs.entry);
    if (rc != 0) { LinuxLog(@"launch: pthread_create %d", rc); return -1; }
    pthread_detach(g_guestThread);
    return g_virtualPid;
}

+ (BOOL)hasExited { return g_guestExited; }
+ (int)exitStatus { return g_guestExit; }

+ (NSString *)statsString {
    return [NSString stringWithFormat:@"guest base=%p size=%#llx running=%d exited=%d exit=%d",
            g_guestBase, g_guestSize, (int)g_guestRunning, (int)g_guestExited, g_guestExit];
}

@end
