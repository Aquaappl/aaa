// Minimal Darwin arm64 Mach-O loader for the Henge user-mode runtime.
//
// This maps an executable into host memory (identity guest PA=VA), copies its
// segments, applies internal rebase fixups, resolves imports to guest
// trampolines, and points the guest CPU at the entry.
//
// Supported today:
//   - MH_EXECUTE / MH_DYLIB, arm64, 64-bit
//   - LC_SEGMENT_64, LC_MAIN, LC_UNIXTHREAD (ARM_THREAD_STATE64)
//   - LC_SYMTAB fallback (_main / _start)
//   - LC_DYLD_INFO_ONLY internal rebases
//   - LC_DYLD_CHAINED_FIXUPS rebases and binds (PTR_64 / PTR_64_OFFSET)
//   - Import binds for  write/read/open/close/exit/_exit/getpid  (guest
//     trampolines onto the EL0 syscall hook)
//
// Not supported: other imports, weak/lazy binds, addends, arm64e authenticated
// pointers, dyld shared cache, constructors, TLS, ObjC metadata.

#include "KGMachO.h"
#include "dispatch.h"
#include "mmu.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/arm/thread_status.h>
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/vm_region.h>
#include <mach-o/dyld.h>
#include <mach/vm_prot.h>
#include <libkern/OSCacheControl.h>
#include <dirent.h>
#include <objc/runtime.h>
#include <grp.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>

static void kg_proc_report(const char *format, ...) __attribute__((format(printf, 1, 2)));
#include <pwd.h>
#include <xlocale.h>
#include <limits.h>
#include <sys/stat.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define KG_MAX_SEGMENTS 32
#define KG_MAX_DYLIBS 32
#define KG_MAX_RPATHS 8
#define KG_PATH_MAX 512

typedef struct {
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint64_t host;
    const char *name;
    int writable;
} KGSegment;

typedef struct {
    char name[KG_PATH_MAX]; // LC_LOAD_DYLIB install name
    int imageIndex;         // mapped guest image, -1 when the host provides it
    int isHost;
} KGDylibRef;

typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t minVM, maxVM;
    uint64_t textVM, textFileoff;
    uint64_t entryoff;
    uint64_t threadPC;
    int hasEntry, hasThread;
    const struct dyld_info_command *dyldInfo;
    const struct symtab_command *symtab;
    uint32_t chainedOff, chainedSize;
    KGSegment segments[KG_MAX_SEGMENTS];
    int nsegments;
    KGDylibRef dylibs[KG_MAX_DYLIBS];
    int ndylibs;
    char installName[KG_PATH_MAX];
    char rpaths[KG_MAX_RPATHS][KG_PATH_MAX];
    int nrpaths;
} KGImage;

// Provided by the iOS probe; optional so the macOS harnesses link too.
extern void KGDarwinJITReportLine(const char *format, ...)
    __attribute__((format(printf, 1, 2), weak));

static int kg_trace_on(void) {
    static int cached = -1;
    if (cached < 0) cached = getenv("KG_TRACE") != NULL;
    return cached;
}

static int kg_fail(char *error, size_t errorSize, const char *format, ...) {
    if (error && errorSize) {
        va_list ap;
        va_start(ap, format);
        vsnprintf(error, errorSize, format, ap);
        va_end(ap);
    }
    return -1;
}

static uint64_t kg_uleb(const uint8_t **cursor, const uint8_t *end) {
    uint64_t result = 0;
    int shift = 0;
    while (*cursor < end && shift < 64) {
        uint8_t byte = *(*cursor)++;
        result |= (uint64_t)(byte & 0x7f) << shift;
        if (!(byte & 0x80)) break;
        shift += 7;
    }
    return result;
}

static int64_t kg_sleb(const uint8_t **cursor, const uint8_t *end) {
    int64_t result = 0;
    int shift = 0;
    uint8_t byte = 0;
    while (*cursor < end && shift < 64) {
        byte = *(*cursor)++;
        result |= (int64_t)((uint64_t)(byte & 0x7f) << shift);
        shift += 7;
        if (!(byte & 0x80)) break;
    }
    if (shift < 64 && (byte & 0x40)) result |= -((int64_t)1 << shift);
    return result;
}

static int kg_read_file(const char *path, uint8_t **outData, size_t *outSize,
                        char *error, size_t errorSize) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return kg_fail(error, errorSize, "open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(512u << 20)) {
        close(fd);
        return kg_fail(error, errorSize, "invalid Mach-O size");
    }
    uint8_t *data = malloc((size_t)st.st_size);
    if (!data) { close(fd); return kg_fail(error, errorSize, "out of memory"); }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, data + got, (size_t)st.st_size - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != (size_t)st.st_size) {
        free(data);
        return kg_fail(error, errorSize, "short read");
    }
    *outData = data;
    *outSize = got;
    return 0;
}

static int kg_parse(KGImage *image, char *error, size_t errorSize) {
    if (image->size < sizeof(struct mach_header_64)) return kg_fail(error, errorSize, "too small");
    const struct mach_header_64 *header = (const struct mach_header_64 *)image->data;
    if (header->magic != MH_MAGIC_64) return kg_fail(error, errorSize, "not a 64-bit Mach-O");
    if (header->cputype != CPU_TYPE_ARM64) return kg_fail(error, errorSize, "not arm64");
    if (header->filetype != MH_EXECUTE && header->filetype != MH_DYLIB)
        return kg_fail(error, errorSize, "unsupported Mach-O type %u", header->filetype);

    image->minVM = UINT64_MAX;
    image->maxVM = 0;
    const struct load_command *command = (const struct load_command *)(header + 1);
    const uint8_t *commandsEnd = image->data + sizeof(*header) + header->sizeofcmds;
    if (commandsEnd > image->data + image->size) return kg_fail(error, errorSize, "load commands overflow");
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if ((const uint8_t *)command + sizeof(*command) > commandsEnd) return kg_fail(error, errorSize, "truncated command");
        switch (command->cmd) {
            case LC_SEGMENT_64: {
                const struct segment_command_64 *segment = (const void *)command;
                if (image->nsegments >= KG_MAX_SEGMENTS) return kg_fail(error, errorSize, "too many segments");
                KGSegment *out = &image->segments[image->nsegments++];
                out->vmaddr = segment->vmaddr;
                out->vmsize = segment->vmsize;
                out->fileoff = segment->fileoff;
                out->filesize = segment->filesize;
                out->name = segment->segname;
                out->writable = (segment->initprot & VM_PROT_WRITE) != 0;
                if (!strcmp(segment->segname, "__TEXT")) {
                    image->textVM = segment->vmaddr;
                    image->textFileoff = segment->fileoff;
                }
                if (segment->vmsize == 0 || !strcmp(segment->segname, "__PAGEZERO")) break;
                if (segment->vmaddr < image->minVM) image->minVM = segment->vmaddr;
                if (segment->vmaddr + segment->vmsize > image->maxVM)
                    image->maxVM = segment->vmaddr + segment->vmsize;
                break;
            }
            case LC_MAIN: {
                const struct entry_point_command *entry = (const void *)command;
                image->entryoff = entry->entryoff;
                image->hasEntry = 1;
                break;
            }
            case LC_UNIXTHREAD: {
                const struct thread_command *thread = (const void *)command;
                const uint32_t *state = (const uint32_t *)(thread + 1);
                uint32_t flavor = state[0], count = state[1];
                if (flavor == ARM_THREAD_STATE64 && count >= sizeof(arm_thread_state64_t) / 4) {
                    const arm_thread_state64_t *ts = (const arm_thread_state64_t *)(state + 2);
                    image->threadPC = ts->__pc;
                    image->hasThread = 1;
                }
                break;
            }
            case LC_DYLD_INFO_ONLY:
            case LC_DYLD_INFO:
                image->dyldInfo = (const struct dyld_info_command *)command;
                break;
            case LC_DYLD_CHAINED_FIXUPS: {
                const struct linkedit_data_command *linked = (const void *)command;
                image->chainedOff = linked->dataoff;
                image->chainedSize = linked->datasize;
                break;
            }
            case LC_SYMTAB:
                image->symtab = (const struct symtab_command *)command;
                break;
            case LC_LOAD_DYLIB:
            case LC_LOAD_WEAK_DYLIB:
            case LC_REEXPORT_DYLIB:
            case LC_LAZY_LOAD_DYLIB: {
                const struct dylib_command *dylib = (const void *)command;
                if (image->ndylibs >= KG_MAX_DYLIBS) break;
                if (dylib->dylib.name.offset >= command->cmdsize) break;
                KGDylibRef *ref = &image->dylibs[image->ndylibs++];
                snprintf(ref->name, sizeof(ref->name), "%s",
                         (const char *)command + dylib->dylib.name.offset);
                ref->imageIndex = -1;
                ref->isHost = 0;
                break;
            }
            case LC_ID_DYLIB: {
                const struct dylib_command *dylib = (const void *)command;
                if (dylib->dylib.name.offset < command->cmdsize)
                    snprintf(image->installName, sizeof(image->installName), "%s",
                             (const char *)command + dylib->dylib.name.offset);
                break;
            }
            case LC_RPATH: {
                const struct rpath_command *rpath = (const void *)command;
                if (image->nrpaths >= KG_MAX_RPATHS) break;
                if (rpath->path.offset >= command->cmdsize) break;
                snprintf(image->rpaths[image->nrpaths++], KG_PATH_MAX, "%s",
                         (const char *)command + rpath->path.offset);
                break;
            }
            default:
                break;
        }
        command = (const struct load_command *)((const uint8_t *)command + command->cmdsize);
    }
    if (image->minVM == UINT64_MAX) return kg_fail(error, errorSize, "no loadable segments");
    if (image->maxVM <= image->minVM) return kg_fail(error, errorSize, "empty image");
    return 0;
}

static int kg_apply_classic_rebases(KGImage *image, uint64_t base, int64_t slide,
                                    char *error, size_t errorSize) {
    (void)base;
    if (!image->dyldInfo) return 0;
    const uint8_t *cursor = image->data + image->dyldInfo->rebase_off;
    const uint8_t *end = cursor + image->dyldInfo->rebase_size;
    if (end > image->data + image->size) return kg_fail(error, errorSize, "bad rebase range");
    KGSegment *segment = NULL;
    uint64_t offset = 0;
    while (cursor < end) {
        uint8_t byte = *cursor++;
        uint8_t opcode = byte & 0xF0, immediate = byte & 0x0F;
        switch (opcode) {
            case 0x00: // DONE
                return 0;
            case 0x10: // SET_TYPE_IMM
                break;
            case 0x20: { // SET_SEGMENT_AND_OFFSET_ULEB
                if (immediate >= image->nsegments) return kg_fail(error, errorSize, "bad rebase segment");
                segment = &image->segments[immediate];
                offset = kg_uleb(&cursor, end);
                break;
            }
            case 0x30: // ADD_ADDR_ULEB
                offset += kg_uleb(&cursor, end);
                break;
            case 0x40: // ADD_ADDR_IMM_SCALED
                offset += (uint64_t)immediate * sizeof(uint64_t);
                break;
            case 0x50: // DO_REBASE_IMM_TIMES
                for (uint8_t i = 0; i < immediate; i++) {
                    if (!segment) return kg_fail(error, errorSize, "rebase without segment");
                    uint64_t *slot = (uint64_t *)(segment->host + offset);
                    *slot += (uint64_t)slide;
                    offset += sizeof(uint64_t);
                }
                break;
            case 0x60: { // DO_REBASE_ULEB_TIMES
                uint64_t count = kg_uleb(&cursor, end);
                for (uint64_t i = 0; i < count; i++) {
                    if (!segment) return kg_fail(error, errorSize, "rebase without segment");
                    uint64_t *slot = (uint64_t *)(segment->host + offset);
                    *slot += (uint64_t)slide;
                    offset += sizeof(uint64_t);
                }
                break;
            }
            case 0x70: { // DO_REBASE_ADD_ADDR_ULEB
                if (!segment) return kg_fail(error, errorSize, "rebase without segment");
                uint64_t *slot = (uint64_t *)(segment->host + offset);
                *slot += (uint64_t)slide;
                offset += kg_uleb(&cursor, end) + sizeof(uint64_t);
                break;
            }
            case 0x80: { // DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
                uint64_t count = kg_uleb(&cursor, end);
                uint64_t skip = kg_uleb(&cursor, end);
                for (uint64_t i = 0; i < count; i++) {
                    if (!segment) return kg_fail(error, errorSize, "rebase without segment");
                    uint64_t *slot = (uint64_t *)(segment->host + offset);
                    *slot += (uint64_t)slide;
                    offset += sizeof(uint64_t) + skip;
                }
                break;
            }
            default:
                return kg_fail(error, errorSize, "unsupported rebase opcode %#x", opcode);
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Guest image registry: the main executable plus dependent dylibs. Each image
// is mapped at its own host address (identity guest PA=VA), rebased, and its
// exported symbols recorded so other images can bind to them directly.
// ---------------------------------------------------------------------------

#define KG_MAX_IMAGES 24
#define KG_MAX_EXPORTS 40000

typedef struct {
    KGImage image;
    char path[KG_PATH_MAX];
    uint64_t base;
    int64_t slide;
    uint64_t mapSize;
    int isMain;
} KGLoadedImage;

typedef struct {
    const char *name;
    uint64_t address;
    int image;
} KGExport;

static KGLoadedImage g_images[KG_MAX_IMAGES];
static int g_imageCount;
static char g_guest_root[KG_PATH_MAX];
static char g_executable_dir[KG_PATH_MAX];

static KGExport *g_exports;
static int g_exportCount;
static int g_exportCapacity;

static void kg_set_guest_root(void) {
    const char *env = getenv("KAGURA_GUEST_ROOT");
    if (env && env[0]) {
        snprintf(g_guest_root, sizeof(g_guest_root), "%s", env);
    } else {
        const char *home = getenv("HOME");
        if (home && home[0])
            snprintf(g_guest_root, sizeof(g_guest_root), "%s/Documents/bindfs/var/jb", home);
    }
    size_t length = strlen(g_guest_root);
    while (length > 1 && g_guest_root[length - 1] == '/') g_guest_root[--length] = 0;
}

// The runtime presents /var/jb/tmp as the guest's temp directory, but only if
// the root actually has one. Without it, a guest that honours TMPDIR would
// fail to create files it could otherwise write to the host temp directory.
static int kg_guest_tmp_ready(void) {
    static int checked, ready;
    if (checked && ready) return 1;
    char mapped[KG_PATH_MAX * 2];
    struct stat st;
    ready = 0;
    if (g_guest_root[0] &&
        snprintf(mapped, sizeof(mapped), "%s/tmp", g_guest_root) > 0 &&
        stat(mapped, &st) == 0 && S_ISDIR(st.st_mode))
        ready = 1;
    checked = 1;
    return ready;
}

static void kg_set_executable_dir(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) { snprintf(g_executable_dir, sizeof(g_executable_dir), "."); return; }
    size_t length = (size_t)(slash - path);
    if (length >= sizeof(g_executable_dir)) length = sizeof(g_executable_dir) - 1;
    memcpy(g_executable_dir, path, length);
    g_executable_dir[length] = 0;
}

// Libraries shipped inside the guest root are mapped as guest images. Absolute
// /usr/lib and /System paths are the device's own libraries (dyld shared cache)
// and are resolved through dlsym instead.
static int kg_is_host_library(const char *name) {
    // C++ programs must use a *guest* libc++/libc++abi: with the host copy all
    // C++ data (vtables, typeinfo) lives in host memory and cannot be shared
    // with guest objects. If the guest tree provides the library, load that.
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if (!strncmp(base, "libc++", 6) || !strncmp(base, "libunwind", 9)) {
        char candidate[KG_PATH_MAX];
        snprintf(candidate, sizeof(candidate), "%s/usr/lib/%s", g_guest_root, base);
        if (access(candidate, R_OK) == 0) return 0;
    }
    return !strncmp(name, "/usr/lib/", 9) || !strncmp(name, "/System/", 8) ||
           !strncmp(name, "/Library/", 9);
}

static void kg_expand_guest_path(const char *name, char *out, size_t outSize) {
    if (!strncmp(name, "/var/jb/", 8)) {
        snprintf(out, outSize, "%s/%s", g_guest_root, name + 8);
    } else if (name[0] == '/') {
        snprintf(out, outSize, "%s%s", g_guest_root, name);
    } else {
        snprintf(out, outSize, "%s/%s", g_guest_root, name);
    }
}

static void kg_expand_rpath(const KGImage *image, const char *rpath, char *out, size_t outSize) {
    (void)image;
    if (!strncmp(rpath, "@loader_path/", 13)) {
        snprintf(out, outSize, "%s/%s", g_executable_dir, rpath + 13);
    } else if (!strncmp(rpath, "@executable_path/", 17)) {
        snprintf(out, outSize, "%s/%s", g_executable_dir, rpath + 17);
    } else {
        kg_expand_guest_path(rpath, out, outSize);
    }
}

static int kg_resolve_dep_path(const KGImage *image, const char *name, char *out, size_t outSize,
                               char *error, size_t errorSize) {
    if (!strncmp(name, "@rpath/", 7)) {
        const char *rest = name + 7;
        for (int index = 0; index < image->nrpaths; index++) {
            char directory[KG_PATH_MAX];
            kg_expand_rpath(image, image->rpaths[index], directory, sizeof(directory));
            snprintf(out, outSize, "%s/%s", directory, rest);
            if (access(out, R_OK) == 0) return 0;
        }
        const char *defaults[] = { "usr/lib", "usr/local/lib", "lib", NULL };
        for (int index = 0; defaults[index]; index++) {
            snprintf(out, outSize, "%s/%s/%s", g_guest_root, defaults[index], rest);
            if (access(out, R_OK) == 0) return 0;
        }
        return kg_fail(error, errorSize, "cannot resolve %s", name);
    }
    if (!strncmp(name, "@loader_path/", 13)) {
        snprintf(out, outSize, "%s/%s", g_executable_dir, name + 13);
        if (access(out, R_OK) == 0) return 0;
        return kg_fail(error, errorSize, "cannot resolve %s", name);
    }
    if (!strncmp(name, "@executable_path/", 17)) {
        snprintf(out, outSize, "%s/%s", g_executable_dir, name + 17);
        if (access(out, R_OK) == 0) return 0;
        return kg_fail(error, errorSize, "cannot resolve %s", name);
    }
    kg_expand_guest_path(name, out, outSize);
    if (access(out, R_OK) == 0) return 0;
    return kg_fail(error, errorSize, "cannot resolve %s", name);
}

static int kg_add_export(const char *name, uint64_t address, int image) {
    if (g_exportCount >= KG_MAX_EXPORTS) return -1;
    if (g_exportCount == g_exportCapacity) {
        int capacity = g_exportCapacity ? g_exportCapacity * 2 : 4096;
        if (capacity > KG_MAX_EXPORTS) capacity = KG_MAX_EXPORTS;
        KGExport *grown = realloc(g_exports, (size_t)capacity * sizeof(KGExport));
        if (!grown) return -1;
        g_exports = grown;
        g_exportCapacity = capacity;
    }
    g_exports[g_exportCount].name = name;
    g_exports[g_exportCount].address = address;
    g_exports[g_exportCount].image = image;
    g_exportCount++;
    return 0;
}

static void kg_collect_exports(KGLoadedImage *loaded, int imageIndex) {
    KGImage *image = &loaded->image;
    if (!image->symtab) return;
    const struct symtab_command *symtab = image->symtab;
    if ((uint64_t)symtab->symoff + (uint64_t)symtab->nsyms * sizeof(struct nlist_64) > image->size)
        return;
    if (symtab->stroff >= image->size) return;
    const struct nlist_64 *symbols = (const void *)(image->data + symtab->symoff);
    const char *strings = (const char *)(image->data + symtab->stroff);
    for (uint32_t index = 0; index < symtab->nsyms; index++) {
        const struct nlist_64 *symbol = &symbols[index];
        if ((symbol->n_type & N_TYPE) != N_SECT || !(symbol->n_type & N_EXT)) continue;
        if (!symbol->n_value) continue;
        const char *name = strings + symbol->n_un.n_strx;
        if (!name[0]) continue;
        if (kg_add_export(name, symbol->n_value + (uint64_t)loaded->slide, imageIndex) != 0)
            return;
    }
}

static uint64_t kg_find_export(const char *name, int imageIndex) {
    for (int index = g_exportCount - 1; index >= 0; index--) {
        if (imageIndex >= 0 && g_exports[index].image != imageIndex) continue;
        if (!strcmp(g_exports[index].name, name)) return g_exports[index].address;
    }
    return 0;
}

static void *kg_guest_heap_alloc(size_t size);

// Guest thread-local storage. Henge starts with tpidr_el0 = 0, so any __thread
// access would read address 0; give every process a block and pre-assign the
// TLV descriptors (key + offset) so the fast path never calls __tls_get_addr.
static uint64_t g_tlsBlock;
static size_t g_tlsUsed;
#define KG_TLS_BLOCK_SIZE (64u * 1024)
#define KG_TLS_SLOT_SIZE 256

static uint64_t kg_tls_allocate(void) {
    if (!g_tlsBlock) {
        g_tlsBlock = (uint64_t)(uintptr_t)kg_guest_heap_alloc(KG_TLS_BLOCK_SIZE);
        g_tlsUsed = 0x100;
    }
    return g_tlsBlock;
}

static int kg_load_guest_image(const char *path, const char *installName, int isMain, int depth,
                               char *error, size_t errorSize) {
    if (g_imageCount >= KG_MAX_IMAGES)
        return kg_fail(error, errorSize, "too many images (max %d)", KG_MAX_IMAGES);
    for (int index = 0; index < g_imageCount; index++)
        if (!strcmp(g_images[index].path, path)) return index;

    uint8_t *data = NULL;
    size_t size = 0;
    if (kg_read_file(path, &data, &size, error, errorSize) != 0) return -1;

    int imageIndex = g_imageCount;
    KGLoadedImage *loaded = &g_images[imageIndex];
    memset(loaded, 0, sizeof(*loaded));
    loaded->image.data = data;
    loaded->image.size = size;
    if (kg_parse(&loaded->image, error, errorSize) != 0) { free(data); return -1; }

    KGImage *image = &loaded->image;
    uint64_t imageSize = image->maxVM - image->minVM;
    uint64_t mapSize = (imageSize + 0x3FFF) & ~0x3FFFull;
    void *base = mmap(NULL, (size_t)mapSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) {
        free(data);
        return kg_fail(error, errorSize, "mmap %s: %s", path, strerror(errno));
    }
    memset(base, 0, (size_t)mapSize);
    loaded->base = (uint64_t)(uintptr_t)base;
    loaded->slide = (int64_t)(loaded->base - image->minVM);
    loaded->mapSize = mapSize;
    loaded->isMain = isMain;
    snprintf(loaded->path, sizeof(loaded->path), "%s", path);
    if (!image->installName[0] && installName)
        snprintf(image->installName, sizeof(image->installName), "%s", installName);

    for (int index = 0; index < image->nsegments; index++) {
        KGSegment *segment = &image->segments[index];
        segment->host = loaded->base + (segment->vmaddr - image->minVM);
        if (!segment->filesize || !strcmp(segment->name, "__PAGEZERO")) continue;
        if (segment->fileoff + segment->filesize > size) {
            munmap(base, (size_t)mapSize);
            free(data);
            return kg_fail(error, errorSize, "segment %s file range overflow", segment->name);
        }
        memcpy((void *)segment->host, data + segment->fileoff, (size_t)segment->filesize);
    }
    if (kg_apply_classic_rebases(image, loaded->base, loaded->slide, error, errorSize) != 0) {
        munmap(base, (size_t)mapSize);
        free(data);
        return -1;
    }

    // Pre-assign the TLV descriptors: {thunk, key, offset}. With key != 0 the
    // access sequence reads the cached offset instead of calling tls_get_addr.
    for (int index = 0; index < image->nsegments; index++) {
        KGSegment *segment = &image->segments[index];
        if (!strcmp(segment->name, "__PAGEZERO")) continue;
        /* sections live after the segment command; the parser only keeps
           segments, so walk the load commands again here */
        (void)segment;
    }
    {
        const struct mach_header_64 *header = (const struct mach_header_64 *)image->data;
        if (header && header->magic == MH_MAGIC_64) {
            const struct load_command *command = (const void *)(header + 1);
            for (uint32_t index = 0; index < header->ncmds; index++) {
                if (command->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64 *segment = (const void *)command;
                    const struct section_64 *section = (const void *)(segment + 1);
                    for (uint32_t sectionIndex = 0; sectionIndex < segment->nsects;
                         sectionIndex++, section++) {
                        if (strcmp(section->sectname, "__thread_vars")) continue;
                        uint64_t block = kg_tls_allocate();
                        if (!block) continue;
                        uint64_t count = section->size / (3 * sizeof(uint64_t));
                        uint64_t *descriptors = (uint64_t *)(uintptr_t)
                            (loaded->base + (section->addr - image->minVM));
                        for (uint64_t slot = 0; slot < count; slot++) {
                            descriptors[slot * 3 + 1] = 1;          // key
                            descriptors[slot * 3 + 2] = g_tlsUsed;  // offset
                            if (g_tlsUsed + KG_TLS_SLOT_SIZE < KG_TLS_BLOCK_SIZE)
                                g_tlsUsed += KG_TLS_SLOT_SIZE;
                        }
                    }
                }
                command = (const void *)((const uint8_t *)command + command->cmdsize);
            }
        }
    }
    g_imageCount++;
    kg_collect_exports(loaded, imageIndex);
    if (getenv("KG_TRACE"))
        fprintf(stderr, "image[%d] %s base=%llx slide=%lld deps=%d exports=%d\n", imageIndex, path,
                (unsigned long long)loaded->base, (long long)loaded->slide, image->ndylibs,
                g_exportCount);
    else if (getenv("KAGURA_DEADLOCK_TRACE"))
        kg_proc_report("image[%d] %s base=%llx slide=%lld\n", imageIndex, path,
                        (unsigned long long)loaded->base, (long long)loaded->slide);

    if (depth >= 8)
        return kg_fail(error, errorSize, "dylib nesting too deep at %s", path);
    for (int index = 0; index < image->ndylibs; index++) {
        KGDylibRef *ref = &image->dylibs[index];
        ref->isHost = kg_is_host_library(ref->name);
        ref->imageIndex = -1;
        if (ref->isHost) continue;
        char dependency[KG_PATH_MAX];
        if (kg_resolve_dep_path(image, ref->name, dependency, sizeof(dependency),
                                error, errorSize) != 0)
            return -1;
        int child = kg_load_guest_image(dependency, ref->name, 0, depth + 1, error, errorSize);
        if (child < 0) return -1;
        ref->imageIndex = child;
    }
    return imageIndex;
}

static int kg_import_syscall(const char *name) {
    // libc entry points whose Darwin ABI is exactly the syscall argument order.
    // Only exit really needs the raw syscall vector: every other libc entry
    // point goes through the host call path so guest paths get translated and
    // host FILE/heap rules apply.
    static const struct { const char *name; int number; } map[] = {
        {"_exit", 1}, {"__exit", 1},
        {NULL, 0}
    };
    for (int i = 0; map[i].name; i++)
        if (!strcmp(name, map[i].name)) return map[i].number;
    return -1;
}

// Everything else is dispatched to host libSystem through a per-image table.
// Guest pointers are host pointers only for guest RAM, so libc results that the
// guest dereferences must live in guest memory: malloc is served from a guest
// heap, and imported data symbols get a guest proxy slot holding the host value.
// Function pointers and callbacks into guest code are not supported yet.
#define KG_MAX_HOST_IMPORTS 4096
#define KG_IMPORT_PAGE 0x4000
#define KG_GUEST_HEAP_SIZE (256u << 20)
#define KG_DATA_PROXY_SIZE 0x1000

typedef enum {
    KGHostCallKind = 0,
    KGHostMallocKind,
    KGHostCallocKind,
    KGHostReallocKind,
    KGHostFreeKind,
    KGHostStrdupKind,
    KGHostDataKind,
    KGHostErrnoKind,
    KGHostAbortKind,
    KGHostTextResultKind,
    KGHostPrognameKind,
    KGHostFileKind,
    KGHostFileResultKind,
    KGHostGetoptKind,
    KGHostQsortKind,
    KGHostBsearchKind,
    KGHostTreeKind,
    KGHostTmResultKind,
    KGHostScandirKind,
    KGHostPthreadOnceKind,
    KGHostPosixSpawnKind,
    KGHostExecKind,
    KGHostFailKind,
    KGHostGetenvKind,
    KGHostPutenvKind,
    KGHostOsIdentityKind,
    KGHostStatKind,
    KGHostChownKind,
    KGHostModeKind,
    KGHostReaddirKind,
    KGHostChdirKind,
    KGHostGetcwdKind,
    KGHostAsprintfKind,
    KGHostWaitKind,
    KGHostCloseKind,
    KGHostForkKind,
    KGHostPipeKind,
    KGHostReadKind,
    KGHostReadlinkKind,
    KGHostWriteKind,
    KGHostDupKind,
    KGHostDup2Kind,
    KGHostSeekKind,
    KGHostFileSeekKind,
    KGHostFstatKind,
    KGHostIsattyKind,
    KGHostFcntlKind,
    KGHostVfprintfKind,
    KGHostPasswdKind,
    KGHostGroupKind,
    KGHostCxxNewKind,
    KGHostCxxDeleteKind,
    KGHostTlvKind,
    KGHostLconvKind,
    KGHostNopKind,
    KGHostPopenKind,
    KGHostPcloseKind,
    KGHostSelectKind,
    KGHostKillKind,
    KGHostGetaddrinfoKind,
    KGHostFreeaddrinfoKind,
    KGHostGetlineKind,
    KGHostMmapKind,
    KGHostMunmapKind,
    KGHostExecListKind,
    KGHostSetjmpKind,
    KGHostLongjmpKind,
} KGHostKind;

typedef struct {
    char name[512]; // C++ mangled imports exceed 96 characters
    void *address;
    KGHostKind kind;
    int fileArg;    // FILE* argument index, -1 when none
    int pathArg;    // guest path argument for stat/chown, -1 when none
    int bufferArg;  // result buffer for stat, -1 when none
    uint64_t guest; // proxy slot for KGHostDataKind
} KGHostImport;

static KGHostImport g_host_imports[KG_MAX_HOST_IMPORTS];
static int g_host_import_count;

static uint64_t g_errno_slot;
static uint64_t g_trampoline_page;
static int g_trampoline_count;
static uint64_t g_data_page;
static int g_data_count;

static uint8_t *g_guest_heap;
static size_t g_guest_heap_used;

static char *g_guest_progname;

// Read by KGThunk.S when entering host code.
void *g_kg_call_fn;
uint64_t g_kg_call_x8;
uint64_t g_kg_call_sp;
extern uint64_t kg_host_call_stacked(uint64_t, uint64_t, uint64_t, uint64_t,
                                     uint64_t, uint64_t, uint64_t, uint64_t);

typedef struct {
    uint64_t size;
    uint64_t magic;
} KGBlock;

#define KG_BLOCK_MAGIC 0x4b41475552414842ULL

static uint64_t g_watchDst;
static size_t g_watchSize;
static int g_watchPending;
static uint64_t g_traceBuf;
static uint64_t g_guest_qsort_page;
static uint64_t g_guest_return_stub;
static uint64_t g_prevBlockPc;
static int g_traceZeroReported;

static void *kg_guest_heap_alloc(size_t size) {
    if (!g_guest_heap) return NULL;
    size = (size + 15) & ~(size_t)15;
    if (size == 0) size = 16;
    if (g_guest_heap_used + sizeof(KGBlock) + size > KG_GUEST_HEAP_SIZE) {
        if (getenv("KG_TRACE"))
            fprintf(stderr, "guest heap full: used=%zu want=%zu\n", g_guest_heap_used, size);
        return NULL;
    }
    KGBlock *block = (KGBlock *)(g_guest_heap + g_guest_heap_used);
    g_guest_heap_used += sizeof(KGBlock) + size;
    block->size = size;
    block->magic = KG_BLOCK_MAGIC;
    if (g_watchDst && (uint64_t)(uintptr_t)(block + 1) <= g_watchDst &&
        g_watchDst < (uint64_t)(uintptr_t)(block + 1) + size)
        kg_proc_report("heap-overlap hostpid=%d ptr=%llx size=%zu used=%zu watch=%llx\n",
                       (int)getpid(),
                       (unsigned long long)(uintptr_t)(block + 1), size,
                       g_guest_heap_used, (unsigned long long)g_watchDst);
    return block + 1;
}

static int kg_guest_mapped(uint64_t address, size_t length) {
    if (!address || length == 0 || address + length < address) return 0;
    vm_address_t region = (vm_address_t)address;
    vm_size_t regionSize = 0;
    vm_region_basic_info_data_64_t info;
    mach_port_t object = MACH_PORT_NULL;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    kern_return_t kr = vm_region_64(mach_task_self(), &region, &regionSize,
                                    VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                    &count, &object);
    if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
    return kr == KERN_SUCCESS && region <= address && address + length <= region + regionSize;
}

static int kg_is_guest_heap_pointer(const void *pointer) {
    const uint8_t *bytes = pointer;
    return g_guest_heap && bytes >= g_guest_heap &&
           bytes < g_guest_heap + g_guest_heap_used;
}

static void kg_guest_free(void *pointer) {
    if (!kg_is_guest_heap_pointer(pointer)) return;
    KGBlock *block = (KGBlock *)pointer - 1;
    if (block->magic == KG_BLOCK_MAGIC) block->magic = 0; // bump heap: no reuse
}

static void *kg_guest_realloc(void *pointer, size_t size) {
    if (!pointer) return kg_guest_heap_alloc(size);
    if (size == 0) { kg_guest_free(pointer); return NULL; }
    if (!kg_is_guest_heap_pointer(pointer)) return NULL;
    KGBlock *block = (KGBlock *)pointer - 1;
    if (block->magic != KG_BLOCK_MAGIC) return NULL;
    size_t oldSize = (size_t)block->size;
    void *fresh = kg_guest_heap_alloc(size);
    if (!fresh) return NULL;
    memcpy(fresh, pointer, oldSize < size ? oldSize : size);
    kg_guest_free(pointer);
    return fresh;
}

static char *kg_guest_strdup(const char *source) {
    if (!source) return NULL;
    size_t length = strlen(source);
    char *copy = kg_guest_heap_alloc(length + 1);
    if (!copy) return NULL;
    memcpy(copy, source, length);
    copy[length] = 0;
    return copy;
}

// stdio FILE* translation. Guest code may inspect the FILE structure directly
// (gnulib's fflush wrapper reads _flags), so each host FILE gets a guest copy
// that is mirrored before and after host calls.
#define KG_FILE_PROXY_SIZE 256
#define KG_FILE_BUFFER_SIZE 4096
#define KG_MAX_FILE_PROXIES 128

typedef struct {
    uint64_t guest;
    uint64_t host;
    int noSync; // stdio streams: never copy guest state back to the host FILE
    int seqDepth; // sequential-fork depth that opened it (0 = outside a child)
    int owner;  // guest pid that created this proxy
    int serial; // fork serial at creation
    uint8_t last[KG_FILE_PROXY_SIZE]; // host snapshot after the previous call
} KGFileProxy;

static KGFileProxy g_file_proxies[KG_MAX_FILE_PROXIES];
static int g_file_proxy_count;
static int g_currentGuestPid;
static int g_currentForkSerial = 1;
static int g_seq_fork_depth;
static int g_forkSerial = 1;
static int kg_proc_owner_alive(int pid);
static int kg_file_proxy_orphaned(const KGFileProxy *proxy);
static void kg_file_proxy_collect(void);
static void kg_file_proxy_retire_sequential(int depth);

// A process may only use proxies it created, or ones inherited before its own
// fork. A proxy the parent creates after the fork overlaps the child's heap
// (both bump-allocate from the same address), and syncing it into the child
// would overwrite the child's objects.
static int kg_file_proxy_visible(const KGFileProxy *proxy) {
    return proxy->owner == g_currentGuestPid || proxy->serial < g_currentForkSerial;
}
static void kg_file_hide_vtable(void *block);
static void kg_file_sanitize_stdio(void *block) {
    // Darwin's inline getc/putc macros must take the __srget/__swbuf path
    // for shared host stdio: its buffer is not mapped in guest memory.
    int32_t zero = 0;
    memcpy((char *)block + 0x08, &zero, sizeof(zero)); // _r
    memcpy((char *)block + 0x0c, &zero, sizeof(zero)); // _w
    memcpy((char *)block + 0x28, &zero, sizeof(zero)); // _lbfsize
}

// A proxy is reachable by its owner and by any process forked after it was
// created (the visibility rule above). When the owner died and nothing younger
// is left, the host FILE can be closed and the slot reused; otherwise a process
// that exits without fclose() would leak a slot and a descriptor forever.
static uint64_t kg_file_proxy_add(void *hostFile, int useGuestBuffer) {
    if (!hostFile) return 0;
    for (int index = 0; index < g_file_proxy_count; index++)
        if (g_file_proxies[index].host == (uint64_t)(uintptr_t)hostFile &&
            kg_file_proxy_visible(&g_file_proxies[index]))
            return g_file_proxies[index].guest;
    int slot = -1;
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *candidate = &g_file_proxies[index];
        if (!kg_file_proxy_orphaned(candidate)) continue;
        slot = index;
        break;
    }
    if (slot < 0) {
        kg_file_proxy_collect();
        for (int index = 0; index < g_file_proxy_count; index++) {
            if (!kg_file_proxy_orphaned(&g_file_proxies[index])) continue;
            slot = index;
            break;
        }
    }
    if (slot < 0) {
        if (g_file_proxy_count >= KG_MAX_FILE_PROXIES) {
            if (getenv("KAGURA_FILE_TRACE"))
                kg_proc_report("file-proxy exhausted count=%d pid=%d\n",
                               g_file_proxy_count, g_currentGuestPid);
            return 0;
        }
        slot = g_file_proxy_count;
    }
    void *guest = kg_guest_heap_alloc(KG_FILE_PROXY_SIZE);
    if (!guest) return 0;
    if (slot == g_file_proxy_count) g_file_proxy_count++;
    // Guest code writes through FILE fields directly (gnulib's putc uses _p),
    // so files we open get a guest-memory stdio buffer. The process's own
    // stdin/stdout/stderr keep the host buffer: replacing it can flush pending
    // host output through a stale pointer.
    void *buffer = useGuestBuffer ? kg_guest_heap_alloc(KG_FILE_BUFFER_SIZE) : NULL;
    int buffered = -1;
    if (buffer) {
        if (getenv("KG_TRACE"))
            fprintf(stderr, "  setvbuf begin %p buffer=%p\n", hostFile, buffer);
        buffered = setvbuf((FILE *)hostFile, (char *)buffer, _IOFBF, KG_FILE_BUFFER_SIZE);
        if (getenv("KG_TRACE"))
            fprintf(stderr, "  setvbuf end %d\n", buffered);
    }
    if (getenv("KG_TRACE"))
        fprintf(stderr, "file %p setvbuf=%d buffer=%p\n", hostFile, buffered, buffer);
    if (g_watchDst && (uint64_t)(uintptr_t)guest <= g_watchDst &&
        g_watchDst < (uint64_t)(uintptr_t)guest + KG_FILE_PROXY_SIZE)
        kg_proc_report("proxy-overlap host=%p guest=%p watch=%llx used=%zu\n",
                       hostFile, guest, (unsigned long long)g_watchDst, g_guest_heap_used);
    memcpy(guest, hostFile, KG_FILE_PROXY_SIZE);
    kg_file_hide_vtable(guest);
    if (!useGuestBuffer) kg_file_sanitize_stdio(guest);
    KGFileProxy *proxy = &g_file_proxies[slot];
    proxy->guest = (uint64_t)(uintptr_t)guest;
    proxy->host = (uint64_t)(uintptr_t)hostFile;
    proxy->noSync = !useGuestBuffer;
    proxy->seqDepth = g_seq_fork_depth;
    proxy->owner = g_currentGuestPid;
    proxy->serial = g_forkSerial;
    memcpy(proxy->last, hostFile, KG_FILE_PROXY_SIZE);
    kg_file_hide_vtable(proxy->last);
    return (uint64_t)(uintptr_t)guest;
}

// Never hand guest memory to libc as a FILE: a stray pointer into a guest
// copy of __sF would make fflush/printf jump through NULL function pointers.
extern FILE __sF[];
static void *kg_file_host(uint64_t guestFile) {
    if (!guestFile) return NULL;
    for (int index = 0; index < g_file_proxy_count; index++)
        if (g_file_proxies[index].guest == guestFile &&
            kg_file_proxy_visible(&g_file_proxies[index]))
            return (void *)(uintptr_t)g_file_proxies[index].host;
    if (getenv("KAGURA_FILE_TRACE")) {
        int owner = -1, serial = -1;
        for (int index = 0; index < g_file_proxy_count; index++)
            if (g_file_proxies[index].guest == guestFile) {
                owner = g_file_proxies[index].owner;
                serial = g_file_proxies[index].serial;
            }
        if (owner >= 0)
            kg_proc_report("file-invisible guest=%llx owner=%d serial=%d cur=%d/%d\n",
                           (unsigned long long)guestFile, owner, serial,
                           g_currentGuestPid, g_currentForkSerial);
    }
    FILE *pointer = (FILE *)(uintptr_t)guestFile;
    if (pointer == stdin || pointer == stdout || pointer == stderr) return pointer;
    if (pointer >= &__sF[0] && pointer < &__sF[20]) return pointer;
    return NULL;
}

// The stdio function table holds host addresses. Guest code may inspect the
// FILE (gnulib reads _flags) and gnutls' fseeko fallback calls _seek directly;
// a host address there cannot be translated as guest code. Guest I/O goes
// through our shims, which use the host FILE, so hide the table and let callers
// take their NULL fallbacks.
#define KG_FILE_VTABLE_WORD(word) \
    ((word) == 0x38 / 8 || (word) == 0x40 / 8 || (word) == 0x48 / 8 || (word) == 0x50 / 8)

static void kg_file_hide_vtable(void *block) {
    if (!block) return;
    uint64_t *words = (uint64_t *)block;
    words[0x38 / 8] = 0; // _close
    words[0x40 / 8] = 0; // _read
    words[0x48 / 8] = 0; // _seek
    words[0x50 / 8] = 0; // _write
}

// Merge only the words the guest changed since the last host snapshot. Copying
// the whole structure back would rewind fields the host advanced (notably _p and
// _w after buffered output), silently discarding buffered bytes.
static void kg_file_sync_to_host(void) {
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_file_proxy_visible(proxy)) continue;
        if (proxy->noSync || !proxy->host) continue;
        // The host streams are shared by every emulated process; copying a
        // guest's struct view over them can clobber libc's internal pointers.
        if ((FILE *)(uintptr_t)proxy->host == stdin ||
            (FILE *)(uintptr_t)proxy->host == stdout ||
            (FILE *)(uintptr_t)proxy->host == stderr)
            continue;
        uint64_t *guest = (uint64_t *)(uintptr_t)proxy->guest;
        uint64_t *host = (uint64_t *)(uintptr_t)proxy->host;
        uint64_t *last = (uint64_t *)(uintptr_t)proxy->last;
        for (size_t word = 0; word < KG_FILE_PROXY_SIZE / sizeof(uint64_t); word++)
            if (!KG_FILE_VTABLE_WORD(word) && guest[word] != last[word])
                host[word] = guest[word];
    }
}

static void kg_file_sync_from_host(void) {
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_file_proxy_visible(proxy)) continue;
        if (!proxy->host || !proxy->guest) continue; // retired by fclose
        if (g_watchDst && proxy->guest <= g_watchDst &&
            g_watchDst < proxy->guest + KG_FILE_PROXY_SIZE)
            kg_proc_report("proxy-sync-overlap guest=%llx watch=%llx host=%llx\n",
                           (unsigned long long)proxy->guest,
                           (unsigned long long)g_watchDst,
                           (unsigned long long)proxy->host);
        memcpy((void *)(uintptr_t)proxy->guest, (void *)(uintptr_t)proxy->host,
               KG_FILE_PROXY_SIZE);
        memcpy(proxy->last, (void *)(uintptr_t)proxy->host, KG_FILE_PROXY_SIZE);
        kg_file_hide_vtable((void *)(uintptr_t)proxy->guest);
        if (proxy->noSync) kg_file_sanitize_stdio((void *)(uintptr_t)proxy->guest);
        kg_file_hide_vtable(proxy->last);
    }
}

static int kg_file_arg_index(const char *name) {
    static const struct { const char *name; int fileArg; } table[] = {
        {"_fprintf", 0}, {"_vfprintf", 0}, {"_fscanf", 0}, {"_vfscanf", 0},
        {"_fputs", 1}, {"_fputc", 1}, {"_putc", 1}, {"_putc_unlocked", 1},
        {"_fputwc", 1}, {"_fputws", 1},
        {"_fgetc", 0}, {"_getc", 0}, {"_getc_unlocked", 0}, {"_fgetwc", 0},
        {"_fgets", 2}, {"_fread", 3}, {"_fwrite", 3},
        {"_fclose", 0}, {"_fflush", 0}, {"_fileno", 0}, {"_fseek", 0},
        {"_fseeko", 0}, {"_ftell", 0}, {"_ftello", 0}, {"_rewind", 0},
        {"_feof", 0}, {"_ferror", 0}, {"_clearerr", 0}, {"_setvbuf", 0},
        {"_setbuf", 0}, {"_fpurge", 0}, {"_flockfile", 0}, {"_funlockfile", 0},
        {"_fgetpos", 0}, {"_fsetpos", 0}, {"_fwprintf", 0},
        {"___swbuf", 1}, {"___srget", 0}, {"_freopen", 2}, {"_pclose", 0},
        {"_fwide", 0}, {"_fread_unlocked", 3}, {"_fwrite_unlocked", 3},
        {NULL, -1}
    };
    for (int index = 0; table[index].name; index++)
        if (!strcmp(name, table[index].name)) return table[index].fileArg;
    return -1;
}

static int kg_file_result_function(const char *name) {
    return !strcmp(name, "_fopen") || !strcmp(name, "_freopen") ||
           !strcmp(name, "_fdopen") || !strcmp(name, "_popen") ||
           !strcmp(name, "_tmpfile") || !strcmp(name, "_fmemopen") ||
           !strcmp(name, "_open_memstream") || !strcmp(name, "_funopen");
}

static const char *kg_host_query_name(const char *name) {
    // Mach-O imports carry the C symbol's leading underscore ("_write");
    // dlsym takes the source-level name ("write"). Some Darwin variants also
    // carry a "$DARWIN_EXTSN" suffix that is not part of the symbol.
    return name[0] == '_' ? name + 1 : name;
}

// Copy of the import name without the "$..." suffix, used for kind lookup.
static const char *kg_normalized_name(const char *name, char *buffer, size_t size) {
    size_t length = strlen(name);
    // Only ABI suffixes ($UNIX2003, $INODE64, ...) are stripped; an
    // Objective-C class import is _OBJC_CLASS_$_Name and keeps its '$'.
    const char *dollar = strchr(name, '$');
    if (dollar && dollar[1] != '_') length = (size_t)(dollar - name);
    if (length >= size) length = size - 1;
    memcpy(buffer, name, length);
    buffer[length] = 0;
    return buffer;
}

// dlsym cannot say whether a symbol is code or data. Walk the owning image's
// segments: an executable segment means "call it", anything else means "read
// the variable" (e.g. __stdoutp, _environ, __DefaultRuneLocale).
static void kg_host_symbol_info(void *address, int *executable, size_t *extent) {
    *executable = 0;
    *extent = sizeof(uint64_t);
    Dl_info info;
    if (!dladdr(address, &info) || !info.dli_fbase) return;
    const struct mach_header_64 *header = (const struct mach_header_64 *)info.dli_fbase;
    if (header->magic != MH_MAGIC_64) return;
    const struct load_command *command = (const void *)(header + 1);
    uintptr_t slide = 0;
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const void *)command;
            if (!strcmp(segment->segname, "__TEXT")) {
                slide = (uintptr_t)info.dli_fbase - (uintptr_t)segment->vmaddr;
                break;
            }
        }
        command = (const void *)((const uint8_t *)command + command->cmdsize);
    }
    command = (const void *)(header + 1);
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const void *)command;
            uintptr_t start = (uintptr_t)segment->vmaddr + slide;
            uintptr_t end = start + (uintptr_t)segment->vmsize;
            if ((uintptr_t)address >= start && (uintptr_t)address < end) {
                *executable = (segment->initprot & VM_PROT_EXECUTE) != 0;
                *extent = (size_t)(end - (uintptr_t)address);
                return;
            }
        }
        command = (const void *)((const uint8_t *)command + command->cmdsize);
    }
}

// Stubs for imports that have no host implementation but are harmless to
// neutralise. libintl is part of the Procursus bootstrap; msgid-returning
// stubs keep English messages working. Constructors/atexit are not run yet.
static uint64_t kg_stub_return_first(uint64_t first, uint64_t second, uint64_t third,
                                     uint64_t fourth, uint64_t fifth, uint64_t sixth,
                                     uint64_t seventh, uint64_t eighth) {
    (void)second; (void)third; (void)fourth; (void)fifth; (void)sixth;
    (void)seventh; (void)eighth;
    return first;
}

static uint64_t kg_stub_dgettext(uint64_t domain, uint64_t msgid, uint64_t third,
                                 uint64_t fourth, uint64_t fifth, uint64_t sixth,
                                 uint64_t seventh, uint64_t eighth) {
    (void)domain; (void)third; (void)fourth; (void)fifth; (void)sixth;
    (void)seventh; (void)eighth;
    return msgid;
}

static uint64_t kg_stub_dngettext(uint64_t domain, uint64_t singular, uint64_t plural,
                                  uint64_t count, uint64_t fifth, uint64_t sixth,
                                  uint64_t seventh, uint64_t eighth) {
    (void)domain; (void)fifth; (void)sixth; (void)seventh; (void)eighth;
    return count == 1 ? singular : plural;
}

static uint64_t kg_stub_zero(uint64_t first, uint64_t second, uint64_t third,
                             uint64_t fourth, uint64_t fifth, uint64_t sixth,
                             uint64_t seventh, uint64_t eighth) {
    (void)first; (void)second; (void)third; (void)fourth; (void)fifth;
    (void)sixth; (void)seventh; (void)eighth;
    return 0;
}

static void *kg_host_stub(const char *name) {
    static const struct { const char *name; void *function; } stubs[] = {
        {"_libintl_gettext", (void *)kg_stub_return_first},
        {"_libintl_dgettext", (void *)kg_stub_dgettext},
        {"_libintl_dcgettext", (void *)kg_stub_dgettext},
        {"_libintl_ngettext", (void *)kg_stub_dgettext},
        {"_libintl_dngettext", (void *)kg_stub_dngettext},
        {"_libintl_bindtextdomain", (void *)kg_stub_zero},
        {"_libintl_textdomain", (void *)kg_stub_zero},
        {"_libintl_bind_textdomain_codeset", (void *)kg_stub_zero},
        {"_libintl_setlocale", (void *)setlocale},
        // CoreFoundation asks cfprefsd for preferences during locale setup,
        // which blocks in a JIT-debugged process. Returning "no value" is the
        // documented fallback and keeps locale initialisation local.
        {"_CFPreferencesCopyAppValue", (void *)kg_stub_zero},
        {"_CFPreferencesCopyValue", (void *)kg_stub_zero},
        {"_CFPreferencesGetAppBooleanValue", (void *)kg_stub_zero},
        {"_CFPreferencesGetAppIntegerValue", (void *)kg_stub_zero},
        {"_CFPreferencesSetAppValue", (void *)kg_stub_zero},
        {"_CFPreferencesAppSynchronize", (void *)kg_stub_return_first},
        {"_ie_execvp", (void *)kg_stub_zero},
        {"_ie_execv", (void *)kg_stub_zero},
        {"_ie_execlp", (void *)kg_stub_zero},
        {"_ie_execl", (void *)kg_stub_zero},
        {"_ie_system", (void *)kg_stub_zero},
        {"_ie_popen", (void *)kg_stub_zero},
        {"_ie_pclose", (void *)kg_stub_zero},
        {"_setjmp", (void *)kg_stub_zero},
        {"__setjmp", (void *)kg_stub_zero},
        {"_sigsetjmp", (void *)kg_stub_zero},
        {"_longjmp", (void *)kg_stub_zero},
        {"__longjmp", (void *)kg_stub_zero},
        {"_siglongjmp", (void *)kg_stub_zero},
        {"_atexit", (void *)kg_stub_zero},
        {"___cxa_atexit", (void *)kg_stub_zero},
        // Thread-local destructors would be guest pointers registered with
        // dyld, which calls them natively at exit (sp=0) and crashes.
        {"__tlv_atexit", (void *)kg_stub_zero},
        {"___cxa_thread_atexit", (void *)kg_stub_zero},
        {"___cxa_thread_atexit_impl", (void *)kg_stub_zero},
        {NULL, NULL}
    };
    for (int index = 0; stubs[index].name; index++)
        if (!strcmp(name, stubs[index].name)) return stubs[index].function;
    return NULL;
}

static KGHostKind kg_host_kind(const char *name) {
    // C++ allocation operators must come from the guest heap: the guest cannot
    // read or write host memory (Henge only maps the RAM regions).
    if (!strncmp(name, "__Znw", 5) || !strncmp(name, "__Zna", 5)) return KGHostCxxNewKind;
    if (!strncmp(name, "__Zdl", 5) || !strncmp(name, "__Zda", 5)) return KGHostCxxDeleteKind;
    if (!strcmp(name, "__tlv_bootstrap")) return KGHostTlvKind;
    // A leaf stack probe: must not clobber x0..x7 (callers keep live values in
    // them), and guest RAM is already backed by host memory.
    if (!strcmp(name, "___chkstk_darwin")) return KGHostNopKind;
    if (!strcmp(name, "_localeconv") || !strcmp(name, "_localeconv_l"))
        return KGHostLconvKind;
    if (!strcmp(name, "_malloc") || !strcmp(name, "_valloc")) return KGHostMallocKind;
    if (!strcmp(name, "_calloc")) return KGHostCallocKind;
    if (!strcmp(name, "_realloc") || !strcmp(name, "_reallocf")) return KGHostReallocKind;
    if (!strcmp(name, "_free")) return KGHostFreeKind;
    if (!strcmp(name, "_strdup") || !strcmp(name, "_strndup")) return KGHostStrdupKind;
    if (!strcmp(name, "___error") || !strcmp(name, "__error")) return KGHostErrnoKind;
    // Functions that return a pointer to host-owned text. The guest may read it
    // directly, so the result is copied into the guest heap.
    if (!strcmp(name, "_getenv") || !strcmp(name, "_secure_getenv"))
        return KGHostGetenvKind;
    if (!strcmp(name, "_putenv")) return KGHostPutenvKind;
    if (!strcmp(name, "_strerror") || !strcmp(name, "_strsignal") ||
        !strcmp(name, "_setlocale") || !strcmp(name, "_nl_langinfo") ||
        !strcmp(name, "_locale_charset") || !strcmp(name, "_getlogin") ||
        !strcmp(name, "_ctermid") || !strcmp(name, "_ttyname") ||
        !strcmp(name, "_basename") ||
        !strcmp(name, "_dirname") || !strcmp(name, "_libintl_setlocale") ||
        !strcmp(name, "_querylocale"))
        return KGHostTextResultKind;
    // Never let guest code kill the host app.
    if (!strcmp(name, "_abort") || !strcmp(name, "___assert_rtn") ||
        !strcmp(name, "___stack_chk_fail"))
        return KGHostAbortKind;
    // gmtime/localtime hand back a pointer into the host's static buffer; the
    // guest cannot dereference host memory, so copy the struct tm into it.
    if (!strcmp(name, "_gmtime") || !strcmp(name, "_localtime"))
        return KGHostTmResultKind;
    if (!strcmp(name, "_asctime") || !strcmp(name, "_ctime"))
        return KGHostTextResultKind;
    if (!strcmp(name, "_getprogname")) return KGHostPrognameKind;
    // A rootless bootstrap behaves as root: report uid/gid 0 and record chown.
    if (!strcmp(name, "_getuid") || !strcmp(name, "_geteuid") ||
        !strcmp(name, "_getgid") || !strcmp(name, "_getegid") ||
        !strcmp(name, "_setuid") || !strcmp(name, "_seteuid") ||
        !strcmp(name, "_setgid") || !strcmp(name, "_setegid") ||
        !strcmp(name, "_setreuid") || !strcmp(name, "_setregid"))
        return KGHostOsIdentityKind;
    if (!strcmp(name, "_readdir")) return KGHostReaddirKind;
    if (!strcmp(name, "_chdir")) return KGHostChdirKind;
    if (!strcmp(name, "_asprintf") || !strcmp(name, "_vasprintf"))
        return KGHostAsprintfKind;
    if (!strcmp(name, "_getcwd")) return KGHostGetcwdKind;
    if (!strcmp(name, "_stat") || !strcmp(name, "_stat64") ||
        !strcmp(name, "_lstat") || !strcmp(name, "_lstat64") ||
        !strcmp(name, "_fstat") || !strcmp(name, "_fstat64") ||
        !strcmp(name, "_fstatat") || !strcmp(name, "_fstatat64"))
        return KGHostStatKind;
    if (!strcmp(name, "_chmod") || !strcmp(name, "_fchmod") ||
        !strcmp(name, "_fchmodat") || !strcmp(name, "_mkdir") ||
        !strcmp(name, "_mkdirat"))
        return KGHostModeKind;
    if (!strcmp(name, "_chown") || !strcmp(name, "_lchown") ||
        !strcmp(name, "_fchownat") || !strcmp(name, "_fchown"))
        return KGHostChownKind;
    if (!strcmp(name, "_getopt") || !strcmp(name, "_getopt_long") ||
        !strcmp(name, "_getopt_long_only"))
        return KGHostGetoptKind;
    if (!strcmp(name, "_qsort")) return KGHostQsortKind;
    if (!strcmp(name, "_bsearch")) return KGHostBsearchKind;
    // The tsearch family compares through a callback; the host version would
    // run a guest comparator as native code.
    if (!strcmp(name, "_tsearch") || !strcmp(name, "_tfind") ||
        !strcmp(name, "_tdelete") || !strcmp(name, "_twalk"))
        return KGHostTreeKind;
    if (getenv("KAGURA_IMPORT_TRACE") && strstr(name, "search"))
        kg_proc_report("import-name=[%s] pid=%d\n", name, g_currentGuestPid);
    if (!strcmp(name, "_pthread_once"))
        return KGHostPthreadOnceKind;
    if (!strcmp(name, "_scandir") || !strcmp(name, "_scandir_b"))
        return KGHostScandirKind;
    if (!strcmp(name, "_execv") || !strcmp(name, "_execvp") ||
        !strcmp(name, "_execve") || !strcmp(name, "_execvP") ||
        !strcmp(name, "_ie_execv") || !strcmp(name, "_ie_execvp") ||
        !strcmp(name, "_ie_execve")) {
        if (getenv("KAGURA_READ_DUMP"))
            kg_proc_report("import exec -> %s pid=%d\n", name, g_currentGuestPid);
        return KGHostExecKind;
    }
    // libiosexec's wrappers route through posix_spawn; intercept them so the
    // guest binary is executed by this runtime instead.
    if (!strcmp(name, "_ie_execvp") || !strcmp(name, "_ie_execv"))
        return KGHostExecKind;
    if (!strcmp(name, "_setjmp") || !strcmp(name, "__setjmp") ||
        !strcmp(name, "_sigsetjmp"))
        return KGHostSetjmpKind;
    if (!strcmp(name, "_longjmp") || !strcmp(name, "__longjmp") ||
        !strcmp(name, "_siglongjmp"))
        return KGHostLongjmpKind;
    if (!strcmp(name, "_ie_execlp") || !strcmp(name, "_ie_execl"))
        return KGHostExecListKind;
    if (!strcmp(name, "_fork") || !strcmp(name, "_vfork")) return KGHostForkKind;
    if (!strcmp(name, "_waitpid") || !strcmp(name, "_wait") ||
        !strcmp(name, "_wait3") || !strcmp(name, "_wait4"))
        return KGHostWaitKind;
    if (!strcmp(name, "_close")) return KGHostCloseKind;
    if (!strcmp(name, "_pipe")) return KGHostPipeKind;
    if (!strcmp(name, "_read")) return KGHostReadKind;
    if (!strcmp(name, "_readlink") || !strcmp(name, "_readlinkat")) return KGHostReadlinkKind;
    if (!strcmp(name, "_write")) return KGHostWriteKind;
    if (!strcmp(name, "_dup")) return KGHostDupKind;
    if (!strcmp(name, "_dup2")) return KGHostDup2Kind;
    // lseek's second argument is off_t, so a guest caller puts it in x1. A
    // plain host call would read the low 32 bits (a 64-bit offset would be
    // truncated) and lose the descriptor mapping.
    if (!strcmp(name, "_lseek")) return KGHostSeekKind;
    // FILE-position calls take a FILE*, which belongs to the host, and a 64-bit
    // offset in a register. The plain host call would read the offset's low
    // 32 bits (dpkg-split's 60-byte ar header seek became 60 << 32).
    if (!strcmp(name, "_fseeko") || !strcmp(name, "_fseeko64") ||
        !strcmp(name, "_ftello") || !strcmp(name, "_ftello64") ||
        !strcmp(name, "_fgetpos") || !strcmp(name, "_fsetpos"))
        return KGHostFileSeekKind;
    if (!strcmp(name, "_fstat") || !strcmp(name, "_fstat64")) return KGHostFstatKind;
    if (!strcmp(name, "_isatty")) return KGHostIsattyKind;
    if (!strcmp(name, "_fcntl")) return KGHostFcntlKind;
    if (!strcmp(name, "_vfprintf")) return KGHostVfprintfKind;
    if (!strcmp(name, "_getpwuid") || !strcmp(name, "_getpwnam") ||
        !strcmp(name, "_getpwent"))
        return KGHostPasswdKind;
    if (!strcmp(name, "_getgrgid") || !strcmp(name, "_getgrnam") ||
        !strcmp(name, "_getgrent"))
        return KGHostGroupKind;
    if (!strcmp(name, "_select") || !strcmp(name, "_pselect")) return KGHostSelectKind;
    if (!strcmp(name, "_kill")) return KGHostKillKind;
    if (!strcmp(name, "_getaddrinfo")) return KGHostGetaddrinfoKind;
    if (!strcmp(name, "_getline") || !strcmp(name, "_getdelim"))
        return KGHostGetlineKind;
    if (!strcmp(name, "_mmap")) return KGHostMmapKind;
    if (!strcmp(name, "_munmap") || !strcmp(name, "_mprotect") ||
        !strcmp(name, "_msync") || !strcmp(name, "_madvise"))
        return KGHostMunmapKind;
    if (!strcmp(name, "_freeaddrinfo")) return KGHostFreeaddrinfoKind;
    if (!strcmp(name, "_popen")) return KGHostPopenKind;
    if (!strcmp(name, "_pclose")) return KGHostPcloseKind;
    if (!strcmp(name, "_posix_spawn") || !strcmp(name, "_posix_spawnp"))
        return KGHostPosixSpawnKind;
    if (!strcmp(name, "_ie_system") || !strcmp(name, "_system") ||
        !strcmp(name, "_ie_popen") || !strcmp(name, "_ie_pclose")) {
        if (getenv("KAGURA_READ_DUMP"))
            kg_proc_report("import fail -> %s pid=%d\n", name, g_currentGuestPid);
        return KGHostFailKind;
    }
    if (getenv("KAGURA_READ_DUMP") && (strstr(name, "exec") || strstr(name, "spawn")))
        fprintf(stderr, "import call -> %s\n", name);
    return KGHostCallKind;
}

// getopt keeps its state in imported globals. The guest holds copies (data
// proxies), so mirror them around each getopt call.
static void kg_getopt_sync(int toHost) {
    static const struct { const char *name; size_t size; } variables[] = {
        {"_optarg", sizeof(uint64_t)},
        {"_optind", sizeof(int)},
        {"_opterr", sizeof(int)},
        {"_optopt", sizeof(int)},
        {NULL, 0}
    };
    for (int index = 0; index < g_host_import_count; index++) {
        KGHostImport *entry = &g_host_imports[index];
        for (int variable = 0; variables[variable].name; variable++) {
            if (strcmp(entry->name, variables[variable].name)) continue;
            if (entry->kind != KGHostDataKind || !entry->guest) break;
            void *guest = (void *)(uintptr_t)entry->guest;
            if (toHost) memcpy(entry->address, guest, variables[variable].size);
            else memcpy(guest, entry->address, variables[variable].size);
            if (getenv("KG_TRACE") && !strcmp(entry->name, "_optind"))
                fprintf(stderr, "optind %s host=%d guest=%d\n", toHost ? "to-host" : "to-guest",
                        *(int *)entry->address, *(int *)guest);
            break;
        }
    }
}

// readdir returns a host struct dirent*, which the guest cannot read. Copy it
// into a per-directory guest buffer and hand that out instead.
typedef struct {
    uint64_t directory;
    uint64_t buffer;
} KGDirectory;

static KGDirectory g_directories[64];
static int g_directory_count;

static uint64_t kg_directory_buffer(uint64_t directory) {
    for (int index = 0; index < g_directory_count; index++)
        if (g_directories[index].directory == directory)
            return g_directories[index].buffer;
    if (g_directory_count >= 64) return 0;
    void *buffer = kg_guest_heap_alloc(sizeof(struct dirent));
    if (!buffer) return 0;
    g_directories[g_directory_count].directory = directory;
    g_directories[g_directory_count].buffer = (uint64_t)(uintptr_t)buffer;
    g_directory_count++;
    return (uint64_t)(uintptr_t)buffer;
}

// ---------------------------------------------------------------------------
// Virtual ownership (fakeroot style): the app runs as uid 501, so chown can
// never take effect. Record the requested ids and report them from stat().
// ---------------------------------------------------------------------------

typedef struct {
    char path[KG_PATH_MAX];
    uint32_t uid;
    uint32_t gid;
} KGOwner;

static KGOwner *g_owners;
static int g_owner_count;
static int g_owner_capacity;
static char g_owner_db[PATH_MAX];
static int g_owner_loaded;

static const char *kg_owner_key(const char *guestPath, char *buffer, size_t size) {
    if (!guestPath) return NULL;
    const char *key = guestPath;
    if (!strncmp(key, "/var/jb/", 8)) key += 8;
    else if (!strcmp(key, "/var/jb")) key = "";
    else if (key[0] == '/') key++;
    snprintf(buffer, size, "%s", key);
    return buffer;
}

static void kg_owner_load(void) {
    if (g_owner_loaded) return;
    g_owner_loaded = 1;
    if (!g_guest_root[0]) return;
    snprintf(g_owner_db, sizeof(g_owner_db), "%s/Library/KAGURA/ownership.tsv", g_guest_root);
    FILE *file = fopen(g_owner_db, "r");
    if (!file) return;
    char line[KG_PATH_MAX + 64];
    while (fgets(line, sizeof(line), file)) {
        unsigned uid = 0, gid = 0;
        char path[KG_PATH_MAX];
        if (sscanf(line, "%u\t%u\t%511[^\n]", &uid, &gid, path) != 3) continue;
        if (g_owner_count == g_owner_capacity) {
            int capacity = g_owner_capacity ? g_owner_capacity * 2 : 256;
            KGOwner *grown = realloc(g_owners, (size_t)capacity * sizeof(KGOwner));
            if (!grown) break;
            g_owners = grown;
            g_owner_capacity = capacity;
        }
        KGOwner *owner = &g_owners[g_owner_count++];
        snprintf(owner->path, sizeof(owner->path), "%s", path);
        owner->uid = uid;
        owner->gid = gid;
    }
    fclose(file);
}

static void kg_owner_save(const char *key, uint32_t uid, uint32_t gid) {
    if (!g_owner_db[0]) return;
    char directory[PATH_MAX];
    snprintf(directory, sizeof(directory), "%s/Library/KAGURA", g_guest_root);
    mkdir(directory, 0755);
    FILE *file = fopen(g_owner_db, "a");
    if (!file) return;
    fprintf(file, "%u\t%u\t%s\n", uid, gid, key);
    fclose(file);
}

static void kg_owner_set(const char *guestPath, uint32_t uid, uint32_t gid) {
    char key[KG_PATH_MAX];
    if (!kg_owner_key(guestPath, key, sizeof(key)) || !key[0]) return;
    kg_owner_load();
    for (int index = g_owner_count - 1; index >= 0; index--) {
        if (strcmp(g_owners[index].path, key)) continue;
        g_owners[index].uid = uid;
        g_owners[index].gid = gid;
        kg_owner_save(key, uid, gid);
        return;
    }
    if (g_owner_count == g_owner_capacity) {
        int capacity = g_owner_capacity ? g_owner_capacity * 2 : 256;
        KGOwner *grown = realloc(g_owners, (size_t)capacity * sizeof(KGOwner));
        if (!grown) return;
        g_owners = grown;
        g_owner_capacity = capacity;
    }
    KGOwner *owner = &g_owners[g_owner_count++];
    snprintf(owner->path, sizeof(owner->path), "%s", key);
    owner->uid = uid;
    owner->gid = gid;
    kg_owner_save(key, uid, gid);
}

static int kg_owner_get(const char *guestPath, uint32_t *uid, uint32_t *gid) {
    char key[KG_PATH_MAX];
    if (!kg_owner_key(guestPath, key, sizeof(key)) || !key[0]) return 0;
    kg_owner_load();
    for (int index = g_owner_count - 1; index >= 0; index--) {
        if (strcmp(g_owners[index].path, key)) continue;
        *uid = g_owners[index].uid;
        *gid = g_owners[index].gid;
        return 1;
    }
    return 0;
}

// Virtual file modes (the same fakeroot idea as ownership above). The app runs
// as uid 501, so a file the guest made read-only (dpkg extracts with mode 0444)
// can never be reopened for writing by its owner, while a root process could.
// Host copies therefore keep S_IRUSR|S_IWUSR (and S_IXUSR when the guest mode
// allows execution, which is what the kernel checks for root), and the mode the
// guest asked for is recorded per inode and reported back from stat().
typedef struct {
    dev_t dev;
    ino_t ino;
    mode_t mode;
} KGMode;

#define KG_MAX_MODES 4096
static KGMode g_modes[KG_MAX_MODES];
static int g_mode_count;
static int g_mode_next;

static mode_t kg_host_mode(mode_t mode) {
    mode_t host = mode & 07777;
    host |= S_IRUSR | S_IWUSR;
    if (host & 0111) host |= S_IXUSR;
    return host;
}

static void kg_mode_record(dev_t dev, ino_t ino, mode_t mode) {
    for (int index = 0; index < g_mode_count; index++) {
        if (g_modes[index].dev != dev || g_modes[index].ino != ino) continue;
        g_modes[index].mode = mode;
        return;
    }
    int slot = g_mode_count < KG_MAX_MODES ? g_mode_count++ : g_mode_next;
    g_mode_next = (slot + 1) % KG_MAX_MODES;
    g_modes[slot].dev = dev;
    g_modes[slot].ino = ino;
    g_modes[slot].mode = mode;
}

static int kg_mode_lookup(dev_t dev, ino_t ino, mode_t *mode) {
    for (int index = 0; index < g_mode_count; index++) {
        if (g_modes[index].dev != dev || g_modes[index].ino != ino) continue;
        *mode = g_modes[index].mode;
        return 1;
    }
    return 0;
}

static int kg_host_import(const char *name) {
    char normalized[512];
    const char *key = kg_normalized_name(name, normalized, sizeof(normalized));
    for (int index = 0; index < g_host_import_count; index++)
        if (!strcmp(g_host_imports[index].name, key)) return index;
    if (g_host_import_count >= KG_MAX_HOST_IMPORTS) {
        if (getenv("KG_TRACE"))
            fprintf(stderr, "host import table full at %d\n", g_host_import_count);
        return -1;
    }
    // Stubs take precedence: atexit would register a guest pointer with host
    // libc, and abort would kill KAGURA instead of the guest.
    void *address = kg_host_stub(key);
    const char *query = kg_host_query_name(key);
    // Objective-C class imports are not dlsym-able; the class pointer has to
    // come from the runtime and live somewhere stable for a data proxy.
    if (!address && !strncmp(query, "OBJC_CLASS_$_", 13)) {
        Class cls = objc_getClass(query + 13);
        if (cls) {
            static void *classSlots[256];
            static int classSlotCount;
            if (classSlotCount < 256) {
                classSlots[classSlotCount] = (void *)cls;
                address = &classSlots[classSlotCount++];
            }
        }
    }
    if (!address && !strncmp(query, "OBJC_METACLASS_$_", 17)) {
        Class cls = objc_getClass(query + 17);
        if (cls) {
            static void *metaSlots[256];
            static int metaSlotCount;
            if (metaSlotCount < 256) {
                metaSlots[metaSlotCount] = (void *)object_getClass(cls);
                address = &metaSlots[metaSlotCount++];
            }
        }
    }
    if (!address) address = dlsym(RTLD_DEFAULT, query);
    // Procursus PCRE2 can import this optional SLJIT hook even when the caller
    // only uses the interpreter. Do not pretend JIT permission changes work:
    // if invoked, terminate the guest instead of running unprotected code.
    if (!address && !strcmp(key, "_SLJIT_UPDATE_WX_FLAGS"))
        address = (void *)(uintptr_t)&abort;
    if (!address) {
        // zlib-ng namespaces its API (zng_gzread); the host zlib has the
        // unnamespaced equivalents with a compatible ABI.
        if (!strncmp(query, "zng_", 4)) {
            address = dlsym(RTLD_DEFAULT, query + 4);
            if (!address) {
                dlopen("/usr/lib/libz.1.dylib", RTLD_LAZY | RTLD_GLOBAL);
                address = dlsym(RTLD_DEFAULT, query + 4);
            }
        }
    }
    if (!address) {
        // A few system libraries are not linked by KAGURA but are in the shared
        // cache; open them on demand so their symbols resolve.
        static const char *libraries[] = {
            "/usr/lib/libz.1.dylib", "/usr/lib/libbz2.1.0.dylib",
            "/usr/lib/libiconv.2.dylib", "/usr/lib/libcharset.1.dylib", NULL
        };
        for (int index = 0; libraries[index]; index++) {
            dlopen(libraries[index], RTLD_LAZY | RTLD_GLOBAL);
            address = dlsym(RTLD_DEFAULT, query);
            if (!address && !strncmp(query, "zng_", 4))
                address = dlsym(RTLD_DEFAULT, query + 4);
            if (address) break;
        }
    }
    if (!address) {
        if (getenv("KG_TRACE"))
            fprintf(stderr, "dlsym miss for \"%s\" (query \"%s\")\n", key, query);
        return -1;
    }
    KGHostImport *entry = &g_host_imports[g_host_import_count];
    snprintf(entry->name, sizeof(entry->name), "%s", key);
    entry->address = address;
    entry->kind = kg_host_kind(key);
    if (!strcmp(key, "_SLJIT_UPDATE_WX_FLAGS")) entry->kind = KGHostAbortKind;
    entry->fileArg = kg_file_arg_index(key);
    entry->pathArg = -1;
    entry->bufferArg = -1;
    if (entry->kind == KGHostChownKind) {
        if (!strcmp(key, "_fchownat")) { entry->pathArg = 1; }
        else if (!strcmp(key, "_fchown")) { entry->pathArg = -1; }
        else { entry->pathArg = 0; }
    } else if (entry->kind == KGHostStatKind) {
        if (!strcmp(key, "_fstatat") || !strcmp(key, "_fstatat64")) {
            entry->pathArg = 1; entry->bufferArg = 2;
        } else if (!strcmp(key, "_fstat") || !strcmp(key, "_fstat64")) {
            entry->pathArg = -1; entry->bufferArg = 1;
        } else {
            entry->pathArg = 0; entry->bufferArg = 1;
        }
    } else if (entry->kind == KGHostModeKind) {
        if (!strcmp(key, "_chmod") || !strcmp(key, "_mkdir")) { entry->pathArg = 0; }
        else if (!strcmp(key, "_fchmod")) { entry->pathArg = -1; }
        else { entry->pathArg = 1; }
    }
    if (entry->kind == KGHostCallKind) {
        if (entry->fileArg >= 0) entry->kind = KGHostFileKind;
        else if (kg_file_result_function(key)) entry->kind = KGHostFileResultKind;
    }
    entry->guest = 0;
    return g_host_import_count++;
}

// Guest-side import trampolines. A direct branch to a host libc address would
// be translated as guest code, so each import gets a tiny `mov x16,#sel; svc;
// ret` in guest RAM; the host syscall hook services it.
enum { KG_SVC_SYSCALL = 0x80, KG_SVC_HOST_CALL = 0x81 };

static uint64_t kg_make_trampoline(uint32_t selector, uint32_t svc,
                                   char *error, size_t errorSize) {
    if (g_trampoline_count >= KG_IMPORT_PAGE / 12) {
        kg_fail(error, errorSize, "trampoline page full");
        return 0;
    }
    uint64_t slot = g_trampoline_page + (uint64_t)g_trampoline_count++ * 12;
    uint32_t code[3] = {
        0xD2800000u | (selector << 5) | 16,      // movz x16, #selector
        0xD4000000u | ((uint32_t)svc << 5) | 1,  // svc #imm
        0xD65F03C0u,                             // ret
    };
    memcpy((void *)(uintptr_t)slot, code, sizeof(code));
    sys_icache_invalidate((void *)(uintptr_t)slot, sizeof(code));
    return slot;
}

static uint64_t kg_data_slot(char *error, size_t errorSize) {
    if (g_data_count >= KG_IMPORT_PAGE / 8) {
        kg_fail(error, errorSize, "data page full");
        return 0;
    }
    return g_data_page + (uint64_t)g_data_count++ * 8;
}

// C++ programs use the host libc++ (Procursus ships no guest copy), so their
// vtables live in host memory and their entries are host function addresses
// the guest cannot call. Build guest vtable copies whose slots are import
// trampolines, and point VTT entries at those copies.
static struct { void *address; uint64_t trampoline; } g_vtableTrampolines[2048];
static int g_vtableTrampolineCount;

static uint64_t kg_trampoline_for_address(void *address, char *error, size_t errorSize) {
    for (int index = 0; index < g_vtableTrampolineCount; index++)
        if (g_vtableTrampolines[index].address == address)
            return g_vtableTrampolines[index].trampoline;
    if (g_host_import_count >= KG_MAX_HOST_IMPORTS) return 0;
    KGHostImport *entry = &g_host_imports[g_host_import_count];
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->name, sizeof(entry->name), "vtable+%llx",
             (unsigned long long)(uintptr_t)address);
    entry->address = address;
    entry->kind = KGHostCallKind;
    entry->fileArg = -1;
    entry->pathArg = -1;
    entry->bufferArg = -1;
    int slot = g_host_import_count++;
    uint64_t trampoline = kg_make_trampoline((uint32_t)slot, KG_SVC_HOST_CALL, error, errorSize);
    if (!trampoline) return 0;
    if (g_vtableTrampolineCount < (int)(sizeof(g_vtableTrampolines) /
                                        sizeof(g_vtableTrampolines[0]))) {
        g_vtableTrampolines[g_vtableTrampolineCount].address = address;
        g_vtableTrampolines[g_vtableTrampolineCount].trampoline = trampoline;
        g_vtableTrampolineCount++;
    }
    return trampoline;
}

// A vtable pointer stored in an object (and in a VTT) points at the *address
// point*: the words before it are the vbase/offset-to-top/typeinfo prefix, and
// the words after are virtual function slots. Classes with virtual bases have
// a longer prefix, so copy the prefix verbatim and replace only the executable
// slots with import trampolines. Keeping the exact layout matters because the
// guest also computes sub-vtable address points with fixed positive offsets.
static uint64_t kg_host_vtable_proxy(uint64_t hostStart, char *error, size_t errorSize) {
    if (!hostStart) return 0;
    const uint64_t *host = (const uint64_t *)(uintptr_t)hostStart;
    size_t prefix = 0;
    while (prefix < 8) {
        int executable = 0;
        size_t extent = 0;
        // Prefix words are integers/pointers to data (and are often 0, e.g.
        // offset-to-top); keep going until the function slots start.
        kg_host_symbol_info((void *)(uintptr_t)host[prefix], &executable, &extent);
        if (executable) break;
        prefix++;
    }
    size_t count = prefix;
    while (count < prefix + 256) {
        int executable = 0;
        size_t extent = 0;
        if (!host[count]) break;
        kg_host_symbol_info((void *)(uintptr_t)host[count], &executable, &extent);
        if (!executable) break;
        count++;
    }
    uint64_t *guest = kg_guest_heap_alloc(count * sizeof(uint64_t));
    if (!guest) return 0;
    for (size_t index = 0; index < prefix; index++) guest[index] = host[index];
    for (size_t index = prefix; index < count; index++)
        guest[index] = kg_trampoline_for_address((void *)(uintptr_t)host[index], error, errorSize);
    if (getenv("KG_TRACE"))
        fprintf(stderr, "vtable %llx -> %llx prefix=%zu slots=%zu\n",
                (unsigned long long)hostStart, (unsigned long long)(uintptr_t)guest,
                prefix, count - prefix);
    return (uint64_t)(uintptr_t)guest;
}

// Proxy a vtable given one of its address points (what a VTT stores).
static uint64_t kg_host_vtable_point_proxy(uint64_t hostPoint, char *error, size_t errorSize) {
    Dl_info info;
    uint64_t hostStart = hostPoint;
    if (dladdr((void *)(uintptr_t)hostPoint, &info) && info.dli_saddr &&
        (uint64_t)(uintptr_t)info.dli_saddr <= hostPoint &&
        hostPoint - (uint64_t)(uintptr_t)info.dli_saddr < 0x80)
        hostStart = (uint64_t)(uintptr_t)info.dli_saddr;
    uint64_t proxyStart = kg_host_vtable_proxy(hostStart, error, errorSize);
    if (!proxyStart) return 0;
    return proxyStart + (hostPoint - hostStart);
}

static uint64_t kg_host_vtt_proxy(uint64_t hostVtt, char *error, size_t errorSize) {
    if (!hostVtt) return 0;
    const uint64_t *host = (const uint64_t *)(uintptr_t)hostVtt;
    size_t count = 0;
    while (count < 64) {
        uint64_t point = host[count];
        Dl_info info;
        if (!point || !dladdr((void *)(uintptr_t)point, &info) || !info.dli_saddr) break;
        count++;
    }
    if (count == 0) count = 1;
    uint64_t *guest = kg_guest_heap_alloc(count * sizeof(uint64_t));
    if (!guest) return 0;
    for (size_t index = 0; index < count; index++)
        guest[index] = kg_host_vtable_point_proxy(host[index], error, errorSize);
    if (getenv("KG_TRACE"))
        fprintf(stderr, "vtt %llx -> %llx entries=%zu\n",
                (unsigned long long)hostVtt, (unsigned long long)(uintptr_t)guest, count);
    return (uint64_t)(uintptr_t)guest;
}

static uint64_t kg_data_proxy(int index, char *error, size_t errorSize) {
    KGHostImport *entry = &g_host_imports[index];
    if (entry->guest) return entry->guest;
    // Copy a window rather than one word: some data imports are tables the
    // guest indexes directly (__DefaultRuneLocale).
    int executable = 0;
    size_t extent = sizeof(uint64_t);
    kg_host_symbol_info(entry->address, &executable, &extent);
    size_t size = extent < KG_DATA_PROXY_SIZE ? extent : KG_DATA_PROXY_SIZE;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "data? %s host=%p extent=%zu\n", entry->name, entry->address, size);
    if (!strncmp(entry->name, "__ZTV", 5)) {
        uint64_t table = kg_host_vtable_proxy((uint64_t)(uintptr_t)entry->address,
                                              error, errorSize);
        if (table) {
            entry->kind = KGHostDataKind;
            entry->guest = table;
            return table;
        }
    }
    if (!strncmp(entry->name, "__ZTT", 5)) {
        uint64_t table = kg_host_vtt_proxy((uint64_t)(uintptr_t)entry->address,
                                           error, errorSize);
        if (table) {
            entry->kind = KGHostDataKind;
            entry->guest = table;
            return table;
        }
    }
    uint64_t slot = (uint64_t)(uintptr_t)kg_guest_heap_alloc(size);
    if (!slot) {
        kg_fail(error, errorSize, "guest heap full for data %s", entry->name);
        return 0;
    }
    memcpy((void *)(uintptr_t)slot, entry->address, size);
    if (!strcmp(entry->name, "_environ")) {
        // The guest walks environ itself, and the host array lives outside the
        // mapped RAM regions, so hand it a guest copy of the array and strings.
        extern char **environ;
        size_t count = 0;
        while (environ && environ[count]) count++;
        char **guest = kg_guest_heap_alloc((count + 2) * sizeof(char *));
        if (guest) {
            int haveTmp = 0;
            int guestTmp = kg_guest_tmp_ready();
            for (size_t index = 0; index < count; index++) {
                const char *value = environ[index];
                if (guestTmp && !strncmp(value, "TMPDIR=", 7)) {
                    value = "TMPDIR=/var/jb/tmp";
                    haveTmp = 1;
                }
                guest[index] = kg_guest_strdup(value);
            }
            if (guestTmp && !haveTmp)
                guest[count++] = kg_guest_strdup("TMPDIR=/var/jb/tmp");
            guest[count] = NULL;
            uint64_t pointer = (uint64_t)(uintptr_t)guest;
            memcpy((void *)(uintptr_t)slot, &pointer, sizeof(pointer));
        }
    }
    if (!strcmp(entry->name, "___stdoutp") || !strcmp(entry->name, "___stderrp") ||
        !strcmp(entry->name, "___stdinp")) {
        uint64_t hostFile = 0;
        memcpy(&hostFile, entry->address, sizeof(hostFile));
        uint64_t proxy = kg_file_proxy_add((void *)(uintptr_t)hostFile, 0);
        if (getenv("KG_TRACE"))
            fprintf(stderr, "stdio %s hostfile=%llx proxy=%llx\n", entry->name,
                    (unsigned long long)hostFile, (unsigned long long)proxy);
        if (proxy) memcpy((void *)(uintptr_t)slot, &proxy, sizeof(proxy));
    }
    entry->kind = KGHostDataKind;
    entry->guest = slot;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "data %s -> %llx (host %p, %zu bytes)\n", entry->name,
                (unsigned long long)slot, entry->address, size);
    return slot;
}

static uint64_t kg_import_target(const char *name, char *error, size_t errorSize) {
    int number = kg_import_syscall(name);
    if (number >= 0)
        return kg_make_trampoline((uint32_t)number, KG_SVC_SYSCALL, error, errorSize);
    int index = kg_host_import(name);
    if (index < 0) {
        kg_fail(error, errorSize, "unresolved import %s", name);
        return 0;
    }
    KGHostImport *entry = &g_host_imports[index];
    if (entry->kind == KGHostErrnoKind && !entry->guest) {
        entry->guest = kg_data_slot(error, errorSize);
        if (!entry->guest) return 0;
        g_errno_slot = entry->guest;
    }
    int executable = 0;
    size_t extent = sizeof(uint64_t);
    kg_host_symbol_info(entry->address, &executable, &extent);
    if (!executable)
        return kg_data_proxy(index, error, errorSize);
    return kg_make_trampoline((uint32_t)index, KG_SVC_HOST_CALL, error, errorSize);
}

// ---------------------------------------------------------------------------
// Guest path mapping: /var/jb/... lives at <root>/... (the Procursus tree in
// the app container). Only absolute /var/jb paths are rewritten; everything
// else falls through to the host namespace.
// ---------------------------------------------------------------------------

#define KG_MAX_PATH_ARG 2

typedef struct {
    const char *name;
    int arg[KG_MAX_PATH_ARG];
} KGPathArgs;

// Guest-heap copies of translated paths; reset whenever the heap is replaced.
static char *g_pathBuffers[KG_MAX_PATH_ARG];

static const KGPathArgs g_path_args[] = {
    {"_open", {0, -1}}, {"_openat", {1, -1}}, {"_creat", {0, -1}},
    {"_fopen", {0, -1}}, {"_freopen", {0, -1}}, {"_fdopen", {-1, -1}},
    {"_stat", {0, -1}}, {"_stat64", {0, -1}}, {"_stat64x", {0, -1}},
    {"_lstat", {0, -1}}, {"_lstat64", {0, -1}},
    {"_fstatat", {1, -1}}, {"_fstatat64", {1, -1}},
    {"_access", {0, -1}}, {"_faccessat", {1, -1}},
    {"_unlink", {0, -1}}, {"_remove", {0, -1}},
    {"_mkdir", {0, -1}}, {"_mkdirat", {1, -1}},
    {"_rmdir", {0, -1}}, {"_rename", {0, 1}}, {"_renameat", {1, 3}},
    {"_chmod", {0, -1}}, {"_fchmodat", {1, -1}},
    {"_chown", {0, -1}}, {"_lchown", {0, -1}}, {"_fchownat", {1, -1}},
    {"_readlink", {0, -1}}, {"_readlinkat", {1, -1}},
    // A symlink target may point back into the guest tree (/var/jb/...):
    // translate absolute targets so the host kernel can resolve them.
    {"_symlink", {0, 1}}, {"_link", {0, 1}}, {"_linkat", {1, 3}},
    {"_opendir", {0, -1}}, {"_truncate", {0, -1}},
    {"_utimensat", {1, -1}}, {"_utimes", {0, -1}}, {"_lutimes", {0, -1}},
    {"_realpath", {0, -1}}, {"_statfs", {0, -1}}, {"_statfs64", {0, -1}},
    {"_statvfs", {0, -1}}, {"_statvfs64", {0, -1}},
    {"_mkfifo", {0, -1}}, {"_mknod", {0, -1}},
    {"_chflags", {0, -1}}, {"_lchflags", {0, -1}},
    {"_mkstemp", {0, -1}}, {"_mkstemps", {0, -1}}, {"_mktemp", {0, -1}},
    {"_mkostemp", {0, -1}}, {"_mkostemps", {0, -1}}, {"_mkdtemp", {0, -1}},
    {NULL, {-1, -1}}
};

static const KGPathArgs *kg_path_args_for(const char *name) {
    for (int index = 0; g_path_args[index].name; index++)
        if (!strcmp(g_path_args[index].name, name)) return &g_path_args[index];
    return NULL;
}

static char g_virtual_cwd[KG_PATH_MAX] = "/";

// Collapse //, /./ and /.. segments.
static void kg_normalize_path(const char *input, char *out, size_t outSize) {
    char work[KG_PATH_MAX * 2];
    snprintf(work, sizeof(work), "%s", input);
    char *parts[64];
    int count = 0;
    char *cursor = work;
    while (*cursor) {
        while (*cursor == '/') cursor++;
        if (!*cursor) break;
        char *start = cursor;
        while (*cursor && *cursor != '/') cursor++;
        if (*cursor) *cursor++ = 0;
        if (!strcmp(start, ".")) continue;
        if (!strcmp(start, "..")) { if (count) count--; continue; }
        if (count < 64) parts[count++] = start;
    }
    size_t used = 0;
    out[0] = 0;
    for (int index = 0; index < count; index++) {
        int written = snprintf(out + used, outSize - used, "/%s", parts[index]);
        if (written < 0 || (size_t)written >= outSize - used) break;
        used += (size_t)written;
    }
    if (!out[0]) snprintf(out, outSize, "/");
}

// Join against the virtual cwd and strip /var/jb, yielding a guest path.
static void kg_virtual_path(const char *path, char *out, size_t outSize) {
    char joined[KG_PATH_MAX * 2];
    size_t rootLength = strlen(g_guest_root);
    if (rootLength && !strncmp(path, g_guest_root, rootLength) &&
        (path[rootLength] == '/' || path[rootLength] == 0)) {
        snprintf(joined, sizeof(joined), "%s", path + rootLength);
        if (!joined[0]) snprintf(joined, sizeof(joined), "/");
        kg_normalize_path(joined, out, outSize);
        return;
    }
    if (path[0] == '/') {
        if (!strncmp(path, "/var/jb", 7) && (path[7] == '/' || path[7] == 0))
            snprintf(joined, sizeof(joined), "%s", path + 7);
        else
            snprintf(joined, sizeof(joined), "%s", path);
    } else if (!strcmp(g_virtual_cwd, "/")) {
        snprintf(joined, sizeof(joined), "/%s", path);
    } else {
        snprintf(joined, sizeof(joined), "%s/%s", g_virtual_cwd, path);
    }
    kg_normalize_path(joined, out, outSize);
}

static int kg_guest_managed(const char *virtualPath) {
    // The runtime behaves like a chroot: every absolute path lives in the
    // guest tree, except the few host namespaces the process itself needs
    // (devices, host frameworks, the app container's temp dirs).
    static const char *hostOnly[] = {
        "/dev", "/System", "/Library/Frameworks", "/Applications",
        "/private", "/var/mobile", "/var/folders", "/var/run", "/var/db",
        NULL
    };
    if (!strcmp(virtualPath, "/")) return 1;
    for (int index = 0; hostOnly[index]; index++) {
        size_t length = strlen(hostOnly[index]);
        if (!strncmp(virtualPath, hostOnly[index], length) &&
            (virtualPath[length] == '/' || virtualPath[length] == 0))
            return 0;
    }
    return 1;
}

// Returns 1 when the path was rewritten into out.
static int kg_translate_guest_path(const char *path, char *out, size_t outSize) {
    if (!path || !g_guest_root[0]) return 0;
    int explicitGuest = !strncmp(path, "/var/jb", 7) &&
                        (path[7] == '/' || path[7] == 0);
    char virtualPath[KG_PATH_MAX];
    kg_virtual_path(path, virtualPath, sizeof(virtualPath));
    // A canonical guest path never carries /var/jb: a relative path resolved
    // against such a cwd (dash `cd /var/jb/...`, then mkdir) would otherwise be
    // nested under the root a second time.
    if (!strncmp(virtualPath, "/var/jb", 7) &&
        (virtualPath[7] == '/' || virtualPath[7] == 0)) {
        explicitGuest = 1;
        memmove(virtualPath, virtualPath + 7, strlen(virtualPath + 7) + 1);
        if (!virtualPath[0]) snprintf(virtualPath, sizeof(virtualPath), "/");
    }
    // An explicit /var/jb path is always the guest tree, even when its
    // remainder (/repo, /opt, ...) is not one of the host-managed prefixes.
    if (!explicitGuest && !kg_guest_managed(virtualPath)) return 0;

    char candidate[KG_PATH_MAX * 2];
    if (!strcmp(virtualPath, "/"))
        snprintf(candidate, sizeof(candidate), "%s", g_guest_root);
    else
        snprintf(candidate, sizeof(candidate), "%s%s", g_guest_root, virtualPath);

    snprintf(out, outSize, "%s", candidate);
    return 1;
}

// Resolve relative symlinks using directory descriptors, never following a
// component in the kernel. Absolute symlinks are rejected for now. Directory
// moves by another thread still require a stronger containment mechanism.
static int kg_open_guest_nofollow(const char *path, int flags, mode_t mode) {
    size_t rootLength = strlen(g_guest_root);
    if (!rootLength || strncmp(path, g_guest_root, rootLength) ||
        path[rootLength] != '/') { errno = EACCES; return -1; }
    const char *relative = path + rootLength + 1;
    if (!*relative || strlen(relative) >= KG_PATH_MAX) { errno = EINVAL; return -1; }
    char pending[KG_PATH_MAX];
    memcpy(pending, relative, strlen(relative) + 1);
    int dirs[128];
    int depth = 0, links = 0, result = -1;
    dirs[0] = open(g_guest_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirs[0] < 0) return -1;
    for (;;) {
        char *slash = strchr(pending, '/');
        size_t length = slash ? (size_t)(slash - pending) : strlen(pending);
        char component[KG_PATH_MAX];
        memcpy(component, pending, length);
        component[length] = 0;
        char rest[KG_PATH_MAX];
        snprintf(rest, sizeof(rest), "%s", slash ? slash + 1 : "");
        if (!component[0] || !strcmp(component, ".")) {
            if (!rest[0]) { errno = EINVAL; break; }
            memcpy(pending, rest, strlen(rest) + 1);
            continue;
        }
        if (!strcmp(component, "..")) {
            if (!depth || !rest[0]) { errno = EACCES; break; }
            close(dirs[depth--]);
            memcpy(pending, rest, strlen(rest) + 1);
            continue;
        }
        int fd = rest[0] ? openat(dirs[depth], component,
                                   O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                         : openat(dirs[depth], component, flags | O_NOFOLLOW, mode);
        if (fd >= 0) {
            if (!rest[0]) { result = fd; break; }
            if (depth == 127) { close(fd); errno = ENAMETOOLONG; break; }
            dirs[++depth] = fd;
            memcpy(pending, rest, strlen(rest) + 1);
            continue;
        }
        int openError = errno;
        if (!rest[0] && ((flags & O_NOFOLLOW) ||
                         ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)))) {
            errno = openError;
            break;
        }
        char target[KG_PATH_MAX];
        ssize_t n = readlinkat(dirs[depth], component, target, sizeof(target) - 1);
        if (n < 0) { errno = openError; break; }
        if (++links > 40) { errno = ELOOP; break; }
        target[n] = 0;
        if (!n || target[0] == '/') { errno = EACCES; break; }
        int written = snprintf(pending, sizeof(pending), "%s%s%s", target,
                               rest[0] ? "/" : "", rest);
        if (written < 0 || (size_t)written >= sizeof(pending)) { errno = ENAMETOOLONG; break; }
    }
    int saved = errno;
    while (depth >= 0) close(dirs[depth--]);
    errno = saved;
    return result;
}

static int kg_guest_parent(const char *path, char *name, size_t nameSize) {
    size_t rootLength = strlen(g_guest_root);
    if (!path || !rootLength || strncmp(path, g_guest_root, rootLength) || path[rootLength] != '/') {
        errno = EACCES;
        return -1;
    }
    const char *last = strrchr(path, '/');
    if (!last || !last[1] || !strcmp(last + 1, ".") || !strcmp(last + 1, "..") ||
        strlen(last + 1) >= nameSize || (size_t)(last - path) >= KG_PATH_MAX) {
        errno = EINVAL;
        return -1;
    }
    strcpy(name, last + 1);
    if ((size_t)(last - path) == rootLength)
        return open(g_guest_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char parent[KG_PATH_MAX];
    size_t length = (size_t)(last - path);
    memcpy(parent, path, length);
    parent[length] = 0;
    return kg_open_guest_nofollow(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
}

// Relative paths that stay on the host (e.g. a temp dir under /var/folders)
// are resolved by the host kernel, so the host cwd must match the guest cwd.
static void kg_sync_host_cwd(const char *virtualPath) {
    char hostPath[KG_PATH_MAX * 2];
    if (!virtualPath || !virtualPath[0]) return;
    if (!strcmp(virtualPath, "/")) {
        if (g_guest_root[0]) chdir(g_guest_root);
        return;
    }
    if (kg_translate_guest_path(virtualPath, hostPath, sizeof(hostPath)))
        chdir(hostPath);
    else
        chdir(virtualPath);
}

static void kg_set_virtual_cwd(const char *path) {
    if (!path || !path[0]) return;
    char virtualPath[KG_PATH_MAX];
    kg_virtual_path(path, virtualPath, sizeof(virtualPath));
    snprintf(g_virtual_cwd, sizeof(g_virtual_cwd), "%s", virtualPath);
    kg_sync_host_cwd(g_virtual_cwd);
}

// getcwd() reports the virtual cwd.
static int kg_copy_cwd(char *buffer, size_t size) {
    if (!buffer) return -1;
    size_t length = strlen(g_virtual_cwd) + 1;
    if (size < length) { errno = ERANGE; return -1; }
    memcpy(buffer, g_virtual_cwd, length);
    return 0;
}

// System libraries live in the dyld shared cache. dlsym only sees them once the
// image is loaded, so open the ordinal's library on demand.
static void kg_open_host_library(const char *name) {
    static char opened[16][KG_PATH_MAX];
    static int openedCount;
    for (int index = 0; index < openedCount; index++)
        if (!strcmp(opened[index], name)) return;
    if (openedCount < 16) {
        snprintf(opened[openedCount], KG_PATH_MAX, "%s", name);
        openedCount++;
    }
    void *handle = dlopen(name, RTLD_LAZY | RTLD_GLOBAL);
    if (!handle && getenv("KG_TRACE"))
        fprintf(stderr, "dlopen %s failed: %s\n", name, dlerror());
}

// Resolve a bind to either a guest image address (branch/copy directly) or a
// host import trampoline. Two-level ordinals are honoured first; otherwise the
// lookup is flat across guest images and then the host.
// Symbols the runtime must own even when a guest image exports them.
static int kg_shim_override(const char *name) {
    if (!strncmp(name, "_zng_gz", 7))
        return 1;
    if (!strncmp(name, "_inflate", 8) || !strncmp(name, "_deflate", 8) ||
        !strncmp(name, "_compress", 9) || !strncmp(name, "_uncompress", 11) ||
        !strncmp(name, "_gzip", 5) || !strncmp(name, "_gz", 3) ||
        !strcmp(name, "_zlibVersion") || !strcmp(name, "_crc32") ||
        !strcmp(name, "_adler32") || !strcmp(name, "_zError"))
        return 1;
    return !strcmp(name, "_ie_execvp") || !strcmp(name, "_ie_execv") ||
           !strcmp(name, "_ie_execlp") || !strcmp(name, "_ie_execl") ||
           !strcmp(name, "_ie_system") || !strcmp(name, "_ie_popen") ||
           !strcmp(name, "_ie_pclose");
}

static uint64_t kg_resolve_symbol(KGImage *image, const char *name, int dylibOrdinal,
                                  char *error, size_t errorSize) {
    if (kg_shim_override(name))
        return kg_import_target(name, error, errorSize);
    if (dylibOrdinal > 0 && dylibOrdinal <= image->ndylibs) {
        KGDylibRef *ref = &image->dylibs[dylibOrdinal - 1];
        if (ref->isHost) {
            kg_open_host_library(ref->name);
            uint64_t target = kg_import_target(name, error, errorSize);
            if (target) return target;
        } else if (ref->imageIndex >= 0) {
            uint64_t address = kg_find_export(name, ref->imageIndex);
            if (address) return address;
        }
    }
    uint64_t address = kg_find_export(name, -1);
    if (address) return address;
    return kg_import_target(name, error, errorSize);
}

// ---------------------------------------------------------------------------
// Guest setjmp/longjmp. The host implementations would save our C stack frame,
// so both sides are implemented here and the saved state lives in host memory
// keyed by the guest jmp_buf address.
// ---------------------------------------------------------------------------

#define KG_MAX_JUMP_SLOTS 64

typedef struct {
    uint64_t buffer;
    uint64_t x19[10];
    uint64_t x29;
    uint64_t x30;
    uint64_t sp;
    __uint128_t v8[8];
    int used;
} KGJumpSlot;

static KGJumpSlot g_jump_slots[KG_MAX_JUMP_SLOTS];

int hv_user_svc_redirect; // read by the Henge EL0 SVC patch

static KGJumpSlot *kg_jump_slot(uint64_t buffer) {
    KGJumpSlot *freeSlot = NULL;
    for (int index = 0; index < KG_MAX_JUMP_SLOTS; index++) {
        if (g_jump_slots[index].used && g_jump_slots[index].buffer == buffer)
            return &g_jump_slots[index];
        if (!g_jump_slots[index].used && !freeSlot) freeSlot = &g_jump_slots[index];
    }
    if (freeSlot) {
        memset(freeSlot, 0, sizeof(*freeSlot));
        freeSlot->used = 1;
        freeSlot->buffer = buffer;
    }
    return freeSlot;
}

static void kg_setjmp(HvCpu *cpu) {
    KGJumpSlot *slot = kg_jump_slot(cpu->x[0]);
    if (!slot) return;
    for (int index = 0; index < 10; index++) slot->x19[index] = cpu->x[19 + index];
    slot->x29 = cpu->x[29];
    slot->x30 = cpu->x[30];
    slot->sp = cpu->sp;
    for (int index = 0; index < 8; index++) slot->v8[index] = cpu->v[8 + index];
    cpu->x[0] = 0;
}

static void kg_longjmp(HvCpu *cpu) {
    uint64_t buffer = cpu->x[0];
    uint64_t value = cpu->x[1];
    KGJumpSlot *slot = kg_jump_slot(buffer);
    if (!slot) {
        cpu->halted = 1;
        return;
    }
    for (int index = 0; index < 10; index++) cpu->x[19 + index] = slot->x19[index];
    cpu->x[29] = slot->x29;
    cpu->x[30] = slot->x30;
    cpu->sp = slot->sp;
    cpu->sp_el0 = slot->sp;
    for (int index = 0; index < 8; index++) cpu->v[8 + index] = slot->v8[index];
    cpu->x[0] = value ? value : 1;
    cpu->pc = slot->x30;
    cpu->halted = 0;
    hv_user_svc_redirect = 1;
}

extern int hv_run_nested(HvCpu *cpu);

// HvCpu is ~5 MB (ASID/TLB tables), so saved states live on the heap, not the
// stack: a local copy overflows an 8 MB thread stack in deep call chains.
static HvCpu *g_cpu_saves[16];
static int g_cpu_save_depth;

static void kg_set_guest_errno(int value) {
    errno = value;
    if (g_errno_slot) *(int *)(uintptr_t)g_errno_slot = value;
}

static HvCpu *kg_push_cpu(HvCpu *cpu) {
    if (g_cpu_save_depth >= 16) {
        if (getenv("KG_TRACE")) fprintf(stderr, "cpu save depth full\n");
        return NULL;
    }
    HvCpu **slot = &g_cpu_saves[g_cpu_save_depth];
    if (!*slot) *slot = malloc(sizeof(HvCpu));
    if (!*slot) return NULL;
    **slot = *cpu;
    g_cpu_save_depth++;
    if (getenv("KG_TRACE")) fprintf(stderr, "cpu save depth=%d\n", g_cpu_save_depth);
    return *slot;
}

static void kg_pop_cpu(HvCpu *cpu, HvCpu *saved) {
    if (kg_trace_on()) fprintf(stderr, "cpu pop begin %p <- %p\n", (void *)cpu, (void *)saved);
    *cpu = *saved;
    g_cpu_save_depth--;
    if (getenv("KG_TRACE")) fprintf(stderr, "cpu pop depth=%d\n", g_cpu_save_depth);
}

// ---------------------------------------------------------------------------
// Sequential fork: run the child immediately on the same CPU, then resume the
// parent. This avoids forking the KAGURA app (which would copy its UI threads)
// and is enough for the fork+exec pattern dpkg uses. A child that fills a pipe
// before the parent reads can still block; the small packages work.
// ---------------------------------------------------------------------------

#define KG_MAX_SEQUENTIAL_CHILDREN 64

static pid_t g_sequential_pid[KG_MAX_SEQUENTIAL_CHILDREN];
static int g_sequential_status[KG_MAX_SEQUENTIAL_CHILDREN];
static int g_sequential_count;
static pid_t g_sequential_next = 100000;
static int g_in_sequential_child;

static void kg_record_child(pid_t pid, int status) {
    if (g_sequential_count < KG_MAX_SEQUENTIAL_CHILDREN) {
        g_sequential_pid[g_sequential_count] = pid;
        g_sequential_status[g_sequential_count] = status;
        g_sequential_count++;
    }
}

static int kg_take_child_status(pid_t pid, int *status) {
    for (int index = 0; index < g_sequential_count; index++) {
        if (pid != -1 && g_sequential_pid[index] != pid) continue;
        *status = g_sequential_status[index];
        pid_t found = g_sequential_pid[index];
        g_sequential_pid[index] = g_sequential_pid[g_sequential_count - 1];
        g_sequential_status[index] = g_sequential_status[g_sequential_count - 1];
        g_sequential_count--;
        return (int)found;
    }
    return -1;
}

#define KG_MAX_FDS 256

typedef struct {
    int original;
    int copy;
} KGFdCopy;

// A real fork gives the child its own fd table. Sequential mode shares one, so
// snapshot the parent's descriptors first: the child's close() then cannot take
// away the reader of a pipe the parent has not read yet.
static int g_protected_fds[KG_MAX_FDS * 32];
static int g_protected_count;

static int kg_fd_is_protected(int fd) {
    for (int index = 0; index < g_protected_count; index++)
        if (g_protected_fds[index] == fd) return 1;
    return 0;
}

static int kg_snapshot_fds(KGFdCopy *table, int max) {
    int count = 0;
    for (int fd = 0; fd < 128 && count < KG_MAX_FDS; fd++) {
        // Keep the copies away from the descriptors a child dup2()s onto or
        // closes. F_DUPFD prefers 512+; fall back if the limit is lower.
        int copy = fcntl(fd, F_DUPFD, 512);
        if (copy < 0) copy = fcntl(fd, F_DUPFD, 128);
        if (copy < 0) copy = dup(fd);
        if (copy < 0) continue;
        table[count].original = fd;
        table[count].copy = copy;
        count++;
    }
    return count;
}

static void kg_restore_fds(KGFdCopy *table, int count) {
    for (int index = 0; index < count; index++) close(table[index].original);
    for (int index = 0; index < count; index++) {
        int restored = dup2(table[index].copy, table[index].original);
        if (kg_trace_on())
            fprintf(stderr, "  fd restore %d <- %d => %d\n", table[index].original,
                    table[index].copy, restored);
    }
    for (int index = 0; index < count; index++) close(table[index].copy);
}

// stdio objects are shared by a sequential child, so give the child its own
// FILEs on the same descriptors and swap them (plus the guest proxies) for the
// duration of its run. Without this, a child that flushes or closes stdio
// leaves the parent's streams unusable.
#define KG_MAX_STDIO_SWAPS 8

typedef struct {
    FILE *original[3];
    FILE *child[3];
    int active;
} KGStdioSwap;

static KGStdioSwap g_stdio_swaps[KG_MAX_STDIO_SWAPS];
static int g_stdio_swap_depth;

static void kg_stdio_enter(void) {
    if (g_stdio_swap_depth >= KG_MAX_STDIO_SWAPS) return;
    KGStdioSwap *swap = &g_stdio_swaps[g_stdio_swap_depth];
    memset(swap, 0, sizeof(*swap));
    fflush(NULL);
    swap->child[0] = fdopen(0, "r");
    swap->child[1] = fdopen(1, "w");
    swap->child[2] = fdopen(2, "w");
    if (swap->child[0]) setvbuf(swap->child[0], NULL, _IONBF, 0);
    if (swap->child[2]) setvbuf(swap->child[2], NULL, _IONBF, 0);
    swap->original[0] = stdin;
    swap->original[1] = stdout;
    swap->original[2] = stderr;
    if (swap->child[0]) stdin = swap->child[0];
    if (swap->child[1]) stdout = swap->child[1];
    if (swap->child[2]) stderr = swap->child[2];
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_file_proxy_visible(proxy)) continue;
        for (int slot = 0; slot < 3; slot++) {
            if (!swap->child[slot] || proxy->host != (uint64_t)(uintptr_t)swap->original[slot])
                continue;
            proxy->host = (uint64_t)(uintptr_t)swap->child[slot];
            memcpy((void *)(uintptr_t)proxy->guest, swap->child[slot], KG_FILE_PROXY_SIZE);
            memcpy(proxy->last, swap->child[slot], KG_FILE_PROXY_SIZE);
        }
    }
    swap->active = 1;
    g_stdio_swap_depth++;
}

static void kg_stdio_leave(void) {
    if (g_stdio_swap_depth <= 0) return;
    g_stdio_swap_depth--;
    KGStdioSwap *swap = &g_stdio_swaps[g_stdio_swap_depth];
    if (!swap->active) return;
    fflush(stdout);
    fflush(stderr);
    for (int slot = 0; slot < 3; slot++)
        if (swap->child[slot]) fclose(swap->child[slot]);
    stdin = swap->original[0];
    stdout = swap->original[1];
    stderr = swap->original[2];
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_file_proxy_visible(proxy)) continue;
        for (int slot = 0; slot < 3; slot++) {
            if (!swap->child[slot] || proxy->host != (uint64_t)(uintptr_t)swap->child[slot])
                continue;
            proxy->host = (uint64_t)(uintptr_t)swap->original[slot];
            if (swap->original[slot]) {
                memcpy((void *)(uintptr_t)proxy->guest, swap->original[slot],
                       KG_FILE_PROXY_SIZE);
                memcpy(proxy->last, swap->original[slot], KG_FILE_PROXY_SIZE);
            }
        }
    }
    swap->active = 0;
}

static int kg_sequential_fork(HvCpu *cpu, char *error, size_t errorSize) {
    fflush(NULL);
    HvCpu *saved = kg_push_cpu(cpu);
    if (!saved) return -1;
    static KGFdCopy fdTable[KG_MAX_FDS];
    int fdCount = kg_snapshot_fds(fdTable, KG_MAX_FDS);
    if (getenv("KG_TRACE")) fprintf(stderr, "sequential: fds=%d\n", fdCount);
    int savedProtected = g_protected_count;
    for (int index = 0; index < fdCount; index++)
        if (g_protected_count < (int)(sizeof(g_protected_fds) / sizeof(int)))
            g_protected_fds[g_protected_count++] = fdTable[index].copy;
    int status = 0;
    kg_stdio_enter();
    g_in_sequential_child = 1;
    int seqDepth = ++g_seq_fork_depth;
    uint64_t resumePc = cpu->pc + 4; // trampoline's ret, back to the fork caller
    cpu->x[0] = 0;
    cpu->pc = resumePc;
    cpu->halted = 0;
    for (;;) {
        hv_run_nested(cpu);
        if (KGExecRequested()) {
            const char *next = KGExecPath();
            if (KGMachOLoad(next, KGExecArgc(), KGExecArgv(), cpu->m, cpu, error,
                            errorSize) != 0) {
                status = 127;
                break;
            }
            KGExecClear();
            continue;
        }
        break;
    }
    g_in_sequential_child = 0;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "sequential child done halted=%d exec=%d status=%d\n",
                (int)cpu->halted, (int)KGExecRequested(), KGGuestExitStatus());
    if (!cpu->halted && !KGExecRequested()) status = 127;
    else status = KGGuestExitStatus();
    if (getenv("KG_TRACE")) fprintf(stderr, "seq: status computed\n");
    // Flush the child's stdio while its descriptors (pipes) are still in place.
    // Avoid fflush(NULL): a FILE the child closed is still linked on the host.
    fflush(stdout);
    fflush(stderr);
    for (int index = 0; index < g_file_proxy_count; index++)
        if (kg_file_proxy_visible(&g_file_proxies[index]))
            fflush((FILE *)(uintptr_t)g_file_proxies[index].host);
    if (getenv("KG_TRACE")) fprintf(stderr, "seq: flushed\n");
    kg_file_proxy_retire_sequential(seqDepth);
    g_seq_fork_depth = seqDepth - 1;
    g_protected_count = savedProtected;
    kg_restore_fds(fdTable, fdCount);
    if (kg_trace_on()) fprintf(stderr, "seq: fds restored\n");
    kg_pop_cpu(cpu, saved);
    cpu->halted = 0;
    hv_user_svc_redirect = 0;
    pid_t pid = g_sequential_next++;
    kg_record_child(pid, status);
    if (getenv("KG_TRACE")) fprintf(stderr, "seq: returning %d\n", (int)pid);
    return (int)pid;
}

// ---------------------------------------------------------------------------
// exec: record the request and stop the current run. The top-level runner
// reloads the new image and continues, so the guest sees a replaced program
// while the host process (and KAGURA) stays alive.
// ---------------------------------------------------------------------------

#define KG_EXEC_MAX_ARGS 32

static int g_exec_requested;
static pid_t g_origin_pid;
static int g_fork_child;
static int g_guest_exit_status;
static char g_exec_path[KG_PATH_MAX];
static char g_guest_path[KG_PATH_MAX * 2];
static char g_exec_argument_storage[KG_EXEC_MAX_ARGS][KG_PATH_MAX];
static char *g_exec_arguments[KG_EXEC_MAX_ARGS + 1];
static int g_exec_argument_count;

int KGForkedChild(void) { return g_fork_child; }
int KGGuestExitStatus(void) { return g_guest_exit_status; }
int KGExecRequested(void) { return g_exec_requested; }
const char *KGExecPath(void) { return g_exec_path; }
int KGExecArgc(void) { return g_exec_argument_count; }
char *const *KGExecArgv(void) { return g_exec_arguments; }
void KGExecClear(void) {
    g_exec_requested = 0;
    g_exec_argument_count = 0;
    g_exec_path[0] = 0;
}

// ---------------------------------------------------------------------------
// In-process processes: fork without the host fork() syscall.
//
// iOS denies process-fork to apps and app extensions (EPERM), so a forked
// child is another HvCpu over the *same* guest memory (host addresses stay
// valid), with its own loader context, fd table and a saved copy of the stack.
// Only one process executes at a time: a syscall that would block (a pipe read
// with no data, waitpid on a live child) yields to the scheduler, which swaps
// the stack region contents and the loader globals. Pipes are host buffers
// with an unbounded size, so a writer never blocks.
//
// The child shares memory with its parent instead of copying it. That is
// enough for the fork+exec children dpkg uses: between fork and exec they only
// touch descriptors, and after exec they load a fresh image.
// ---------------------------------------------------------------------------

#define KG_MAX_PROCS 16
#define KG_MAX_PIPE_SLOTS 32
#define KG_VIRTUAL_PID_BASE 20000
#define KG_PIPE_BUFFER_MAX (512u << 20)
#define KG_MAX_TRACKED_FDS 512

static uint8_t g_inheritedFDs[KG_MAX_TRACKED_FDS];

int KGMachOSetInheritedFDs(const int *fds, size_t count) {
    if ((count && !fds) || count > KG_MAX_TRACKED_FDS) { errno = EINVAL; return -1; }
    uint8_t requested[KG_MAX_TRACKED_FDS] = {0};
    for (size_t index = 0; index < count; index++) {
        int fd = fds[index];
        if (fd < 0 || fd >= KG_MAX_TRACKED_FDS) { errno = EINVAL; return -1; }
        if (fcntl(fd, F_GETFD) < 0) return -1;
        requested[fd] = 1;
    }
    memcpy(g_inheritedFDs, requested, sizeof(requested));
    return 0;
}

enum {
    KGProcFree = 0,
    KGProcRunnable,
    KGProcRunning,
    KGProcBlockedChild,
    KGProcBlockedRead,
    KGProcBlockedWrite,
    KGProcBlockedSelect,
    KGProcZombie,
};

enum {
    KGErrnoWouldBlock = -2,
};

// A pipe is an unlinked temporary file with independent reader and writer
// descriptors. Guests get real descriptors, so host libraries that read them
// (zlib-ng, lzma, zstd inside dpkg-deb) work unchanged, while the scheduler
// still sees a pipe: reading at the end of the file yields to the writer
// instead of returning a premature EOF, and writing never blocks.
typedef struct {
    int readFd;
    int writeFd;
    int readers;
    int writers;
    int used;
    long long bytesWritten;
    long long bytesRead;
} KGPipe;

// Everything the loader keeps in globals, so a context switch can hand the
// CPU to another process and come back later.
typedef struct {
    int imageCount;
    KGLoadedImage images[KG_MAX_IMAGES];
    uint64_t trampolinePage, dataPage;
    int trampolineCount, dataCount;
    uint8_t *heap;
    size_t heapUsed;
    uint64_t tlsBlock;
    size_t tlsUsed;
    char *progname;
    uint64_t errnoSlot;
    char guestPath[KG_PATH_MAX * 2];
    char executableDir[KG_PATH_MAX];
    char cwd[KG_PATH_MAX];
    int exitStatus;
    KGJumpSlot jumpSlots[KG_MAX_JUMP_SLOTS];
} KGProcState;

#define KG_MAX_PROC_REGIONS 64

typedef struct {
    uint64_t address;
    size_t size;
    uint8_t *save;
} KGProcRegion;

typedef struct {
    int used;
    int pid;
    int state;
    int exitStatus;      // wait(2) encoded
    int blockedPipe;
    int blockedChild;    // pid, or -1 for any child
    int selectTimedOut;
    int selectNfds;      // saved for a blocked select(): re-check on deadlock
    uint64_t selectDeadline; // host monotonic ns, 0 = wait forever
    // fd_set copies: every process shares one guest stack, so the guest's
    // pointers are only valid while that process is the current one.
    fd_set selectRead;
    fd_set selectWrite;
    fd_set selectExcept;
    uint8_t selectHasRead;
    uint8_t selectHasWrite;
    uint8_t selectHasExcept;
    HvCpu *cpu;
    uint8_t *stackBase;
    size_t stackSize;
    uint8_t *stackSave;
    uint8_t *heapSave;
    size_t heapSaveSize;
    size_t heapSaveUsed;
    KGProcRegion regions[KG_MAX_PROC_REGIONS];
    int regionCount;
    KGProcState saved;
    uint8_t fdOpen[KG_MAX_TRACKED_FDS];  // host fds this process owns
    uint16_t fdGen[KG_MAX_TRACKED_FDS];  // fd number generation at claim time
    uint8_t pipeOpen[KG_MAX_TRACKED_FDS]; // pipe ends this process holds
    int stdioFds[3];                     // host fd behind guest stdin/out/err
    short stdioStatus[3];                // per-process EOF and error indicators
    uint16_t pipeGen[KG_MAX_TRACKED_FDS];
    int fdMap[KG_MAX_TRACKED_FDS];       // guest fd -> private host fd (dup2)
    uint64_t signalHandlers[32];         // guest handlers; 0 SIG_DFL, 1 SIG_IGN
    int forkSerial;                      // proxy visibility across fork
    int execPending;                     // posix_spawn child waiting for its exec
    int execArgc;
    char execPath[KG_PATH_MAX];
    char execArgs[KG_EXEC_MAX_ARGS][KG_PATH_MAX];
    int hostErrno;
    int guestErrno;
    int parentPID;
} KGProc;

static void kg_guest_forget_range(KGProc *owner, uint64_t base, size_t size);

static KGProc g_procs[KG_MAX_PROCS];
static int g_procTraceCounts[KG_MAX_PROCS];
#define KG_LAST_CALLS 600
static struct { const char *name; uint64_t x0, x1, x2; } g_lastCalls[KG_MAX_PROCS][KG_LAST_CALLS];
static int g_lastCallCount[KG_MAX_PROCS];
// A host fd is shared by every process that inherited it (the fd table is not
// virtual), so close() only really closes it once the last owner is gone.
static int g_fdRefs[KG_MAX_TRACKED_FDS];
// Host fd numbers are reused; a process's claim is only valid for the
// generation it saw, so a child's stale claim cannot close a newer descriptor.
static int g_fdGen[KG_MAX_TRACKED_FDS];
// fd -> pipe slot + 1, and which end it is.
static int g_fdPipe[KG_MAX_TRACKED_FDS];
static int g_fdPipeWrite[KG_MAX_TRACKED_FDS];
static KGPipe g_pipes[KG_MAX_PIPE_SLOTS];
static int g_currentProc = -1;
static int g_virtualPidNext = KG_VIRTUAL_PID_BASE;
static int g_forkFellBack;
static int g_procYield;
static uint8_t *g_processStackBase;
const char *g_currentHostCall;
const char *KGCurrentHostCall(void) { return g_currentHostCall ? g_currentHostCall : "?"; }

// Called from a host crash handler: the last imports each emulated process ran.
void KGDarwinJITDumpRecentCalls(void) {
    for (int ring = 0; ring < KG_MAX_PROCS; ring++) {
        int total = g_lastCallCount[ring];
        if (total == 0) continue;
        char line[512];
        int used = snprintf(line, sizeof(line), "recent[%d pid=%d]:", ring,
                            ring < KG_MAX_PROCS ? g_procs[ring].pid : -1);
        int count = total < 16 ? total : 16;
        for (int step = 0; step < count && used < (int)sizeof(line) - 32; step++) {
            int at = (total - count + step) % KG_LAST_CALLS;
            used += snprintf(line + used, sizeof(line) - (size_t)used, " %s",
                             g_lastCalls[ring][at].name ? g_lastCalls[ring][at].name : "?");
        }
        used += snprintf(line + used, sizeof(line) - (size_t)used, "\n");
        if (used > 0) write(2, line, (size_t)used);
    }
}
// Which guest image contains an address, for crash diagnosis: a fault inside a
// guest dylib that the host called as native code looks like a random offset.
const char *KGGuestImageAt(uint64_t address) {
    for (int index = 0; index < g_imageCount; index++) {
        if (address >= g_images[index].base &&
            address < g_images[index].base + g_images[index].mapSize)
            return g_images[index].path;
    }
    return NULL;
}

static size_t g_processStackSize;
static HvMachine *g_procMachine;
#define KG_PROC_HEAP_SIZE (64u << 20)

// --- pipes ----------------------------------------------------------------

static KGProc *kg_proc_current(void);
static void kg_fd_mark_open(KGProc *proc, int fd);
static void kg_proc_report(const char *format, ...) __attribute__((format(printf, 1, 2)));

// The per-pipe counters can drift when a process duplicates a stdio copy of a
// pipe end; recompute them from the process tables before declaring a reader
// stuck at an EOF that will never come.
static void kg_pipe_recount_all(void) {
    for (int slot = 0; slot < KG_MAX_PIPE_SLOTS; slot++) {
        if (!g_pipes[slot].used) continue;
        int readers = 0, writers = 0;
        for (int index = 0; index < KG_MAX_PROCS; index++) {
            KGProc *proc = &g_procs[index];
            if (!proc->used) continue;
            for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) {
                if (!proc->pipeOpen[fd]) continue;
                if (proc->pipeGen[fd] != g_fdGen[fd]) continue;
                if (g_fdPipe[fd] != slot + 1) continue;
                if (g_fdPipeWrite[fd]) writers++; else readers++;
            }
        }
        g_pipes[slot].readers = readers;
        g_pipes[slot].writers = writers;
    }
}

static void kg_proc_wake_pipe(int pipeIndex) {
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used) continue;
        if (proc->state == KGProcBlockedSelect) {
            proc->state = KGProcRunnable;
            continue;
        }
        if (proc->state == KGProcBlockedWrite) {
            if (proc->blockedPipe == pipeIndex) {
                proc->state = KGProcRunnable;
                proc->blockedPipe = -1;
            }
            continue;
        }
        if (proc->state != KGProcBlockedRead) continue;
        if (proc->blockedPipe == pipeIndex) {
            proc->state = KGProcRunnable;
            proc->blockedPipe = -1;
        }
    }
}

static void kg_pipe_register_fd(KGProc *proc, int fd, int pipeIndex, int writeEnd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS || pipeIndex < 0) return;
    if (proc->pipeOpen[fd] && proc->pipeGen[fd] == g_fdGen[fd]) return;
    proc->pipeOpen[fd] = 1;
    proc->pipeGen[fd] = (uint16_t)g_fdGen[fd];
    g_fdPipe[fd] = pipeIndex + 1;
    g_fdPipeWrite[fd] = writeEnd;
    if (writeEnd) g_pipes[pipeIndex].writers++;
    else g_pipes[pipeIndex].readers++;
}

static int kg_pipe_trace_on(void) {
    static int on = -1;
    if (on < 0) on = getenv("KAGURA_PIPE_TRACE") != NULL;
    return on;
}

// A process closing its copy of a pipe end must release the logical reference
// even when another process (and therefore the host descriptor) keeps it.
static void kg_pipe_release_fd(KGProc *proc, int fd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS) return;
    if (!proc->pipeOpen[fd]) return;
    if (proc->pipeGen[fd] != g_fdGen[fd]) { proc->pipeOpen[fd] = 0; return; }
    proc->pipeOpen[fd] = 0;
    int index = g_fdPipe[fd];
    if (!index) return;
    index--;
    if (g_fdPipeWrite[fd]) g_pipes[index].writers--;
    else g_pipes[index].readers--;
    if (kg_pipe_trace_on())
        kg_proc_report("pipe-release pid=%d fd=%d pipe=%d end=%s writers=%d readers=%d rfd=%d wfd=%d\n",
                       proc->pid, fd, index, g_fdPipeWrite[fd] ? "w" : "r",
                       g_pipes[index].writers, g_pipes[index].readers,
                       g_pipes[index].readFd, g_pipes[index].writeFd);
    kg_proc_wake_pipe(index);
    if (g_pipes[index].readers > 0 || g_pipes[index].writers > 0) return;
    for (int other = 0; other < KG_MAX_TRACKED_FDS; other++) {
        if (g_fdPipe[other] != index + 1) continue;
        g_fdPipe[other] = 0;
        g_fdPipeWrite[other] = 0;
    }
    kg_proc_report("pipe %d done: written=%lld read=%lld\n", index,
                   g_pipes[index].bytesWritten, g_pipes[index].bytesRead);
    close(g_pipes[index].readFd);
    close(g_pipes[index].writeFd);
    memset(&g_pipes[index], 0, sizeof(g_pipes[index]));
}

static int kg_pipe_create(int out[2]) {
    int index = -1;
    for (int candidate = 0; candidate < KG_MAX_PIPE_SLOTS; candidate++) {
        if (!g_pipes[candidate].used) { index = candidate; break; }
    }
    if (index < 0) return -1;
    // A real pipe keeps select()/poll() semantics intact (apt's method
    // protocol depends on them); the scheduler supplies the concurrency.
    int created[2] = {-1, -1};
    if (pipe(created) != 0) return -1;
    int readFd = created[0];
    int writeFd = created[1];
    g_pipes[index].readFd = readFd;
    g_pipes[index].writeFd = writeFd;
    g_pipes[index].readers = 0;
    g_pipes[index].writers = 0;
    g_pipes[index].used = 1;
    KGProc *proc = kg_proc_current();
    // The kernel may hand back a number that used to be a pipe end.
    if (readFd >= 0 && readFd < KG_MAX_TRACKED_FDS) {
        g_fdPipe[readFd] = 0; g_fdPipeWrite[readFd] = 0;
        if (proc) { proc->pipeOpen[readFd] = 0; proc->pipeGen[readFd] = 0; }
    }
    if (writeFd >= 0 && writeFd < KG_MAX_TRACKED_FDS) {
        g_fdPipe[writeFd] = 0; g_fdPipeWrite[writeFd] = 0;
        if (proc) { proc->pipeOpen[writeFd] = 0; proc->pipeGen[writeFd] = 0; }
    }
    kg_fd_mark_open(proc, readFd);
    kg_fd_mark_open(proc, writeFd);
    kg_pipe_register_fd(proc, readFd, index, 0);
    kg_pipe_register_fd(proc, writeFd, index, 1);
    out[0] = readFd;
    out[1] = writeFd;
    if (getenv("KAGURA_FD_DEBUG"))
        kg_proc_report("pipe[%d] %d/%d\n", proc ? proc->pid : -1, readFd, writeFd);
    return 0;
}

// True when a guest read would sit at the end of a pipe whose writer still
// exists; the scheduler runs the writer instead of returning a premature EOF.
// Readiness for select(): data or EOF is there, independent of O_NONBLOCK.
static int kg_fd_resolve(KGProc *proc, int fd);

static int kg_pipe_read_ready(int fd) {
    if (fd < 0 || fd >= KG_MAX_TRACKED_FDS) return 0;
    if (!g_fdPipe[fd] || g_fdPipeWrite[fd]) return 0;
    struct pollfd probe = { .fd = fd, .events = POLLIN };
    return poll(&probe, 1, 0) > 0;
}

static uint64_t kg_monotonic_ns(void) {
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) return 0;
    return (uint64_t)time.tv_sec * 1000000000ull + (uint64_t)time.tv_nsec;
}

// True when a process blocked in select() already has a ready descriptor.
// Needed because writes done through host stdio never reach our write hook,
// so nobody would wake the waiter when the method answers.
static int kg_select_ready_now(KGProc *proc) {
    if (!proc || proc->selectNfds <= 0) return 0;
    const fd_set *readSet = proc->selectHasRead ? &proc->selectRead : NULL;
    const fd_set *writeSet = proc->selectHasWrite ? &proc->selectWrite : NULL;
    for (int fd = 0; fd < proc->selectNfds && fd < FD_SETSIZE; fd++) {
        int hostFd = kg_fd_resolve(proc, fd);
        int reading = readSet && FD_ISSET(fd, readSet);
        int writing = writeSet && FD_ISSET(fd, writeSet);
        if (!reading && !writing) continue;
        if (hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS && g_fdPipe[hostFd]) {
            if (writing) return 1;
            if (reading && kg_pipe_read_ready(hostFd)) return 1;
            continue;
        }
        if (writing) return 1;
        fd_set one;
        FD_ZERO(&one);
        FD_SET(fd, &one);
        struct timeval zero = {0, 0};
        if (select(fd + 1, &one, NULL, NULL, &zero) > 0) return 1;
    }
    return 0;
}

static int kg_pipe_read_would_block(int fd) {
    if (fd < 0 || fd >= KG_MAX_TRACKED_FDS) return 0;
    int index = g_fdPipe[fd];
    if (!index || g_fdPipeWrite[fd]) return 0;
    // The caller asked for non-blocking I/O (apt sets its method pipes that
    // way): an empty pipe is EAGAIN, never a reason to run the writer.
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0 && (flags & O_NONBLOCK)) return 0;
    KGPipe *pipe = &g_pipes[index - 1];
    if (pipe->writers <= 0) return 0;
    struct pollfd probe = { .fd = fd, .events = POLLIN };
    return poll(&probe, 1, 0) == 0;
}

// True when a blocked writer can make progress: either the pipe has space, or
// every reader is gone and the next write fails with EPIPE instead of waiting.
static int kg_pipe_write_space(int pipeIndex) {
    if (pipeIndex < 0 || pipeIndex >= KG_MAX_PIPE_SLOTS) return 1;
    KGPipe *pipe = &g_pipes[pipeIndex];
    if (!pipe->used) return 1;
    if (pipe->readers <= 0) return 1;
    if (pipe->writeFd < 0) return 1;
    struct pollfd probe = { .fd = pipe->writeFd, .events = POLLOUT };
    return poll(&probe, 1, 0) > 0;
}

// Virtual pipes only make sense with emulated processes: a host-fork child
// gets a private copy of the buffer and could never share it with its parent.
static int kg_inprocess_mode(void) {
    const char *mode = getenv("KAGURA_GUEST_FORK");
    if (g_forkFellBack) return 1;
    return mode && !strcmp(mode, "inprocess");
}

// --- process state ---------------------------------------------------------

static void kg_proc_capture(KGProc *proc) {
    KGProcState *state = &proc->saved;
    state->imageCount = g_imageCount;
    if (g_imageCount > 0)
        memcpy(state->images, g_images, sizeof(KGLoadedImage) * (size_t)g_imageCount);
    state->trampolinePage = g_trampoline_page;
    state->dataPage = g_data_page;
    state->trampolineCount = g_trampoline_count;
    state->dataCount = g_data_count;
    state->heap = g_guest_heap;
    state->heapUsed = g_guest_heap_used;
    state->tlsBlock = g_tlsBlock;
    state->tlsUsed = g_tlsUsed;
    state->progname = g_guest_progname;
    state->errnoSlot = g_errno_slot;
    memcpy(state->guestPath, g_guest_path, sizeof(state->guestPath));
    memcpy(state->executableDir, g_executable_dir, sizeof(state->executableDir));
    memcpy(state->cwd, g_virtual_cwd, sizeof(state->cwd));
    state->exitStatus = g_guest_exit_status;
    memcpy(state->jumpSlots, g_jump_slots, sizeof(g_jump_slots));
    proc->hostErrno = errno;
    proc->guestErrno = g_errno_slot ? *(int *)(uintptr_t)g_errno_slot : 0;
}

static void kg_proc_apply(KGProc *proc) {
    KGProcState *state = &proc->saved;
    g_imageCount = state->imageCount;
    if (g_imageCount > 0)
        memcpy(g_images, state->images, sizeof(KGLoadedImage) * (size_t)g_imageCount);
    g_trampoline_page = state->trampolinePage;
    g_data_page = state->dataPage;
    g_trampoline_count = state->trampolineCount;
    g_data_count = state->dataCount;
    g_guest_heap = state->heap;
    g_guest_heap_used = state->heapUsed;
    g_tlsBlock = state->tlsBlock;
    g_tlsUsed = state->tlsUsed;
    g_guest_progname = state->progname;
    g_errno_slot = state->errnoSlot;
    memcpy(g_guest_path, state->guestPath, sizeof(state->guestPath));
    memcpy(g_executable_dir, state->executableDir, sizeof(state->executableDir));
    memcpy(g_virtual_cwd, state->cwd, sizeof(state->cwd));
    kg_sync_host_cwd(g_virtual_cwd);
    g_guest_exit_status = state->exitStatus;
    memcpy(g_jump_slots, state->jumpSlots, sizeof(g_jump_slots));
    g_currentGuestPid = proc->pid;
    g_currentForkSerial = proc->forkSerial;
    if (g_errno_slot) *(int *)(uintptr_t)g_errno_slot = proc->guestErrno;
    errno = proc->hostErrno;
}

static void kg_proc_report(const char *format, ...) {
    if (!KGDarwinJITReportLine) return;
    char line[1536];
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    KGDarwinJITReportLine("%s", line);
}

static void kg_fd_mark_open(KGProc *proc, int fd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS) return;
    if (proc->fdOpen[fd] && proc->fdGen[fd] == g_fdGen[fd]) return;
    if (g_fdRefs[fd] == 0) g_fdGen[fd]++;
    proc->fdOpen[fd] = 1;
    proc->fdGen[fd] = (uint16_t)g_fdGen[fd];
    g_fdRefs[fd]++;
}

// Returns 1 when the host descriptor should really be closed.
static int kg_fd_mark_closed(KGProc *proc, int fd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS) return 0;
    if (!proc->fdOpen[fd] || proc->fdGen[fd] != g_fdGen[fd]) return 0;
    proc->fdOpen[fd] = 0;
    if (g_fdRefs[fd] > 0) g_fdRefs[fd]--;
    if (g_fdRefs[fd] > 0) return 0;
    g_fdRefs[fd] = 0;
    g_fdGen[fd]++;
    return 1;
}

static void kg_pipe_release_fd(KGProc *proc, int fd);

// dup2 in one process must not move the shared host descriptor, so the target
// guest fd points at a private dup() instead.
static int kg_fd_resolve(KGProc *proc, int fd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS) return fd;
    int mapped = proc->fdMap[fd];
    return mapped > 0 ? mapped : fd;
}

// A descriptor another process still holds stays open in the host, but this
// process closed its copy: further use must fail like a real post-fork close.
static int kg_fd_closed_for(KGProc *proc, int fd) {
    if (!proc || fd < 0 || fd >= KG_MAX_TRACKED_FDS) return 0;
    if (g_fdRefs[fd] <= 0) return 0; // never tracked: a host-library fd
    return !proc->fdOpen[fd] || proc->fdGen[fd] != g_fdGen[fd];
}

// exec() closes descriptors marked FD_CLOEXEC; dpkg relies on that to detect
// a failed exec through its error pipe.
static void kg_proc_close_cloexec(KGProc *proc) {
    if (!proc) return;
    for (int fd = 3; fd < KG_MAX_TRACKED_FDS; fd++) {
        if (!proc->fdOpen[fd] || proc->fdGen[fd] != g_fdGen[fd]) continue;
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0 || !(flags & FD_CLOEXEC)) continue;
        int reallyClosed = kg_fd_mark_closed(proc, fd);
        kg_pipe_release_fd(proc, fd);
        if (!reallyClosed) continue;
        g_fdPipe[fd] = 0;
        g_fdPipeWrite[fd] = 0;
        close(fd);
    }
}

static void kg_proc_drop_fds(KGProc *proc) {
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) {
        if (!proc->fdOpen[fd] || proc->fdGen[fd] != g_fdGen[fd]) continue;
        proc->fdOpen[fd] = 0;
        kg_pipe_release_fd(proc, fd);
        if (g_fdRefs[fd] > 0) g_fdRefs[fd]--;
        if (g_fdRefs[fd] > 0) continue;
        g_fdRefs[fd] = 0;
        g_fdGen[fd]++;
        g_fdPipe[fd] = 0;
        g_fdPipeWrite[fd] = 0;
        if (fd > 2) close(fd);
    }
}

// --- processes -------------------------------------------------------------


static KGProc *kg_proc_current(void) {
    return g_currentProc >= 0 ? &g_procs[g_currentProc] : NULL;
}

static int kg_proc_wake_select(int timedOut) {
    int woke = 0;
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used || proc->state != KGProcBlockedSelect) continue;
        proc->state = KGProcRunnable;
        if (timedOut) proc->selectTimedOut = 1;
        woke = 1;
    }
    return woke;
}

static void kg_proc_wake_waiters(KGProc *exited) {
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used || proc->state != KGProcBlockedChild) continue;
        if (proc->pid != exited->parentPID) continue;
        if (proc->blockedChild < 0 || proc->blockedChild == exited->pid) {
            proc->state = KGProcRunnable;
            proc->blockedChild = 0;
        }
    }
}

// Writable image segments (__DATA, __BSS, ...) are shared too: dpkg's child
// writes p1[1] = -1 in a static array right after fork, and its parent must
// keep the value it had. Snapshot those ranges per process like the heap.
static void kg_proc_free_regions(KGProc *proc) {
    for (int index = 0; index < proc->regionCount; index++) free(proc->regions[index].save);
    proc->regionCount = 0;
}

static void kg_proc_build_regions(KGProc *proc) {
    kg_proc_free_regions(proc);
    for (int image = 0; image < proc->saved.imageCount; image++) {
        KGLoadedImage *loaded = &proc->saved.images[image];
        for (int index = 0; index < loaded->image.nsegments; index++) {
            KGSegment *segment = &loaded->image.segments[index];
            if (!segment->writable || !segment->vmsize || !segment->host) continue;
            if (proc->regionCount >= KG_MAX_PROC_REGIONS) return;
            KGProcRegion *region = &proc->regions[proc->regionCount++];
            region->address = segment->host;
            region->size = (size_t)segment->vmsize;
            region->save = malloc(region->size);
            if (region->save)
                memcpy(region->save, (void *)(uintptr_t)region->address, region->size);
        }
    }
}

static void kg_proc_save_regions(KGProc *proc) {
    for (int index = 0; index < proc->regionCount; index++)
        if (proc->regions[index].save)
            memcpy(proc->regions[index].save, (void *)(uintptr_t)proc->regions[index].address,
                   proc->regions[index].size);
}

static void kg_proc_restore_regions(KGProc *proc) {
    for (int index = 0; index < proc->regionCount; index++)
        if (proc->regions[index].save)
            memcpy((void *)(uintptr_t)proc->regions[index].address, proc->regions[index].save,
                   proc->regions[index].size);
}

// A forked child shares the parent's heap region, so a child write (dpkg
// strips the trailing slash of its control directory in the child, for one)
// would be visible to the parent. Swap the used heap bytes per process; the
// heap is at most a few hundred KB during a dpkg run.
static void kg_proc_save_heap(KGProc *proc) {
    size_t used = proc->saved.heapUsed;
    proc->heapSaveUsed = 0;
    if (!proc->saved.heap || used == 0) return;
    // A failed exec may have munmapped the freshly mapped heap; saving it
    // would fault.
    if (!kg_guest_mapped((uint64_t)(uintptr_t)proc->saved.heap, 1)) return;
    if (proc->heapSaveSize < used) {
        uint8_t *grown = realloc(proc->heapSave, used);
        if (!grown) return;
        proc->heapSave = grown;
        proc->heapSaveSize = used;
    }
    memcpy(proc->heapSave, proc->saved.heap, used);
    proc->heapSaveUsed = used;
}

static void kg_proc_restore_heap(KGProc *proc) {
    if (!proc->saved.heap || proc->heapSaveUsed == 0) return;
    if (!kg_guest_mapped((uint64_t)(uintptr_t)proc->saved.heap, proc->heapSaveUsed)) return;
    memcpy(proc->saved.heap, proc->heapSave, proc->heapSaveUsed);
}

// Guest stdio is the host FILE object, so the host's fd 0/1/2 has to follow
// whichever process owns it. Only one process runs at a time, so moving the
// host descriptors on a switch is safe and makes dup2(…, 1) work in scripts.
// Saved stdio copies live well above the descriptors the guest opens, and
// every process gets its own copies: a fork must not let one process's
// dup2(..., 1) take away another process's stdout.
static int kg_stdio_dup(int fd) {
    if (fd < 0) return -1;
    int copy = fcntl(fd, F_DUPFD, 900);
    if (copy < 0) copy = fcntl(fd, F_DUPFD, 600);
    if (copy < 0) copy = fcntl(fd, F_DUPFD, 512);
    if (copy < 0) copy = dup(fd);
    return copy;
}

// A zombie never writes again, so its saved stdio copies must go: a copy of a
// method pipe's write end would otherwise keep the parent's reader from seeing
// EOF (and the parent cannot reap while it is blocked in select()).
static void kg_proc_close_stdio(KGProc *proc) {
    for (int slot = 0; slot < 3; slot++) {
        if (proc->stdioFds[slot] > 2) close(proc->stdioFds[slot]);
        proc->stdioFds[slot] = -1;
    }
}

static void kg_proc_apply_stdio(KGProc *proc) {
    if (getenv("KAGURA_FORK_TRACE"))
        kg_proc_report("stdio-errors pid=%d in=%d out=%d err=%d\n", proc->pid,
                       ferror(stdin), ferror(stdout), ferror(stderr));
    for (int slot = 0; slot < 3; slot++) {
        // Another virtual process may have changed the host stdio descriptor
        // since this process last ran. Restore its mapped redirection as well
        // as unredirected stdio on every switch.
        if (getenv("KAGURA_FORK_TRACE")) {
            struct stat st, copy;
            int hs = fstat(slot, &st), hc = fstat(proc->stdioFds[slot], &copy);
            kg_proc_report("apply-stdio pid=%d slot=%d saved=%d host(%d,%llu) copy(%d,%llu)\n",
                           proc->pid, slot, proc->stdioFds[slot], hs,
                           hs == 0 ? (unsigned long long)st.st_size : 0ULL, hc,
                           hc == 0 ? (unsigned long long)copy.st_size : 0ULL);
        }
        int wanted = proc->fdMap[slot] > 0 ? proc->fdMap[slot] : proc->stdioFds[slot];
        if (wanted == slot) continue;
        if (wanted < 0) continue;
        dup2(wanted, slot);
        if (getenv("KAGURA_FORK_TRACE")) {
            struct stat st = {0}; char type = '?';
            if (fstat(slot, &st) == 0)
                type = S_ISREG(st.st_mode) ? 'f' : S_ISFIFO(st.st_mode) ? 'p' : 'o';
            kg_proc_report("apply-stdio-done pid=%d slot=%d from=%d now(%c,%llu)\n",
                           proc->pid, slot, wanted, type, (unsigned long long)st.st_size);
        }
    }
}

static uint64_t kg_call_guest(HvCpu *cpu, uint64_t function, uint64_t a0, uint64_t a1,
                              char *error, size_t errorSize);
extern int g_guestRunDepth;

// Run an image's static initializers (__mod_init_func): C++ globals in apt
// depend on them, and the loader never goes through dyld.
static void kg_run_image_initializers(KGProc *proc) {
    for (int image = proc->saved.imageCount - 1; image >= 0; image--) {
        KGLoadedImage *loaded = &proc->saved.images[image];
        const struct mach_header_64 *header = (const struct mach_header_64 *)loaded->image.data;
        if (!header || header->magic != MH_MAGIC_64) continue;
        const struct load_command *command = (const void *)(header + 1);
        for (uint32_t index = 0; index < header->ncmds; index++) {
            if (command->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *segment = (const void *)command;
                const struct section_64 *section = (const void *)(segment + 1);
                for (uint32_t sectionIndex = 0; sectionIndex < segment->nsects;
                     sectionIndex++, section++) {
                    int pointers = (section->flags & SECTION_TYPE) == S_MOD_INIT_FUNC_POINTERS;
                    int offsets = !strcmp(section->sectname, "__init_offsets");
                    if (!pointers && !offsets) continue;
                    if (!section->size || section->addr < loaded->image.minVM) continue;
                    uint64_t start = loaded->base + (section->addr - loaded->image.minVM);
                    uint64_t count = section->size / (pointers ? sizeof(uint64_t) : sizeof(uint32_t));
                    if (getenv("KG_TRACE"))
                        fprintf(stderr, "init[%d] %s section %s count=%llu\n", image,
                                loaded->path, section->sectname,
                                (unsigned long long)count);
                    for (uint64_t slot = 0; slot < count; slot++) {
                        uint64_t function;
                        if (pointers) {
                            function = *(const uint64_t *)(uintptr_t)(start + slot * 8);
                        } else {
                            uint32_t offset = *(const uint32_t *)(uintptr_t)(start + slot * 4);
                            function = offset ? loaded->base + offset : 0;
                        }
                        if (!function) continue;
                        char error[256] = {0};
                        kg_call_guest(proc->cpu, function, 0, 0, error, sizeof(error));
                        if (proc->cpu->halted) {
                            if (getenv("KG_TRACE"))
                                fprintf(stderr, "init[%d] %s function %llx did not return (pc=%llx)\n",
                                        image, loaded->path,
                                        (unsigned long long)function,
                                        (unsigned long long)proc->cpu->pc);
                            proc->cpu->halted = 0;
                        }
                    }
                }
            }
            command = (const void *)((const uint8_t *)command + command->cmdsize);
        }
    }
}

// Henge keeps its own list of live CPUs so code-page protection can walk every
// TLB. Our processes each own an HvCpu and only one runs at a time, so the list
// must follow the scheduler: leave a reaped process's CPU there and the next
// translation dereferences freed memory.
static void kg_proc_register_cpu(KGProc *proc) {
    if (!g_procMachine || !proc || !proc->cpu) return;
    uint32_t index = proc->cpu->index;
    if (index >= HV_MAX_CPUS) index = 0;
    g_procMachine->cpus[index] = proc->cpu;
    if (index == 0) g_procMachine->cpu = proc->cpu;
    if (g_procMachine->ncpus <= (int)index) g_procMachine->ncpus = (int)index + 1;
}

static void kg_proc_unregister_cpu(KGProc *proc) {
    if (!g_procMachine || !proc || !proc->cpu) return;
    for (int slot = 0; slot < HV_MAX_CPUS; slot++)
        if (g_procMachine->cpus[slot] == proc->cpu) g_procMachine->cpus[slot] = NULL;
    if (g_procMachine->cpu == proc->cpu) g_procMachine->cpu = NULL;
}

static void kg_proc_switch_to(int index) {
    KGProc *from = kg_proc_current();
    KGProc *to = &g_procs[index];
    if (from) {
        // A host FILE buffer belongs to the currently running guest. Flush it
        // before the scheduler installs another process's descriptors.
        fflush(stdout);
        fflush(stderr);
        FILE *streams[] = { stdin, stdout, stderr };
        for (int slot = 0; slot < 3; slot++)
            from->stdioStatus[slot] = streams[slot]->_flags & (__SERR | __SEOF);
        kg_proc_capture(from);
        if (from->stackBase && from->stackSize) {
            if (!from->stackSave) from->stackSave = malloc(from->stackSize);
            if (from->stackSave)
                memcpy(from->stackSave, from->stackBase, from->stackSize);
        }
        kg_proc_save_heap(from);
        kg_proc_save_regions(from);
    }
    if (getenv("KAGURA_SWITCH_DEBUG"))
        kg_proc_report("switch: %d -> %d bases %p/%p save=%p restore=%d used=%zu/%zu saveUsed=%zu\n",
                       from ? from->pid : -1, to->pid,
                       (void *)(from ? from->stackBase : NULL), (void *)to->stackBase,
                       (void *)to->stackSave, to->stackSave ? 1 : 0,
                       g_guest_heap_used, to->saved.heapUsed, to->heapSaveUsed);
    if (to->stackBase && to->stackSize && to->stackSave)
        memcpy(to->stackBase, to->stackSave, to->stackSize);
    kg_proc_restore_heap(to);
    kg_proc_restore_regions(to);
    g_currentProc = index;
    kg_proc_register_cpu(to);
    kg_proc_apply(to);
    kg_proc_apply_stdio(to);
    FILE *streams[] = { stdin, stdout, stderr };
    for (int slot = 0; slot < 3; slot++)
        streams[slot]->_flags = (streams[slot]->_flags & ~(__SERR | __SEOF)) |
                                to->stdioStatus[slot];
}

static int kg_proc_advance(void) {
    if (g_currentProc < 0) return 0;
    for (int offset = 1; offset <= KG_MAX_PROCS; offset++) {
        int index = (g_currentProc + offset) % KG_MAX_PROCS;
        KGProc *proc = &g_procs[index];
        if (!proc->used || proc->state != KGProcRunnable) continue;
        kg_proc_switch_to(index);
        return 1;
    }
    return 0;
}

static int kg_proc_init(HvCpu *cpu) {
    memset(g_procs, 0, sizeof(g_procs));
    memset(g_pipes, 0, sizeof(g_pipes));
    g_virtualPidNext = KG_VIRTUAL_PID_BASE;
    g_procYield = 0;
    KGProc *root = &g_procs[0];
    root->used = 1;
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) root->fdMap[fd] = -1;
    root->pid = (int)getpid();
    root->forkSerial = g_forkSerial;
    g_currentGuestPid = root->pid;
    g_currentForkSerial = root->forkSerial;
    // Data imports (__stdinp/__stdoutp/__stderrp) resolve while the image is
    // loaded, before any process exists, so their FILE proxies are created with
    // owner 0 and are invisible to every process afterwards. Hand them to the
    // root now.
    for (int index = 0; index < g_file_proxy_count; index++) {
        if (g_file_proxies[index].owner != 0) continue;
        g_file_proxies[index].owner = root->pid;
        g_file_proxies[index].serial = root->forkSerial;
    }
    root->state = KGProcRunning;
    root->cpu = malloc(sizeof(HvCpu));
    if (!root->cpu) return 0;
    *root->cpu = *cpu;
    kg_proc_register_cpu(root);
    root->stackBase = g_processStackBase;
    root->stackSize = g_processStackSize;
    g_currentProc = 0;
    memset(g_fdRefs, 0, sizeof(g_fdRefs));
    memset(g_fdPipe, 0, sizeof(g_fdPipe));
    for (int slot = 0; slot < 3; slot++) {
        int copy = kg_stdio_dup(slot);
        root->stdioFds[slot] = copy >= 0 ? copy : slot;
    }
    memset(g_fdPipeWrite, 0, sizeof(g_fdPipeWrite));
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) root->fdMap[fd] = -1;
    kg_fd_mark_open(root, 0);
    kg_fd_mark_open(root, 1);
    kg_fd_mark_open(root, 2);
    for (int fd = 3; fd < KG_MAX_TRACKED_FDS; fd++)
        if (g_inheritedFDs[fd]) kg_fd_mark_open(root, fd);
    kg_proc_capture(root);
    kg_proc_build_regions(root);
    kg_proc_apply_stdio(root);
    return 1;
}

static int kg_proc_count_live(void);
static void kg_install_probes(void);
static int g_probeCount;

// Diagnose the emulated TLS: call libapt's thread_local accessor and show the
// object it returns. A zeroed object means the compiler's guard/initializer
// path did not run against the address __tls_get_addr hands out.
static void kg_probe_error_object(HvCpu *cpu) {
    uint64_t function = kg_find_export("__Z12_GetErrorObjv", -1);
    if (!function) {
        kg_proc_report("tlsprobe: _GetErrorObj not found\n");
        return;
    }
    char error[256] = {0};
    uint64_t first = kg_call_guest(cpu, function, 0, 0, error, sizeof(error));
    uint64_t second = kg_call_guest(cpu, function, 0, 0, error, sizeof(error));
    kg_proc_report("tlsprobe: pid=%d tp=%llx first=%llx second=%llx\n",
                   kg_proc_current() ? kg_proc_current()->pid : -1,
                   (unsigned long long)cpu->tpidr_el0,
                   (unsigned long long)first, (unsigned long long)second);
    if (first) {
        const uint64_t *words = (const uint64_t *)(uintptr_t)first;
        kg_proc_report("tlsprobe: obj %llx %llx %llx %llx %llx %llx %llx %llx\n",
                       (unsigned long long)words[0], (unsigned long long)words[1],
                       (unsigned long long)words[2], (unsigned long long)words[3],
                       (unsigned long long)words[4], (unsigned long long)words[5],
                       (unsigned long long)words[6], (unsigned long long)words[7]);
    }
}

static int kg_proc_fork(HvCpu *cpu) {
    int index = -1;
    for (int candidate = 1; candidate < KG_MAX_PROCS; candidate++) {
        if (!g_procs[candidate].used) { index = candidate; break; }
    }
    if (index < 0) {
        kg_proc_report("proc: fork failed, %d live\n", kg_proc_count_live());
        kg_set_guest_errno(EAGAIN);
        return -1;
    }
    KGProc *parent = kg_proc_current();
    if (!parent) { kg_set_guest_errno(EAGAIN); return -1; }
    kg_proc_capture(parent);
    KGProc *child = &g_procs[index];
    memset(child, 0, sizeof(*child));
    child->cpu = malloc(sizeof(HvCpu));
    if (!child->cpu) { kg_set_guest_errno(ENOMEM); return -1; }
    *child->cpu = *cpu;
    g_procTraceCounts[index] = 0;
    g_forkSerial++;
    child->used = 1;
    child->pid = g_virtualPidNext++;
    child->forkSerial = g_forkSerial;
    child->state = KGProcRunnable;
    child->parentPID = parent->pid;
    child->saved = parent->saved;
    FILE *streams[] = { stdin, stdout, stderr };
    for (int slot = 0; slot < 3; slot++)
        child->stdioStatus[slot] = streams[slot]->_flags & (__SERR | __SEOF);
    // Snapshot the parent's heap now: the parent keeps running and may free or
    // overwrite the very objects (std::string arguments, for one) the child
    // inherited. Without this the child sees the parent's later writes.
    kg_proc_save_heap(child);
    if (getenv("KAGURA_SWITCH_DEBUG"))
        kg_proc_report("fork: pid=%d heap snapshot used=%zu heapUsed=%zu\n",
                       child->pid, child->heapSaveUsed, child->saved.heapUsed);
    memcpy(child->fdOpen, parent->fdOpen, sizeof(child->fdOpen));
    memcpy(child->fdGen, parent->fdGen, sizeof(child->fdGen));
    memcpy(child->pipeGen, parent->pipeGen, sizeof(child->pipeGen));
    // The child inherits the descriptors the parent is actually using: after a
    // guest dup2 (dash redirecting a command) that is fdMap[slot], not the
    // saved stdio copy. Duplicating the host fd keeps the parent's copy intact.
    for (int slot = 0; slot < 3; slot++) {
        int inherited = parent->fdMap[slot] > 0 ? parent->fdMap[slot] : parent->stdioFds[slot];
        if (getenv("KAGURA_FORK_TRACE")) {
            struct stat st = {0}; char type = '?';
            if (fstat(inherited, &st) == 0)
                type = S_ISREG(st.st_mode) ? 'f' : S_ISFIFO(st.st_mode) ? 'p' : 'o';
            struct stat cst = {0}; char ctype = '?';
            if (fstat(slot, &cst) == 0)
                ctype = S_ISREG(cst.st_mode) ? 'f' : S_ISFIFO(cst.st_mode) ? 'p' : 'o';
            kg_proc_report("fork-inherit child=%d slot=%d inherited=%d(%c) map=%d saved=%d "
                           "hostslot=%d(%c) size=%llu/%llu\n",
                           child->pid, slot, inherited, type, parent->fdMap[slot],
                           parent->stdioFds[slot], slot, ctype,
                           (unsigned long long)st.st_size, (unsigned long long)cst.st_size);
        }
        int copy = kg_stdio_dup(inherited);
        child->stdioFds[slot] = copy >= 0 ? copy : inherited;
    }
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++)
        if (child->fdOpen[fd]) g_fdRefs[fd]++;
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) child->fdMap[fd] = parent->fdMap[fd];
    for (int fd = 0; fd < KG_MAX_TRACKED_FDS; fd++) {
        if (child->fdMap[fd] > 0) g_fdRefs[child->fdMap[fd]]++;
        if (!parent->pipeOpen[fd] || !g_fdPipe[fd]) continue;
        child->pipeOpen[fd] = 1;
        if (g_fdPipeWrite[fd]) g_pipes[g_fdPipe[fd] - 1].writers++;
        else g_pipes[g_fdPipe[fd] - 1].readers++;
    }
    child->stackBase = parent->stackBase;
    child->stackSize = parent->stackSize;
    if (child->stackBase && child->stackSize) {
        child->stackSave = malloc(child->stackSize);
        if (!child->stackSave) {
            free(child->cpu);
            memset(child, 0, sizeof(*child));
            kg_set_guest_errno(ENOMEM);
            return -1;
        }
        memcpy(child->stackSave, child->stackBase, child->stackSize);
    }
    if (getenv("KAGURA_PROC_TRACE"))
        kg_proc_report("fork: %d refs 0/1/2 = %d/%d/%d\n", child->pid,
                       g_fdRefs[0], g_fdRefs[1], g_fdRefs[2]);
    // Snapshot the heap as well as the stack: the parent keeps running in the
    // same region until the child is scheduled.
    kg_proc_save_heap(child);
    kg_proc_build_regions(child);
    child->hostErrno = parent->hostErrno;
    child->guestErrno = parent->guestErrno;
    child->cpu->x[0] = 0; // fork returns 0 in the child
    // Resume after the SVC (the trampoline's ret); resuming at the SVC itself
    // would re-enter fork forever.
    child->cpu->pc = cpu->pc + 4;
    child->cpu->halted = 0;
    if (getenv("KAGURA_SWITCH_DEBUG")) {
        const uint64_t *words = (const uint64_t *)(uintptr_t)cpu->sp;
        char dump[640];
        int used = 0;
        for (int index = 0; index < 32 && words; index++)
            used += snprintf(dump + used, sizeof(dump) - (size_t)used, " %llx",
                             (unsigned long long)words[index]);
        kg_proc_report("forkstack: pid=%d sp=%llx%s\n", parent->pid,
                       (unsigned long long)cpu->sp, dump);
        kg_proc_report("forkregs: x19=%llx x20=%llx x21=%llx x22=%llx x23=%llx x24=%llx x25=%llx x26=%llx x27=%llx x28=%llx\n",
                       (unsigned long long)cpu->x[19], (unsigned long long)cpu->x[20],
                       (unsigned long long)cpu->x[21], (unsigned long long)cpu->x[22],
                       (unsigned long long)cpu->x[23], (unsigned long long)cpu->x[24],
                       (unsigned long long)cpu->x[25], (unsigned long long)cpu->x[26],
                       (unsigned long long)cpu->x[27], (unsigned long long)cpu->x[28]);
    }
    kg_proc_report("proc: %d forked %d pc=%llx sp=%llx lr=%llx childpc=%llx\n",
                   parent->pid, child->pid, (unsigned long long)cpu->pc,
                   (unsigned long long)cpu->sp, (unsigned long long)cpu->x[30],
                   (unsigned long long)child->cpu->pc);
    return child->pid;
}

static int kg_proc_owns_region(const KGProc *proc, uint64_t base) {
    if (!proc || !proc->used) return 0;
    if ((uint64_t)(uintptr_t)proc->saved.heap == base ||
        proc->saved.trampolinePage == base ||
        (uint64_t)(uintptr_t)proc->stackBase == base) return 1;
    for (int index = 0; index < proc->saved.imageCount; index++)
        if (proc->saved.images[index].base == base) return 1;
    return 0;
}

// Discard only mappings owned by this image and not referenced by another
// live process. Forked processes can share the old image, heap and stack.
static void kg_proc_release_image(KGProc *owner) {
    if (!g_procMachine || !owner) return;
    int release[HV_MAX_RAM], count = 0;
    for (int slot = 0; slot < g_procMachine->nram; slot++) {
        HvRam *ram = &g_procMachine->ram[slot];
        if (!ram->size || !kg_proc_owns_region(owner, ram->pa)) continue;
        int shared = 0;
        for (int i = 0; i < KG_MAX_PROCS; i++) {
            KGProc *other = &g_procs[i];
            if (other == owner || !other->used || other->state == KGProcZombie) continue;
            if (kg_proc_owns_region(other, ram->pa)) { shared = 1; break; }
        }
        if (!shared) release[count++] = slot;
    }
    if (!count) return;
    // Blocks retain HvRam pointers; flush before freeing page metadata or
    // reusing a slot, including caches of CPUs not currently registered.
    hv_flush_blocks(g_procMachine);
    for (int i = 0; i < KG_MAX_PROCS; i++) {
        if (!g_procs[i].used || !g_procs[i].cpu) continue;
        hv_tlb_flush(g_procs[i].cpu);
        hv_ret_clear(g_procs[i].cpu);
    }
    for (int i = 0; i < count; i++) {
        HvRam *ram = &g_procMachine->ram[release[i]];
        void *host = ram->host;
        size_t size = (size_t)ram->size;
        if (getenv("KAGURA_PROC_TRACE"))
            kg_proc_report("release pid=%d base=%llx size=%llu\n", owner->pid,
                           (unsigned long long)(uintptr_t)host, (unsigned long long)size);
        kg_guest_forget_range(owner, (uint64_t)(uintptr_t)host, size);
        hv_machine_release_ram(g_procMachine, host);
        munmap(host, size);
    }
}

static int kg_proc_reap(int wanted, int *status) {
    int found = -1;
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used || proc->state != KGProcZombie) continue;
        if (index == 0) continue; // the root is not a child
        if (!kg_proc_current() || proc->parentPID != kg_proc_current()->pid) continue;
        if (wanted >= 0 && proc->pid != wanted) continue;
        found = index;
        break;
    }
    if (found < 0) return -1;
    KGProc *proc = &g_procs[found];
    if (status) *status = proc->exitStatus;
    int pid = proc->pid;
    if (getenv("KAGURA_PROC_TRACE"))
        kg_proc_report("reap: %d refs 0/1/2 = %d/%d/%d\n", proc->pid,
                       g_fdRefs[0], g_fdRefs[1], g_fdRefs[2]);
    kg_proc_drop_fds(proc);
    for (int slot = 0; slot < 3; slot++) {
        if (proc->stdioFds[slot] > 2) close(proc->stdioFds[slot]);
        proc->stdioFds[slot] = -1;
    }
    if (getenv("KAGURA_PROC_TRACE"))
        kg_proc_report("reap: %d after refs = %d/%d/%d\n", proc->pid,
                       g_fdRefs[0], g_fdRefs[1], g_fdRefs[2]);
    kg_proc_free_regions(proc);
    kg_proc_release_image(proc);
    free(proc->stackSave);
    free(proc->heapSave);
    kg_proc_unregister_cpu(proc);
    free(proc->cpu);
    memset(proc, 0, sizeof(*proc));
    kg_file_proxy_collect();
    return pid;
}

static int kg_proc_pid_index(int pid) {
    if (pid < 0) return -1;
    for (int index = 1; index < KG_MAX_PROCS; index++)
        if (g_procs[index].used && g_procs[index].pid == pid) return index;
    return -1;
}

static int kg_proc_owner_alive(int pid) {
    return pid == 0 || pid == (int)getpid() || kg_proc_pid_index(pid) >= 0;
}

// A proxy can be reached by its owner and by any process forked after it was
// created (kg_file_proxy_visible). Once the owner is gone and no younger
// process is left, the host FILE can be closed and the slot reused; without
// this, a process that exits without fclose() leaks a slot and a descriptor.
static int kg_file_proxy_orphaned(const KGFileProxy *proxy) {
    if (!proxy->host) return 1;
    if (kg_proc_owner_alive(proxy->owner)) return 0;
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used || proc->state == KGProcZombie) continue;
        if (proc->forkSerial > proxy->serial) return 0;
    }
    return 1;
}

static void kg_file_proxy_collect(void) {
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_file_proxy_orphaned(proxy)) continue;
        if (proxy->host && !proxy->noSync) {
            FILE *host = (FILE *)(uintptr_t)proxy->host;
            if (host != stdin && host != stdout && host != stderr) fclose(host);
        }
        proxy->host = 0;
        proxy->guest = 0;
        proxy->noSync = 1;
    }
}

// A sequential child is a fork emulated inside this process: it exits before
// informing anyone, so the files it left open are unreachable from here on.
static void kg_file_proxy_retire_sequential(int depth) {
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (proxy->seqDepth != depth || depth == 0) continue;
        if (proxy->host && !proxy->noSync) {
            FILE *host = (FILE *)(uintptr_t)proxy->host;
            if (host != stdin && host != stdout && host != stderr) fclose(host);
        }
        proxy->host = 0;
        proxy->guest = 0;
        proxy->noSync = 1;
    }
}

static int kg_proc_has_virtual_children(void) {
    for (int index = 1; index < KG_MAX_PROCS; index++)
        if (g_procs[index].used && kg_proc_current() &&
            g_procs[index].parentPID == kg_proc_current()->pid) return 1;
    return 0;
}

static int kg_proc_has_child(int wanted) {
    for (int index = 1; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used) continue;
        if (wanted >= 0 && proc->pid != wanted) continue;
        return 1;
    }
    return 0;
}

static int kg_proc_count_live(void) {
    int live = 0;
    for (int index = 0; index < KG_MAX_PROCS; index++) {
        KGProc *proc = &g_procs[index];
        if (!proc->used) continue;
        if (proc->state == KGProcZombie) continue;
        live++;
    }
    return live;
}

extern unsigned long long KGDarwinJITSvcCount;
static volatile int g_watchdogRun;
static volatile int g_blockPrintCountdown;
static volatile unsigned long long g_blockEntries;
uint64_t KGDarwinJITLastGuestPc;
volatile int KGDarwinJITWatchActive;
static uint64_t g_storeWatchAddress;
static int g_storeWatchSlot = -1;
static unsigned long long g_storeWatchThread;

void KGDarwinJITClearStoreWatch(void);

__attribute__((noinline)) int KGDarwinJITSetStoreWatch(uint64_t address) {
    const char *mode = getenv("KAGURA_WATCH_STORE");
    if (mode && !strcmp(mode, "lldb")) {
        // LLDB owns the debug registers in this mode; just publish the address.
        g_storeWatchAddress = address;
        kg_proc_report("watchpoint: lldb addr=%llx\n", (unsigned long long)address);
        return 0;
    }
    if (KGDarwinJITWatchActive) KGDarwinJITClearStoreWatch();
    mach_port_t thread = mach_thread_self();
    arm_debug_state64_t state;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    kern_return_t kr = thread_get_state(thread, ARM_DEBUG_STATE64,
                                       (thread_state_t)&state, &count);
    if (kr != KERN_SUCCESS) {
        kg_proc_report("watchpoint: get_state kr=%d\n", (int)kr);
        mach_port_deallocate(mach_task_self(), thread);
        return (int)kr;
    }
    int slot = -1;
    for (int index = 0; index < 16; index++)
        if (!(state.__wcr[index] & 1ull)) { slot = index; break; }
    if (slot < 0) {
        mach_port_deallocate(mach_task_self(), thread);
        return -2;
    }
    state.__wvr[slot] = address & ~7ull;
    state.__wcr[slot] = (0xffull << 5) | (2ull << 3) | (1ull << 1) | 1ull;
    kr = thread_set_state(thread, ARM_DEBUG_STATE64,
                          (thread_state_t)&state, ARM_DEBUG_STATE64_COUNT);
    arm_debug_state64_t check;
    mach_msg_type_number_t checkCount = ARM_DEBUG_STATE64_COUNT;
    thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&check, &checkCount);
    kg_proc_report("watchpoint: set slot=%d addr=%llx kr=%d wcr=%llx wvr=%llx\n",
                   slot, (unsigned long long)address, (int)kr,
                   (unsigned long long)check.__wcr[slot],
                   (unsigned long long)check.__wvr[slot]);
    if (kr == KERN_SUCCESS) {
        g_storeWatchAddress = address;
        g_storeWatchSlot = slot;
        g_storeWatchThread = (unsigned long long)thread;
        KGDarwinJITWatchActive = 1;
        return 0;
    }
    mach_port_deallocate(mach_task_self(), thread);
    return (int)kr;
}

void KGDarwinJITClearStoreWatch(void) {
    if (g_storeWatchSlot < 0) return;
    mach_port_t thread = (mach_port_t)g_storeWatchThread;
    arm_debug_state64_t state;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    if (thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, &count) == KERN_SUCCESS) {
        state.__wcr[g_storeWatchSlot] &= ~1ull;
        thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, ARM_DEBUG_STATE64_COUNT);
    }
    mach_port_deallocate(mach_task_self(), thread);
    g_storeWatchSlot = -1;
    KGDarwinJITWatchActive = 0;
}

uint64_t KGDarwinJITWatchAddress(void) { return g_storeWatchAddress; }

static int g_stepPending;
static uint64_t g_stepThread;
static uint64_t g_stepWatch;

int KGDarwinJITStepPending(void) { return g_stepPending; }

// Clear the watchpoint and single-step the instruction that hit it, keeping the
// thread so the step exception can be serviced.
void KGDarwinJITArmSingleStep(void) {
    mach_port_t thread = mach_thread_self();
    arm_debug_state64_t state;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    if (thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, &count) == KERN_SUCCESS) {
        for (int index = 0; index < 16; index++) state.__wcr[index] &= ~1ull;
        state.__mdscr_el1 |= 1ull; // SS
        thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, ARM_DEBUG_STATE64_COUNT);
        g_stepThread = (uint64_t)thread;
        g_stepWatch = g_storeWatchAddress;
        g_stepPending = 1;
        KGDarwinJITWatchActive = 0;
        g_storeWatchSlot = -1;
        return;
    }
    mach_port_deallocate(mach_task_self(), thread);
}

void KGDarwinJITFinishSingleStep(void) {
    if (!g_stepPending) return;
    g_stepPending = 0;
    mach_port_t thread = (mach_port_t)g_stepThread;
    arm_debug_state64_t state;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    if (thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, &count) == KERN_SUCCESS) {
        state.__mdscr_el1 &= ~1ull;
        thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&state, ARM_DEBUG_STATE64_COUNT);
    }
    mach_port_deallocate(mach_task_self(), thread);
}

uint64_t KGDarwinJITSingleStepWatch(void) { return g_stepWatch; }

int KGDarwinJITGetGuestState(uint64_t *out) {
    KGProc *proc = kg_proc_current();
    if (!proc || !proc->cpu || !out) return 0;
    out[0] = proc->cpu->pc;
    out[1] = proc->cpu->x[30];
    out[2] = proc->cpu->x[0];
    out[3] = proc->cpu->x[1];
    out[4] = proc->cpu->x[2];
    out[5] = proc->cpu->x[3];
    out[6] = proc->cpu->x[19];
    out[7] = proc->cpu->x[23];
    return 1;
}
static unsigned long long g_machineThreadPort;

// Sample every host thread's PC from inside the process when the guest stops
// making progress. Guest PC alone cannot tell translation, memory fault
// handling or a host-call spin apart; the host PCs name the frame.
static void kg_report_host_threads(void) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
        kg_proc_report("threads: task_threads failed\n");
        return;
    }
    uintptr_t image = (uintptr_t)_dyld_get_image_header(0);
    kg_proc_report("threads: image=%llx count=%u blocks=%llu machine=%llu\n",
                   (unsigned long long)image, (unsigned)count,
                   (unsigned long long)g_blockEntries, g_machineThreadPort);
    if (g_procMachine) {
        kg_proc_report("threads: jit=%p cap=%zu used=%zu nram=%d\n",
                       (void *)g_procMachine->jit.base,
                       g_procMachine->jit.capacity, g_procMachine->jit.used,
                       g_procMachine->nram);
        for (int ram = 0; ram < g_procMachine->nram && ram < 6; ram++)
            kg_proc_report("threads: ram[%d]=%p size=%llu\n", ram,
                           (void *)g_procMachine->ram[ram].host,
                           (unsigned long long)g_procMachine->ram[ram].size);
    }
    for (mach_msg_type_number_t index = 0; index < count; index++) {
        arm_thread_state64_t state;
        mach_msg_type_number_t stateCount = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[index], ARM_THREAD_STATE64,
                             (thread_state_t)&state, &stateCount) == KERN_SUCCESS) {
            uint64_t pc = arm_thread_state64_get_pc(state);
            uint64_t lr = arm_thread_state64_get_lr(state);
            uint64_t sp = arm_thread_state64_get_sp(state);
            uint64_t fp = arm_thread_state64_get_fp(state);
            thread_basic_info_data_t basic;
            mach_msg_type_number_t basicCount = THREAD_BASIC_INFO_COUNT;
            const char *run = "?";
            int suspend = -1;
            if (thread_info(threads[index], THREAD_BASIC_INFO,
                            (thread_info_t)&basic, &basicCount) == KERN_SUCCESS) {
                suspend = basic.suspend_count;
                switch (basic.run_state) {
                case TH_STATE_RUNNING: run = "run"; break;
                case TH_STATE_STOPPED: run = "stopped"; break;
                case TH_STATE_WAITING: run = "wait"; break;
                case TH_STATE_UNINTERRUPTIBLE: run = "unint"; break;
                case TH_STATE_HALTED: run = "halted"; break;
                default: break;
                }
            }
            if ((unsigned long long)threads[index] == g_machineThreadPort) {
                uint64_t cpuPointer = state.__x[0];
                uint64_t probe = cpuPointer + offsetof(HvCpu, index);
                vm_address_t region = (vm_address_t)probe;
                vm_size_t regionSize = 0;
                vm_region_basic_info_data_64_t info;
                mach_port_t object = MACH_PORT_NULL;
                mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
                kern_return_t kr = vm_region_64(mach_task_self(), &region,
                                                &regionSize, VM_REGION_BASIC_INFO_64,
                                                (vm_region_info_t)&info, &infoCount,
                                                &object);
                if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
                kg_proc_report("threads:   machine x0=%llx x1=%llx x8=%llx x9=%llx x19=%llx x20=%llx\n",
                               (unsigned long long)state.__x[0], (unsigned long long)state.__x[1],
                               (unsigned long long)state.__x[8], (unsigned long long)state.__x[9],
                               (unsigned long long)state.__x[19], (unsigned long long)state.__x[20]);
                kg_proc_report("threads:   sizeof(HvCpu)=%zu indexOff=%zu procCpu=%llx probe=%llx kr=%d start=%llx size=%llx\n",
                               sizeof(HvCpu), offsetof(HvCpu, index),
                               (unsigned long long)(uintptr_t)(kg_proc_current() ? kg_proc_current()->cpu : NULL),
                               (unsigned long long)probe, (int)kr,
                               (unsigned long long)region, (unsigned long long)regionSize);
            }
            kg_proc_report("threads: [%u]%s pc=%llx (+%llx) lr=%llx sp=%llx fp=%llx %s susp=%d cpu=%d\n",
                           (unsigned)index,
                           (unsigned long long)threads[index] == g_machineThreadPort ? "*" : "",
                           (unsigned long long)pc,
                           (unsigned long long)(pc - image),
                           (unsigned long long)lr, (unsigned long long)sp,
                           (unsigned long long)fp, run, suspend,
                           suspend >= 0 ? (int)basic.cpu_usage : -1);
        } else {
            kg_proc_report("threads: [%u] state failed\n", (unsigned)index);
        }
        mach_port_deallocate(mach_task_self(), threads[index]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads,
                  count * sizeof(thread_t));
}

static void *kg_watchdog(void *argument) {
    (void)argument;
    while (g_watchdogRun) {
        usleep(2000000);
        if (!g_watchdogRun) break;
        static unsigned long long lastSvc;
        static int samples;
        unsigned long long svc = KGDarwinJITSvcCount;
        if (svc == lastSvc) {
            g_blockPrintCountdown = 200;
            if (samples < 6) { samples++; kg_report_host_threads(); }
        } else {
            samples = 0;
        }
        lastSvc = svc;
        int index = g_currentProc;
        if (index < 0 || !g_procs[index].used) continue;
        KGProc *proc = &g_procs[index];
        kg_proc_report("watchdog: pid=%d state=%d pc=%llx lr=%llx sp=%llx x0=%llx call=%s\n",
                       proc->pid, proc->state,
                       (unsigned long long)proc->cpu->pc,
                       (unsigned long long)proc->cpu->x[30],
                       (unsigned long long)proc->cpu->sp,
                       (unsigned long long)proc->cpu->x[0],
                       KGCurrentHostCall());
        uint64_t q = proc->cpu->x[0];
        if (g_guest_heap && q >= (uint64_t)(uintptr_t)g_guest_heap &&
            q + 0x60 < (uint64_t)(uintptr_t)g_guest_heap + KG_GUEST_HEAP_SIZE &&
            (q & 7) == 0) {
            uint64_t items = *(uint64_t *)(uintptr_t)(q + 0x30);
            uint64_t workers = *(uint64_t *)(uintptr_t)(q + 0x38);
            uint64_t depth = *(uint64_t *)(uintptr_t)(q + 0x48);
            uint64_t maxDepth = *(uint64_t *)(uintptr_t)(q + 0x50);
            kg_proc_report("watchdog:   queue items=%llx workers=%llx depth=%llu max=%llu\n",
                           (unsigned long long)items, (unsigned long long)workers,
                           (unsigned long long)depth, (unsigned long long)maxDepth);
            uint64_t item = items;
            for (int node = 0; node < 6 && item >= (uint64_t)(uintptr_t)g_guest_heap &&
                 item + 0x68 < (uint64_t)(uintptr_t)g_guest_heap + KG_GUEST_HEAP_SIZE; node++) {
                uint64_t next = *(uint64_t *)(uintptr_t)(item + 0x60);
                kg_proc_report("watchdog:   item[%d]=%llx next=%llx\n", node,
                               (unsigned long long)item, (unsigned long long)next);
                if (next == item) break;
                item = next;
            }
        }
        uint64_t frame = proc->cpu->x[29];
        for (int depth = 0; depth < 10 && frame >= 0x100000000ull && (frame & 7) == 0; depth++) {
            const uint64_t *words = (const uint64_t *)(uintptr_t)frame;
            kg_proc_report("watchdog:   frame[%d] fp=%llx lr=%llx\n", depth,
                           (unsigned long long)frame, (unsigned long long)words[1]);
            if (words[0] <= frame) break;
            frame = words[0];
        }
    }
    return NULL;
}

// Guest-heap addresses cached between calls belong to one image. When a heap
// is unmapped, every cached pointer into it must be forgotten or the next user
// writes into a hole. Dropping only the affected entries keeps other processes'
// streams (proxy table) working.
static int kg_guest_in_range(uint64_t address, uint64_t base, size_t size) {
    return address && address >= base && address - base < size;
}

static void kg_guest_forget_range(KGProc *owner, uint64_t base, size_t size) {
    for (int index = 0; index < g_file_proxy_count; index++) {
        KGFileProxy *proxy = &g_file_proxies[index];
        if (!kg_guest_in_range(proxy->guest, base, size)) continue;
        // Retire only: the host FILE owns a descriptor the guest may still use.
        proxy->host = 0;
        proxy->guest = 0;
    }
    for (int slot = 0; slot < KG_MAX_PATH_ARG; slot++)
        if (kg_guest_in_range((uint64_t)(uintptr_t)g_pathBuffers[slot], base, size))
            g_pathBuffers[slot] = NULL;
    for (int index = 0; index < g_directory_count; ) {
        if (kg_guest_in_range(g_directories[index].buffer, base, size)) {
            g_directories[index] = g_directories[--g_directory_count];
            continue;
        }
        index++;
    }
    if (kg_guest_in_range(g_guest_qsort_page, base, size)) g_guest_qsort_page = 0;
    if (kg_guest_in_range(g_guest_return_stub, base, size)) g_guest_return_stub = 0;
    if (kg_guest_in_range((uint64_t)(uintptr_t)g_tlsBlock, base, size)) g_tlsBlock = 0;
    if (kg_guest_in_range(g_errno_slot, base, size)) g_errno_slot = 0;
    // Data imports (__stdoutp, ___error, _environ, vtables) are proxied into
    // the guest heap and cached on the import. The next image must not inherit
    // a slot from the heap this exec just unmapped: the replacement mapping is
    // zero-filled, so the guest would read a NULL stream or errno pointer.
    for (int index = 0; index < g_host_import_count; index++) {
        KGHostImport *host = &g_host_imports[index];
        if (!kg_guest_in_range(host->guest, base, size)) continue;
        host->guest = 0;
    }
    if (kg_guest_in_range((uint64_t)(uintptr_t)g_guest_progname, base, size))
        g_guest_progname = NULL;
    if (owner) {
        if (kg_guest_in_range((uint64_t)(uintptr_t)owner->saved.tlsBlock, base, size))
            owner->saved.tlsBlock = 0;
        if (kg_guest_in_range(owner->saved.errnoSlot, base, size))
            owner->saved.errnoSlot = 0;
        if (kg_guest_in_range((uint64_t)(uintptr_t)owner->saved.progname, base, size))
            owner->saved.progname = NULL;
    }
}

int KGMachORunMachine(HvMachine *machine, HvCpu *cpu) {
    g_procMachine = machine;
    g_machineThreadPort = (unsigned long long)pthread_mach_thread_np(pthread_self());
    if (getenv("KAGURA_WATCHDOG")) {
        g_watchdogRun = 1;
        pthread_t thread;
        if (pthread_create(&thread, NULL, kg_watchdog, NULL) == 0) pthread_detach(thread);
    }
    // Tools ignore SIGPIPE and handle EPIPE; the host must not die when a
    // method's pipe closes first.
    signal(SIGPIPE, SIG_IGN);
    if (!kg_proc_init(cpu)) return -1;
    kg_install_probes();
    if (g_probeCount > 0 || getenv("KAGURA_WATCHDOG") || getenv("KAGURA_WATCH_STORE") ||
        getenv("KAGURA_TRACE_BUF") || getenv("KAGURA_CHILD_TRACE"))
        machine->block_probe = 1;
    kg_run_image_initializers(kg_proc_current());
    if (getenv("KAGURA_TLS_PROBE") && !kg_proc_current()->parentPID)
        kg_probe_error_object(cpu);
    for (;;) {
        KGProc *proc = kg_proc_current();
        proc->state = KGProcRunning;
        g_procYield = 0;
        // A yielded syscall left halted set so hv_run would return at once.
        proc->cpu->halted = 0;
        g_guestRunDepth++;
        if (getenv("KAGURA_LOOP_TRACE"))
            kg_proc_report("loop: pid=%d pc=%llx sp=%llx\n", proc->pid,
                           (unsigned long long)proc->cpu->pc,
                           (unsigned long long)proc->cpu->sp);
        int runReason = hv_run(proc->cpu);
        if (getenv("KAGURA_LOOP_TRACE"))
            kg_proc_report("loop: return reason=%d halted=%d pc=%llx\n", runReason,
                           proc->cpu->halted, (unsigned long long)proc->cpu->pc);
        if (proc->cpu->halted && !g_procYield && !g_exec_requested &&
            getenv("KAGURA_DEADLOCK_TRACE")) {
            static int haltedReports;
            static uint64_t lastReport;
            uint64_t stamp = kg_monotonic_ns();
            if (lastReport == 0 || stamp - lastReport > 1000000000ull) {
                lastReport = stamp;
                if (haltedReports++ < 8)
                    kg_proc_report("proc: %d halted pid=%d pc=%llx call=%s\n",
                                   proc->pid, proc->pid,
                                   (unsigned long long)proc->cpu->pc,
                                   KGCurrentHostCall());
            }
        }
        if (proc->execPending) {
            proc->execPending = 0;
            kg_proc_report("pending-exec pid=%d path=%s argc=%d\n",
                           proc->pid, proc->execPath, proc->execArgc);
            KGExecClear();
            snprintf(g_exec_path, sizeof(g_exec_path), "%s", proc->execPath);
            g_exec_argument_count = proc->execArgc;
            for (int index = 0; index < proc->execArgc; index++)
                g_exec_arguments[index] = proc->execArgs[index];
            g_exec_arguments[proc->execArgc] = NULL;
            g_exec_requested = 1;
        }
        if (g_exec_requested) {
            char path[KG_PATH_MAX];
            snprintf(path, sizeof(path), "%s", g_exec_path);
            static char *arguments[KG_EXEC_MAX_ARGS + 1];
            int count = g_exec_argument_count;
            for (int index = 0; index < count; index++) arguments[index] = g_exec_arguments[index];
            arguments[count] = NULL;
            char error[512] = {0};
            kg_proc_report("proc: %d exec %s argc=%d", proc->pid, path, count);
            for (int index = 1; index < count && index < 16; index++)
                kg_proc_report(" [%s]", arguments[index]);
            kg_proc_report("\n");
            KGExecClear();
            kg_proc_release_image(proc);
            proc->saved.errnoSlot = 0;
            if (KGMachOLoad(path, count, arguments, machine, proc->cpu, error,
                            sizeof(error)) != 0) {
                kg_proc_report("proc: %d exec failed: %s\n", proc->pid, error);
                proc->exitStatus = (127 & 0xff) << 8;
                proc->state = KGProcZombie;
                // KGMachOLoad may have unmapped the half-built heap.
                proc->saved.heap = NULL;
                proc->saved.heapUsed = 0;
                proc->heapSaveUsed = 0;
                kg_proc_drop_fds(proc);
                kg_proc_close_stdio(proc);
                kg_proc_wake_select(0);
                kg_proc_wake_waiters(proc);
                if (!kg_proc_advance()) break;
                continue;
            }
            // exec starts a fresh libc image with fresh stdio indicators.
            memset(proc->stdioStatus, 0, sizeof(proc->stdioStatus));
            clearerr(stdin);
            clearerr(stdout);
            clearerr(stderr);
            kg_file_sync_from_host();
            free(proc->stackSave);
            proc->stackSave = NULL;
            proc->stackBase = g_processStackBase;
            proc->stackSize = g_processStackSize;
            kg_proc_capture(proc);
            kg_proc_build_regions(proc);
            kg_run_image_initializers(proc);
            if (getenv("KAGURA_TLS_PROBE")) kg_probe_error_object(proc->cpu);
            continue;
        }
        if (g_procYield) {
            g_procYield = 0;
            if (!kg_proc_advance()) {
                kg_pipe_recount_all();
                // A reader whose writer is already gone must see EOF before we
                // wait for timed selects; otherwise the timed loop sleeps
                // forever while this process stays blocked.
                int readWoke = 0;
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedRead) continue;
                    if (waiting->blockedPipe < 0) continue;
                    if (g_pipes[waiting->blockedPipe].writers > 0) continue;
                    waiting->state = KGProcRunnable;
                    waiting->blockedPipe = -1;
                    readWoke = 1;
                }
                if (readWoke && kg_proc_advance()) continue;
                // A writer blocked on a full pipe can run again once space
                // appears or its reader is gone (that write returns EPIPE).
                int writeWoke = 0;
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedWrite) continue;
                    if (waiting->blockedPipe >= 0 &&
                        !kg_pipe_write_space(waiting->blockedPipe)) continue;
                    waiting->state = KGProcRunnable;
                    waiting->blockedPipe = -1;
                    writeWoke = 1;
                }
                if (writeWoke && kg_proc_advance()) continue;
                // A reader at the end of a pipe whose writer descriptor was
                // inherited but will never be closed by a runnable process
                // would wait forever. Nobody can write any more, so end it.
                // Writes done through host stdio cannot wake a select waiter,
                // so re-check the blocked sets first. Only when nothing at all
                // became ready do we force timeouts to break a real deadlock.
                int ready = 0;
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedSelect) continue;
                    if (!kg_select_ready_now(waiting)) continue;
                    waiting->state = KGProcRunnable;
                    ready = 1;
                }
                if (ready && kg_proc_advance()) continue;
                // Timed selects expire on their own deadline; a method pipe
                // waits forever until the parent sends its next request.
                uint64_t now = kg_monotonic_ns();
                int woke = 0, pendingTimed = 0, infinite = 0;
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedSelect) continue;
                    if (waiting->selectDeadline == 0) { infinite = 1; continue; }
                    if (waiting->selectDeadline <= now) {
                        waiting->state = KGProcRunnable;
                        waiting->selectTimedOut = 1;
                        woke = 1;
                    } else {
                        pendingTimed = 1;
                    }
                }
                if (woke && kg_proc_advance()) continue;
                if (pendingTimed) {
                    // Only deadlines in the future are left: let time pass.
                    static int idleSleeps;
                    if (getenv("KAGURA_DEADLOCK_TRACE") && ++idleSleeps % 2000 == 0) {
                        kg_proc_report("proc: idle 2s (%d live)\n", kg_proc_count_live());
                        for (int index = 0; index < KG_MAX_PROCS; index++) {
                            KGProc *idle = &g_procs[index];
                            if (!idle->used) continue;
                            kg_proc_report("proc:   %d state=%d pipe=%d child=%d pc=%llx\n",
                                           idle->pid, idle->state, idle->blockedPipe,
                                           idle->blockedChild,
                                           (unsigned long long)idle->cpu->pc);
                        }
                    }
                    usleep(1000);
                    continue;
                }
                // A read blocked on a pipe whose writer is gone can never make
                // progress: let it see EOF instead of spinning forever.
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedRead) continue;
                    if (waiting->blockedPipe < 0) continue;
                    int pipeIndex = waiting->blockedPipe;
                    kg_proc_report("proc: pipe %d writer never closes, forcing EOF (size=%ld)\n",
                                   pipeIndex, (long)lseek(waiting->blockedPipe >= 0
                                       ? g_pipes[pipeIndex].writeFd : -1, 0, SEEK_END));
                    g_pipes[pipeIndex].writers = 0;
                    if (g_pipes[pipeIndex].writeFd >= 0) {
                        close(g_pipes[pipeIndex].writeFd);
                        g_pipes[pipeIndex].writeFd = -1;
                    }
                    waiting->state = KGProcRunnable;
                    waiting->blockedPipe = -1;
                    woke = 1;
                }
                if (woke && kg_proc_advance()) continue;
                if (!infinite) {
                    // No select waiter blocks forever: stay in the loop.
                    continue;
                }
                // All remaining select waiters block forever: a real deadlock.
                // Break it so the harness reports instead of hanging.
                {
                    kg_proc_report("proc: deadlock break (pid=%d)\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1);
                    for (int index = 0; index < KG_MAX_PROCS; index++) {
                        KGProc *waiter = &g_procs[index];
                        if (!waiter->used) continue;
                        kg_proc_report("proc:  %d state=%d deadline=%llu pc=%llx nfds=%d\n",
                                       waiter->pid, waiter->state,
                                       (unsigned long long)waiter->selectDeadline,
                                       (unsigned long long)waiter->cpu->pc,
                                       waiter->selectNfds);
                        const fd_set *rd = waiter->selectHasRead ? &waiter->selectRead : NULL;
                        const fd_set *wr = waiter->selectHasWrite ? &waiter->selectWrite : NULL;
                        for (int fd = 0; fd < waiter->selectNfds && fd < FD_SETSIZE; fd++) {
                            if (!((rd && FD_ISSET(fd, rd)) || (wr && FD_ISSET(fd, wr)))) continue;
                            int hostFd = kg_fd_resolve(waiter, fd);
                            int slot = (hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS) ? g_fdPipe[hostFd] : 0;
                            kg_proc_report("proc:    fd=%d%s host=%d pipe=%d rr=%d\n", fd,
                                           (rd && FD_ISSET(fd, rd)) ? "r" : "w", hostFd, slot,
                                           (rd && FD_ISSET(fd, rd)) ? kg_pipe_read_ready(hostFd) : -1);
                        }
                    }
                }
                for (int index = 0; index < KG_MAX_PROCS; index++) {
                    KGProc *waiting = &g_procs[index];
                    if (!waiting->used || waiting->state != KGProcBlockedSelect) continue;
                    waiting->state = KGProcRunnable;
                    waiting->selectTimedOut = 1;
                    woke = 1;
                }
                if (woke && kg_proc_advance()) continue;
                if (!woke) {
                    kg_proc_report("proc: deadlock (%d live)\n", kg_proc_count_live());
                    for (int index = 0; index < KG_MAX_PROCS; index++) {
                        KGProc *stuck = &g_procs[index];
                        if (!stuck->used) continue;
                        kg_proc_report("proc:   %d state=%d pipe=%d child=%d pc=%llx\n",
                                       stuck->pid, stuck->state, stuck->blockedPipe,
                                       stuck->blockedChild,
                                       (unsigned long long)stuck->cpu->pc);
                    }
                    break;
                }
            }
            continue;
        }
        if (getenv("KAGURA_DEADLOCK_TRACE") && runReason != HV_EXIT_HALT)
            kg_proc_report("proc: %d stopped reason=%d pc=%llx lr=%llx\n",
                           proc->pid, runReason, (unsigned long long)proc->cpu->pc,
                           (unsigned long long)proc->cpu->x[30]);
        if (runReason == HV_EXIT_HALT) {
            proc->exitStatus = (KGGuestExitStatus() & 0xff) << 8;
        } else {
            int signalNumber = runReason == HV_EXIT_FAULT_LOOP ? SIGSEGV : SIGILL;
            proc->exitStatus = signalNumber & 0x7f;
            kg_proc_report("proc: %d abnormal stop reason=%d signal=%d pc=%llx\n",
                           proc->pid, runReason, signalNumber,
                           (unsigned long long)proc->cpu->pc);
        }
        proc->state = KGProcZombie;
        // Flush while this process still owns its redirected descriptors.
        // Flushing after dropping them sets the shared host FILE error flag and
        // can make an otherwise successful parent report an output failure.
        fflush(stdout);
        fflush(stderr);
        // A zombie never runs again, so release its descriptors now: a parent
        // blocked in select() on the read end of a dead child's pipe cannot
        // reap it first, and would otherwise wait for an EOF that never comes.
        kg_proc_drop_fds(proc);
        kg_proc_close_stdio(proc);
        kg_proc_wake_select(0);
        kg_proc_report("proc: %d exit-status=%d heap=%zu pc=%llx lr=%llx last=%s\n",
                       proc->pid, proc->exitStatus, proc->saved.heapUsed,
                       (unsigned long long)proc->cpu->pc,
                       (unsigned long long)proc->cpu->x[30], KGCurrentHostCall());
        if (getenv("KAGURA_PROC_TRACE")) {
            int ring = g_currentProc;
            int total = g_lastCallCount[ring];
            int count = total < KG_LAST_CALLS ? total : KG_LAST_CALLS;
            kg_proc_report("proc: %d last calls:", proc->pid);
            for (int step = 0; step < count; step++) {
                int at = (total - count + step) % KG_LAST_CALLS;
                kg_proc_report(" %s(%llx,%llx)", g_lastCalls[ring][at].name,
                               (unsigned long long)g_lastCalls[ring][at].x0,
                               (unsigned long long)g_lastCalls[ring][at].x1);
            }
            kg_proc_report("\n");
        }
        kg_proc_wake_waiters(proc);
        if (!kg_proc_advance()) {
            if (kg_proc_wake_select(1) && kg_proc_advance()) continue;
            if (kg_proc_count_live() > 0) {
            kg_proc_report("proc: no runnable process after %d exited\n", proc->pid);
            for (int index = 0; index < KG_MAX_PROCS; index++) {
                KGProc *stuck = &g_procs[index];
                if (!stuck->used) continue;
                kg_proc_report("proc:   %d state=%d pipe=%d child=%d pc=%llx\n",
                               stuck->pid, stuck->state, stuck->blockedPipe,
                               stuck->blockedChild, (unsigned long long)stuck->cpu->pc);
            }
            }
            break;
        }
    }
    if (getenv("KAGURA_PROC_TRACE")) {
        for (int index = 0; index < KG_MAX_PROCS; index++) {
            KGProc *live = &g_procs[index];
            if (!live->used) continue;
            int total = g_lastCallCount[index];
            int count = total < KG_LAST_CALLS ? total : KG_LAST_CALLS;
            if (count <= 0) continue;
            kg_proc_report("end[%d] pid=%d state=%d pipe=%d child=%d pc=%llx calls:",
                           index, live->pid, live->state, live->blockedPipe,
                           live->blockedChild, (unsigned long long)live->cpu->pc);
            for (int step = 0; step < count; step++) {
                int at = (total - count + step) % KG_LAST_CALLS;
                kg_proc_report(" %s", g_lastCalls[index][at].name);
            }
            kg_proc_report("\n");
        }
    }
    if (getenv("KAGURA_PROC_TRACE")) {
        for (int index = 0; index < KG_MAX_PROCS; index++)
            if (g_procs[index].used || g_lastCallCount[index])
                kg_proc_report("slot[%d] used=%d pid=%d state=%d calls=%d\n", index,
                               g_procs[index].used, g_procs[index].pid,
                               g_procs[index].state, g_lastCallCount[index]);
    }
    if (kg_proc_count_live() > 0 || g_procs[0].exitStatus != 0)
        kg_proc_report("run: end status=%d live=%d\n", g_procs[0].exitStatus,
                       kg_proc_count_live());
    *cpu = *g_procs[0].cpu;
    return g_procs[0].exitStatus;
}

static int kg_file_exists(const char *path) { return path && access(path, F_OK) == 0; }

// Search the guest tree for a bare program name (execvp semantics).
static int kg_resolve_program(const char *name, char *out, size_t outSize) {
    if (!name || !name[0]) return -1;
    if (strchr(name, '/')) {
        if (name[0] == '/') {
            size_t rootLength = strlen(g_guest_root);
            if (rootLength && !strncmp(name, g_guest_root, rootLength) &&
                kg_file_exists(name)) {
                snprintf(out, outSize, "%s", name);
                return 0;
            }
            if (kg_translate_guest_path(name, out, outSize)) {
                if (kg_file_exists(out)) return 0;
            }
            // Rootful-looking paths (/usr/bin/foo) live in the guest tree.
            if (strncmp(name, "/System/", 8) != 0 && strncmp(name, "/usr/lib/", 9) != 0) {
                snprintf(out, outSize, "%s%s", g_guest_root, name);
                if (kg_file_exists(out)) return 0;
            }
            if (kg_file_exists(name)) {
                snprintf(out, outSize, "%s", name);
                return 0;
            }
            return -1;
        }
        snprintf(out, outSize, "%s", name);
        return kg_file_exists(out) ? 0 : -1;
    }
    static const char *directories[] = { "usr/bin", "bin", "usr/sbin", "sbin",
                                         "usr/local/bin", NULL };
    for (int index = 0; directories[index]; index++) {
        snprintf(out, outSize, "%s/%s/%s", g_guest_root, directories[index], name);
        if (getenv("KG_TRACE")) fprintf(stderr, "resolve try %s\n", out);
        if (kg_file_exists(out)) return 0;
    }
    return -1;
}

// The kernel handles `#!interpreter [arg]` on exec; the runtime has to do it
// itself or a maintainer script is rejected as "not a 64-bit Mach-O".
static int kg_shebang(const char *path, char *interpreter, size_t interpreterSize,
                      char *firstArgument, size_t firstArgumentSize) {
    FILE *file = fopen(path, "r");
    if (!file) return 0;
    char line[256];
    char *got = fgets(line, sizeof(line), file);
    fclose(file);
    if (!got || line[0] != '#' || line[1] != '!') return 0;
    char *cursor = line + 2;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    size_t used = 0;
    while (*cursor && *cursor != ' ' && *cursor != '\t' && *cursor != '\n' &&
           used + 1 < interpreterSize)
        interpreter[used++] = *cursor++;
    interpreter[used] = 0;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    used = 0;
    while (*cursor && *cursor != '\n' && used + 1 < firstArgumentSize)
        firstArgument[used++] = *cursor++;
    firstArgument[used] = 0;
    return interpreter[0] ? 1 : 0;
}

static int kg_request_exec(const char *path, char *const argv[]);

// apt resolves its trust configuration from compiled-in defaults, the main
// configuration file and the conf.d fragments, then expands
// Dir::Etc::trusted / trustedparts relative to Dir::Etc, which is itself
// relative to Dir. apt-key must reach the same answer as apt's own gpgv
// method, but apt-config cannot be executed from inside a running guest
// image. Model only the keys involved and fail closed on anything that
// cannot be evaluated exactly (includes, clears, variables, broken quoting).
typedef struct {
    char dir[KG_PATH_MAX];
    char etc[KG_PATH_MAX];
    char trusted[KG_PATH_MAX];
    char parts[KG_PATH_MAX];
} KGAptTrust;

static void kg_apt_trust_init(KGAptTrust *state) {
    // Procursus apt's compiled-in defaults; the runtime always lives at /var/jb.
    memset(state, 0, sizeof(*state));
    snprintf(state->dir, sizeof(state->dir), "%s", "/");
    snprintf(state->etc, sizeof(state->etc), "%s", "var/jb/etc/apt");
    snprintf(state->trusted, sizeof(state->trusted), "%s", "trusted.gpg");
    snprintf(state->parts, sizeof(state->parts), "%s", "trusted.gpg.d");
}

static char *kg_apt_trust_field(KGAptTrust *state, const char *key) {
    if (!strcasecmp(key, "Dir")) return state->dir;
    if (!strcasecmp(key, "Dir::Etc")) return state->etc;
    if (!strcasecmp(key, "Dir::Etc::trusted")) return state->trusted;
    if (!strcasecmp(key, "Dir::Etc::trustedparts")) return state->parts;
    return NULL;
}

static int kg_apt_config_line(char *line, KGAptTrust *state) {
    char *cursor = line;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    if (!*cursor || *cursor == '\n') return 1;
    if (*cursor == '#') {
        // #include and #clear change the meaning of everything that precedes
        // them; refuse rather than guess.
        char *directive = cursor + 1;
        while (*directive == ' ' || *directive == '\t') directive++;
        if (!strncasecmp(directive, "include", 7) || !strncasecmp(directive, "clear", 5))
            return 0;
        return 1;
    }
    char *key = cursor;
    while (*cursor && *cursor != ' ' && *cursor != '\t' && *cursor != '\n') cursor++;
    char saved = *cursor;
    *cursor = 0;
    char *field = kg_apt_trust_field(state, key);
    if (!field) {
        *cursor = saved;
        return 1;
    }
    if (saved) cursor++;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    char value[KG_PATH_MAX];
    size_t used = 0;
    if (*cursor == '"') {
        cursor++;
        while (*cursor && *cursor != '"' && *cursor != '\n') {
            if (used + 1 >= sizeof(value)) return 0;
            if (*cursor == '$' && cursor[1] == '(') return 0;
            value[used++] = *cursor++;
        }
        if (*cursor != '"') return 0;
        cursor++;
    } else {
        while (*cursor && *cursor != ' ' && *cursor != '\t' && *cursor != '\n' &&
               *cursor != ';') {
            if (used + 1 >= sizeof(value)) return 0;
            if (*cursor == '$' && cursor[1] == '(') return 0;
            value[used++] = *cursor;
            cursor++;
        }
    }
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    if (*cursor && *cursor != ';' && *cursor != '\n' && *cursor != '#') return 0;
    value[used] = 0;
    // An empty value disables the entry in apt as well.
    snprintf(field, KG_PATH_MAX, "%s", value);
    return 1;
}

static int kg_apt_read_config(const char *path, KGAptTrust *state) {
    char translated[KG_PATH_MAX * 2];
    const char *physical = path;
    if (!kg_translate_guest_path(path, translated, sizeof(translated))) {
        if (!path || path[0] != '/') return 0;
    } else {
        physical = translated;
    }
    FILE *file = fopen(physical, "r");
    if (!file) return errno == ENOENT ? 1 : 0;
    char line[4096];
    int ok = 1;
    while (fgets(line, sizeof(line), file)) {
        size_t length = strlen(line);
        if (length == sizeof(line) - 1 && line[length - 1] != '\n') { ok = 0; break; }
        if (!kg_apt_config_line(line, state)) { ok = 0; break; }
    }
    if (ferror(file)) ok = 0;
    fclose(file);
    return ok;
}

static int kg_apt_config_name(const char *name) {
    // apt only reads [A-Za-z0-9_-]+ optionally followed by ".conf".
    size_t length = strlen(name);
    size_t stem = length;
    if (length > 5 && !strcmp(name + length - 5, ".conf")) stem = length - 5;
    if (!stem) return 0;
    for (size_t index = 0; index < stem; index++) {
        unsigned char c = (unsigned char)name[index];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int kg_apt_compare_names(const void *left, const void *right) {
    return strcmp(*(char *const *)left, *(char *const *)right);
}

// Append value to a directory base, keeping exactly one separator.
static int kg_apt_join(char *out, size_t size, const char *base, const char *value) {
    size_t length = strlen(base);
    if (!length) return snprintf(out, size, "%s", value) < (int)size;
    int needsSlash = base[length - 1] != '/';
    int written = snprintf(out, size, "%s%s%s", base, needsSlash ? "/" : "", value);
    return written >= 0 && written < (int)size;
}

static int kg_apt_trust_paths(char *trusted, size_t trustedSize,
                              char *parts, size_t partsSize) {
    KGAptTrust state;
    kg_apt_trust_init(&state);
    const char *aptConfig = getenv("APT_CONFIG");
    if (aptConfig && aptConfig[0]) {
        if (!kg_apt_read_config(aptConfig, &state)) return 0;
    } else {
        if (!kg_apt_read_config("/var/jb/etc/apt/apt.conf", &state)) return 0;
        char translated[KG_PATH_MAX * 2];
        if (!kg_translate_guest_path("/var/jb/etc/apt/apt.conf.d", translated, sizeof(translated)))
            return 0;
        DIR *dir = opendir(translated);
        if (!dir && errno != ENOENT) return 0;
        if (dir) {
            char *names[256];
            int count = 0;
            struct dirent *entry;
            while ((entry = readdir(dir)) != NULL) {
                if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
                if (!kg_apt_config_name(entry->d_name)) continue;
                if (count == 256) { closedir(dir); return 0; }
                names[count] = strdup(entry->d_name);
                if (!names[count]) { closedir(dir); return 0; }
                count++;
            }
            closedir(dir);
            if (count > 1) qsort(names, (size_t)count, sizeof(names[0]), kg_apt_compare_names);
            int ok = 1;
            for (int index = 0; index < count && ok; index++) {
                char path[KG_PATH_MAX];
                int written = snprintf(path, sizeof(path), "%s/%s", "/var/jb/etc/apt/apt.conf.d",
                                       names[index]);
                if (written < 0 || written >= (int)sizeof(path)) ok = 0;
                else ok = kg_apt_read_config(path, &state);
            }
            for (int index = 0; index < count; index++) free(names[index]);
            if (!ok) return 0;
        }
    }

    char root[KG_PATH_MAX];
    snprintf(root, sizeof(root), "%s", state.dir[0] ? state.dir : "/");
    char etc[KG_PATH_MAX * 2];
    if (state.etc[0] == '/') snprintf(etc, sizeof(etc), "%s", state.etc);
    else if (!kg_apt_join(etc, sizeof(etc), root, state.etc)) return 0;
    if (!etc[0]) return 0;
    if (etc[strlen(etc) - 1] != '/') {
        size_t length = strlen(etc);
        if (length + 2 > sizeof(etc)) return 0;
        etc[length] = '/';
        etc[length + 1] = 0;
    }
    char resolvedTrusted[KG_PATH_MAX * 2];
    char resolvedParts[KG_PATH_MAX * 2];
    if (!state.trusted[0]) snprintf(resolvedTrusted, sizeof(resolvedTrusted), "%s", "-");
    else if (!strcmp(state.trusted, "-")) snprintf(resolvedTrusted, sizeof(resolvedTrusted), "%s", "-");
    else if (state.trusted[0] == '/') snprintf(resolvedTrusted, sizeof(resolvedTrusted), "%s", state.trusted);
    else if (!kg_apt_join(resolvedTrusted, sizeof(resolvedTrusted), etc, state.trusted)) return 0;
    if (!state.parts[0]) snprintf(resolvedParts, sizeof(resolvedParts), "%s", "-");
    else if (!strcmp(state.parts, "-")) snprintf(resolvedParts, sizeof(resolvedParts), "%s", "-");
    else if (state.parts[0] == '/') snprintf(resolvedParts, sizeof(resolvedParts), "%s", state.parts);
    else if (!kg_apt_join(resolvedParts, sizeof(resolvedParts), etc, state.parts)) return 0;
    if (strlen(resolvedTrusted) >= trustedSize || strlen(resolvedParts) >= partsSize) return 0;
    strcpy(trusted, resolvedTrusted);
    strcpy(parts, resolvedParts);
    return 1;
}

// apt's bootstrap apt-key is an in-process shim and is not executable by the
// JIT guest. Translate its verification request directly to the unmodified
// guest gpgv. An explicitly selected keyring must never be widened to the
// default trust set. Unknown options fail closed.
static int kg_request_apt_key(char *const argv[]) {
    const char *statusFD = NULL;
    const char *signature = NULL;
    const char *data = NULL;
    const char *keys[KG_EXEC_MAX_ARGS];
    char defaultKeys[13][KG_PATH_MAX];
    int defaultCount = 0;
    int keyCount = 0;
    int sawVerify = 0;
    for (int index = 1; argv && argv[index]; index++) {
        const char *arg = argv[index];
        if (!strcmp(arg, "--quiet") || !strcmp(arg, "--readonly") || !strcmp(arg, "-q")) continue;
        if (!strcmp(arg, "verify") && !sawVerify) { sawVerify = 1; continue; }
        if (!strcmp(arg, "--status-fd")) {
            if (statusFD || !argv[index + 1]) goto invalid;
            statusFD = argv[++index];
            continue;
        }
        if (!strcmp(arg, "--keyring")) {
            if (!argv[index + 1] || keyCount >= 12) goto invalid;
            keys[keyCount++] = argv[++index];
            continue;
        }
        if (arg[0] == '-') goto invalid;
        if (!signature) signature = arg;
        else if (!data) data = arg;
        else goto invalid;
    }
    if (!sawVerify || !statusFD || !signature || !data || !statusFD[0]) goto invalid;
    for (const char *p = statusFD; *p; p++) if (*p < '0' || *p > '9') goto invalid;
    // apt's effective trust configuration can be changed by config files,
    // environment and command-line options. When apt-key was invoked without
    // explicit keyrings, resolve the same configuration apt-config reports.
    if (!keyCount) {
        char trusted[KG_PATH_MAX], parts[KG_PATH_MAX];
        if (!kg_apt_trust_paths(trusted, sizeof(trusted), parts, sizeof(parts))) goto invalid;
        if (strcmp(trusted, "-")) {
            char physical[KG_PATH_MAX * 2];
            if (!kg_translate_guest_path(trusted, physical, sizeof(physical))) goto invalid;
            if (access(physical, R_OK) == 0) {
                if (defaultCount == 13 || strlen(trusted) >= KG_PATH_MAX) goto invalid;
                strcpy(defaultKeys[defaultCount], trusted);
                keys[keyCount++] = defaultKeys[defaultCount++];
            } else if (errno != ENOENT) {
                goto invalid;
            }
        }
        if (strcmp(parts, "-")) {
            char physical[KG_PATH_MAX * 2];
            if (!kg_translate_guest_path(parts, physical, sizeof(physical))) goto invalid;
            DIR *dir = opendir(physical);
            if (!dir && errno != ENOENT) goto invalid;
            if (dir) {
                struct dirent *entry;
                while ((entry = readdir(dir)) != NULL) {
                    size_t length = strlen(entry->d_name);
                    if (length <= 4 || strcmp(entry->d_name + length - 4, ".gpg")) continue;
                    if (keyCount >= 12 || defaultCount == 13 ||
                        snprintf(defaultKeys[defaultCount], sizeof(defaultKeys[defaultCount]),
                                 "%s/%s", parts, entry->d_name) >=
                            (int)sizeof(defaultKeys[defaultCount])) {
                        closedir(dir);
                        goto invalid;
                    }
                    keys[keyCount++] = defaultKeys[defaultCount++];
                }
                closedir(dir);
            }
        }
        if (!keyCount) goto invalid;
    }
    char *arguments[KG_EXEC_MAX_ARGS + 1];
    int count = 0;
    arguments[count++] = (char *)"/var/jb/usr/bin/gpgv";
    arguments[count++] = (char *)"--status-fd";
    arguments[count++] = (char *)statusFD;
    for (int index = 0; index < keyCount; index++) {
        arguments[count++] = (char *)"--keyring";
        arguments[count++] = (char *)keys[index];
    }
    arguments[count++] = (char *)signature;
    arguments[count++] = (char *)data;
    arguments[count] = NULL;
    return kg_request_exec(arguments[0], arguments);
invalid:
    kg_set_guest_errno(EINVAL);
    return 0;
}

static int kg_request_exec(const char *path, char *const argv[]) {
    if (getenv("KAGURA_JIT_APT_KEY_SHIM") && path &&
        (!strcmp(path, "/var/jb/usr/bin/apt-key") || !strcmp(path, "/usr/bin/apt-key")))
        return kg_request_apt_key(argv);
    if (getenv("KAGURA_EXEC_TRACE") && argv) {
        char dump[1024];
        int used = 0;
        for (int i = 0; argv[i] && i < 16 && used < (int)sizeof(dump) - 64; i++)
            used += snprintf(dump + used, sizeof(dump) - (size_t)used, " [%s]",
                             (const char *)(uintptr_t)argv[i]);
        fprintf(stderr, "exec-args pid=%d%s\n",
                kg_proc_current() ? kg_proc_current()->pid : -1, dump);
    }
    if (getenv("KAGURA_EXEC_TRACE"))
        kg_proc_report("exec-call pid=%d path=%s\n",
                       kg_proc_current() ? kg_proc_current()->pid : -1,
                       path ? path : "(null)");
    if (getenv("KG_TRACE")) fprintf(stderr, "exec path=%s\n", path ? path : "(null)");
    char resolved[KG_PATH_MAX];
    if (kg_resolve_program(path, resolved, sizeof(resolved)) != 0) {
        if (getenv("KG_TRACE")) fprintf(stderr, "exec resolve failed\n");
        kg_proc_report("exec-fail pid=%d path=%s\n",
                       kg_proc_current() ? kg_proc_current()->pid : -1,
                       path ? path : "(null)");
        return 0;
    }
    char scriptPath[KG_PATH_MAX];
    snprintf(scriptPath, sizeof(scriptPath), "%s", resolved);
    char interpreter[KG_PATH_MAX] = {0};
    char interpreterArgument[KG_PATH_MAX] = {0};
    int shebang = kg_shebang(scriptPath, interpreter, sizeof(interpreter),
                             interpreterArgument, sizeof(interpreterArgument));
    char interpreterResolved[KG_PATH_MAX] = {0};
    if (shebang &&
        kg_resolve_program(interpreter, interpreterResolved, sizeof(interpreterResolved)) != 0) {
        if (getenv("KG_TRACE")) fprintf(stderr, "shebang interpreter %s not found\n", interpreter);
        return 0;
    }
    snprintf(g_exec_path, sizeof(g_exec_path), "%s", shebang ? interpreterResolved : resolved);
    g_exec_argument_count = 0;
    if (shebang) {
        snprintf(g_exec_argument_storage[0], KG_PATH_MAX, "%s", interpreter);
        g_exec_arguments[0] = g_exec_argument_storage[0];
        g_exec_argument_count = 1;
        if (interpreterArgument[0] && g_exec_argument_count < KG_EXEC_MAX_ARGS) {
            snprintf(g_exec_argument_storage[g_exec_argument_count], KG_PATH_MAX, "%s",
                     interpreterArgument);
            g_exec_arguments[g_exec_argument_count] = g_exec_argument_storage[g_exec_argument_count];
            g_exec_argument_count++;
        }
        snprintf(g_exec_argument_storage[g_exec_argument_count], KG_PATH_MAX, "%s", scriptPath);
        g_exec_arguments[g_exec_argument_count] = g_exec_argument_storage[g_exec_argument_count];
        g_exec_argument_count++;
        for (int index = 1; argv && argv[index] && g_exec_argument_count < KG_EXEC_MAX_ARGS;
             index++) {
            snprintf(g_exec_argument_storage[g_exec_argument_count], KG_PATH_MAX, "%s", argv[index]);
            g_exec_arguments[g_exec_argument_count] = g_exec_argument_storage[g_exec_argument_count];
            g_exec_argument_count++;
        }
    } else if (argv) {
        for (int index = 0; index < KG_EXEC_MAX_ARGS && argv[index]; index++) {
            snprintf(g_exec_argument_storage[index], KG_PATH_MAX, "%s", argv[index]);
            g_exec_arguments[index] = g_exec_argument_storage[index];
            g_exec_argument_count++;
        }
    }
    if (g_exec_argument_count == 0) {
        snprintf(g_exec_argument_storage[0], KG_PATH_MAX, "%s", resolved);
        g_exec_arguments[0] = g_exec_argument_storage[0];
        g_exec_argument_count = 1;
    }
    g_exec_arguments[g_exec_argument_count] = NULL;
    if (getenv("KG_TRACE"))
        for (int index = 0; index < g_exec_argument_count; index++)
            fprintf(stderr, "  exec arg[%d]=%s\n", index, g_exec_arguments[index]);
    g_exec_requested = 1;
    kg_proc_report("exec-request pid=%d path=%s -> %s\n",
                   kg_proc_current() ? kg_proc_current()->pid : -1,
                   path ? path : "(null)", g_exec_path);
    return 1;
}

// ---------------------------------------------------------------------------
// Calling guest code from host code (qsort comparators, scandir filters).
// hv_run_nested re-enters the interpreter without parking the CPU; the caller
// saves and restores HvCpu around it, so the outer run resumes at the syscall.
// ---------------------------------------------------------------------------

enum { KG_SVC_GUEST_RETURN = 0x82 };

extern int hv_run_nested(HvCpu *cpu);
extern const uint8_t kg_guest_qsort[], kg_guest_qsort_end[];


static uint64_t kg_guest_sort_page(void) {
    if (g_guest_qsort_page) return g_guest_qsort_page;
    uint64_t page = (uint64_t)(uintptr_t)kg_guest_heap_alloc(0x1000);
    if (!page) return 0;
    size_t length = (size_t)(kg_guest_qsort_end - kg_guest_qsort);
    if (length > 0x1000) return 0;
    memcpy((void *)(uintptr_t)page, kg_guest_qsort, length);
    sys_icache_invalidate((void *)(uintptr_t)page, length);
    g_guest_qsort_page = page;
    return page;
}

static int g_guest_returned;

// True while the top-level run loop is inside hv_run: only then is a nested
// run safe. Initializers run before that and need a plain hv_run.
int g_guestRunDepth;

// popen() for the guest: apt runs `dpkg --print-architecture` through it. Run
// the command synchronously (guest exec, output into a file-backed pipe), then
// hand the read side back as a FILE the guest can use.
static uint64_t kg_popen(const char *command, const char *mode, KGProc *proc,
                         char *error, size_t errorSize) {
    if (!proc || !command) return 0;
    int fds[2] = {-1, -1};
    if (kg_pipe_create(fds) != 0) return 0;
    int savedStdio = proc->stdioFds[1];
    HvCpu *savedCpu = kg_push_cpu(proc->cpu);
    if (!savedCpu) {
        close(fds[0]);
        close(fds[1]);
        return 0;
    }
    int writeFd = fds[1];
    if (writeFd != 1) {
        int copy = kg_stdio_dup(writeFd);
        dup2(writeFd, 1);
        proc->stdioFds[1] = copy >= 0 ? copy : writeFd;
    }
    char interpreter[KG_PATH_MAX];
    char commandLine[KG_PATH_MAX];
    snprintf(commandLine, sizeof(commandLine), "%s", command);
    char *argv[4] = {"/bin/sh", "-c", commandLine, NULL};
    if (kg_resolve_program("/bin/sh", interpreter, sizeof(interpreter)) != 0)
        snprintf(interpreter, sizeof(interpreter), "%s", "/bin/sh");
    char loadError[512] = {0};
    if (KGMachOLoad(interpreter, 3, argv, g_procMachine, proc->cpu,
                    loadError, sizeof(loadError)) == 0) {
        for (int guard = 0; guard < 64; guard++) {
            proc->cpu->halted = 0;
            // popen runs from inside a host import: the outer hv_run already
            // holds the machine lock, so re-enter through the nested path.
            hv_run_nested(proc->cpu);
            if (!KGExecRequested()) break;
            char nextPath[KG_PATH_MAX];
            snprintf(nextPath, sizeof(nextPath), "%s", KGExecPath());
            char execArgs[KG_EXEC_MAX_ARGS + 1][KG_PATH_MAX];
            char *execArgv[KG_EXEC_MAX_ARGS + 1];
            int count = KGExecArgc();
            char *const *source = KGExecArgv();
            for (int index = 0; index < count && index < KG_EXEC_MAX_ARGS; index++) {
                snprintf(execArgs[index], KG_PATH_MAX, "%s", source[index]);
                execArgv[index] = execArgs[index];
            }
            execArgv[count < KG_EXEC_MAX_ARGS ? count : KG_EXEC_MAX_ARGS] = NULL;
            char nextError[512] = {0};
            KGExecClear();
            if (KGMachOLoad(nextPath, count, execArgv, g_procMachine, proc->cpu,
                            nextError, sizeof(nextError)) != 0)
                break;
        }
    } else if (getenv("KG_TRACE")) {
        fprintf(stderr, "popen: cannot run /bin/sh: %s\n", loadError);
    }
    fflush(NULL);
    kg_pop_cpu(proc->cpu, savedCpu);
    kg_proc_apply(proc);
    if (writeFd != 1) {
        int produced = proc->stdioFds[1];
        proc->stdioFds[1] = savedStdio;
        dup2(savedStdio >= 0 ? savedStdio : 1, 1);
        if (produced > 2 && produced != savedStdio) close(produced);
        close(writeFd);
    }
    FILE *file = fdopen(fds[0], mode && mode[0] == 'w' ? "w" : "r");
    if (!file) {
        close(fds[0]);
        return 0;
    }
    uint64_t proxy = kg_file_proxy_add(file, 1);
    if (!proxy) {
        fclose(file);
        return 0;
    }
    if (getenv("KG_TRACE"))
        fprintf(stderr, "popen: %s -> proxy=%llx\n", command, (unsigned long long)proxy);
    return proxy;
}

static uint64_t kg_call_guest_n(HvCpu *cpu, uint64_t function, uint64_t a0, uint64_t a1,
                                uint64_t a2, char *error, size_t errorSize) {
    if (!function) return 0;
    if (!g_guest_return_stub) {
        g_guest_return_stub = kg_make_trampoline(0, KG_SVC_GUEST_RETURN, error, errorSize);
        if (!g_guest_return_stub) return 0;
    }
    HvCpu *saved = kg_push_cpu(cpu);
    if (!saved) return 0;
    int savedReturned = g_guest_returned;
    cpu->x[0] = a0;
    cpu->x[1] = a1;
    cpu->x[2] = a2;
    cpu->x[3] = 0;
    cpu->x[30] = g_guest_return_stub;
    cpu->pc = function;
    cpu->halted = 0;
    g_guest_returned = 0;
    hv_run_nested(cpu);
    uint64_t result = cpu->x[0];
    int returned = g_guest_returned;
    g_guest_returned = savedReturned;
    kg_pop_cpu(cpu, saved);
    if (!returned) cpu->halted = 1; // the callback exited or faulted
    return result;
}

static uint64_t kg_call_guest(HvCpu *cpu, uint64_t function, uint64_t a0, uint64_t a1,
                              char *error, size_t errorSize) {
    return kg_call_guest_n(cpu, function, a0, a1, 0, error, errorSize);
}

static int kg_qsort_compare(HvCpu *cpu, uint64_t comparator, const void *left,
                            const void *right, char *error, size_t errorSize) {
    uint64_t result = kg_call_guest(cpu, comparator, (uint64_t)(uintptr_t)left,
                                    (uint64_t)(uintptr_t)right, error, errorSize);
    return (int)(int32_t)result;
}

// tsearch()/tfind()/tdelete()/twalk(): the host implementations call the
// comparator natively, which would run a guest pointer as host code (ncurses
// and libintl both import this family). The tree is ours, so the node layout is
// private and every callback goes through the interpreter. The search order is
// an unbalanced BST instead of an AVL tree; the API does not promise shape.
typedef struct KGTreeNode {
    const void *key;
    struct KGTreeNode *left;
    struct KGTreeNode *right;
} KGTreeNode;

static int kg_tree_compare(HvCpu *cpu, uint64_t comparator, uint64_t key, KGTreeNode *node,
                           char *error, size_t errorSize) {
    return kg_qsort_compare(cpu, comparator, (const void *)(uintptr_t)key, node->key,
                            error, errorSize);
}

static uint64_t kg_tree_search(HvCpu *cpu, uint64_t key, uint64_t rootp, uint64_t comparator,
                               int insert, char *error, size_t errorSize) {
    if (!rootp || !comparator) return 0;
    KGTreeNode **link = (KGTreeNode **)(uintptr_t)rootp;
    while (*link) {
        KGTreeNode *node = *link;
        int order = kg_tree_compare(cpu, comparator, key, node, error, errorSize);
        if (order == 0) return (uint64_t)(uintptr_t)&node->key;
        if (error && error[0]) return 0;
        link = order < 0 ? &node->left : &node->right;
    }
    if (!insert) return 0;
    // The element pointer is handed to the guest, which dereferences it: the
    // node has to live in guest RAM, not host heap. Guest heap is a bump
    // allocator, so removed nodes are simply dropped.
    KGTreeNode *node = kg_guest_heap_alloc(sizeof(*node));
    if (!node) return 0;
    memset(node, 0, sizeof(*node));
    node->key = (const void *)(uintptr_t)key;
    *link = node;
    return (uint64_t)(uintptr_t)&node->key;
}

// Returns the parent of the removed node, like the C library does (NULL when
// the root was removed or the key was absent). Callers only test for NULL.
static uint64_t kg_tree_delete(HvCpu *cpu, uint64_t key, uint64_t rootp, uint64_t comparator,
                               char *error, size_t errorSize) {
    if (!rootp || !comparator) return 0;
    KGTreeNode **link = (KGTreeNode **)(uintptr_t)rootp;
    KGTreeNode *parent = NULL;
    for (;;) {
        KGTreeNode *node = *link;
        if (!node) return 0;
        int order = kg_tree_compare(cpu, comparator, key, node, error, errorSize);
        if (order == 0) break;
        if (error && error[0]) return 0;
        parent = node;
        link = order < 0 ? &node->left : &node->right;
    }
    KGTreeNode *node = *link;
    if (!node->left) {
        *link = node->right;
    } else if (!node->right) {
        *link = node->left;
    } else {
        KGTreeNode **successor = &node->right;
        while ((*successor)->left) successor = &(*successor)->left;
        KGTreeNode *replacement = *successor;
        *successor = replacement->right;
        replacement->left = node->left;
        replacement->right = node->right;
        *link = replacement;
    }
    // Guest heap memory is never released; the node is simply detached.
    return (uint64_t)(uintptr_t)parent;
}

enum { KGTreeLeaf = 0, KGTreePreorder = 1, KGTreePostorder = 2, KGTreeEnd = 3 };

static void kg_tree_walk(HvCpu *cpu, KGTreeNode *node, uint64_t action, int level,
                         char *error, size_t errorSize) {
    if (!node || !action || (error && error[0])) return;
    if (!node->left && !node->right) {
        kg_call_guest_n(cpu, action, (uint64_t)(uintptr_t)node, KGTreeLeaf, (uint64_t)level,
                        error, errorSize);
        return;
    }
    kg_call_guest_n(cpu, action, (uint64_t)(uintptr_t)node, KGTreePreorder, (uint64_t)level,
                    error, errorSize);
    kg_tree_walk(cpu, node->left, action, level + 1, error, errorSize);
    kg_call_guest_n(cpu, action, (uint64_t)(uintptr_t)node, KGTreePostorder, (uint64_t)level,
                    error, errorSize);
    kg_tree_walk(cpu, node->right, action, level + 1, error, errorSize);
    kg_call_guest_n(cpu, action, (uint64_t)(uintptr_t)node, KGTreeEnd, (uint64_t)level,
                    error, errorSize);
}

// getpwuid()/getgrgid() return a struct in host memory, which the guest
// cannot read (Henge only maps the RAM regions). Copy the struct and its
// strings into the guest heap.
static uint64_t kg_guest_passwd(const struct passwd *host) {
    if (!host) return 0;
    struct passwd *guest = kg_guest_heap_alloc(sizeof(*guest));
    if (!guest) return 0;
    *guest = *host;
    guest->pw_name = kg_guest_strdup(host->pw_name);
    guest->pw_passwd = kg_guest_strdup(host->pw_passwd);
    guest->pw_class = kg_guest_strdup(host->pw_class);
    guest->pw_gecos = kg_guest_strdup(host->pw_gecos);
    guest->pw_dir = kg_guest_strdup(host->pw_dir);
    guest->pw_shell = kg_guest_strdup(host->pw_shell);
    return (uint64_t)(uintptr_t)guest;
}

static uint64_t kg_guest_group(const struct group *host) {
    if (!host) return 0;
    struct group *guest = kg_guest_heap_alloc(sizeof(*guest));
    if (!guest) return 0;
    *guest = *host;
    guest->gr_name = kg_guest_strdup(host->gr_name);
    guest->gr_passwd = kg_guest_strdup(host->gr_passwd);
    if (host->gr_mem) {
        size_t count = 0;
        while (host->gr_mem[count]) count++;
        char **members = kg_guest_heap_alloc((count + 1) * sizeof(char *));
        if (members) {
            for (size_t index = 0; index < count; index++)
                members[index] = kg_guest_strdup(host->gr_mem[index]);
            members[count] = NULL;
        }
        guest->gr_mem = members;
    }
    return (uint64_t)(uintptr_t)guest;
}

// Bottom-up merge sort with a guest-memory scratch buffer: the comparator is
// guest code, so every pointer it sees must be guest memory.
static void kg_qsort(HvCpu *cpu, uint64_t base, size_t count, size_t size, uint64_t comparator,
                     char *error, size_t errorSize) {
    if (!base || !comparator || count < 2 || size == 0) return;
    if (count > 0x1000000 || count * size > (16u << 20)) return;
    uint8_t *array = (uint8_t *)(uintptr_t)base;
    uint8_t *temporary = kg_guest_heap_alloc(count * size);
    if (!temporary) return;
    for (size_t width = 1; width < count; width *= 2) {
        for (size_t start = 0; start < count; start += width * 2) {
            size_t middle = start + width < count ? start + width : count;
            size_t end = start + width * 2 < count ? start + width * 2 : count;
            size_t left = start, right = middle, out = start;
            while (left < middle && right < end) {
                int order = kg_qsort_compare(cpu, comparator, array + left * size,
                                             array + right * size, error, errorSize);
                if (order <= 0) {
                    memcpy(temporary + out * size, array + left * size, size);
                    left++;
                } else {
                    memcpy(temporary + out * size, array + right * size, size);
                    right++;
                }
                out++;
            }
            while (left < middle) {
                memcpy(temporary + out * size, array + left * size, size);
                left++;
                out++;
            }
            while (right < end) {
                memcpy(temporary + out * size, array + right * size, size);
                right++;
                out++;
            }
        }
        memcpy(array, temporary, count * size);
    }
}

// scandir has the same callback problem as qsort: the host implementation
// would call a guest comparator/filter natively. Walk the directory here and
// hand every callback to the interpreter instead. Directory entries are copied
// into guest memory because the guest frees them with its own free().
static int kg_scandir(HvCpu *cpu, const char *path, uint64_t namelistOut,
                      uint64_t filter, uint64_t comparator,
                      char *error, size_t errorSize) {
    if (!path || !namelistOut) {
        kg_set_guest_errno(EINVAL);
        return -1;
    }
    char translated[KG_PATH_MAX];
    const char *hostPath = kg_translate_guest_path(path, translated, sizeof(translated))
        ? translated : path;
    DIR *directory = opendir(hostPath);
    if (!directory) {
        kg_set_guest_errno(errno);
        return -1;
    }
    uint64_t *array = NULL;
    size_t capacity = 0, count = 0;
    int failed = 0;
    for (;;) {
        errno = 0;
        struct dirent *item = readdir(directory);
        if (!item) break;
        if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
        size_t nameSize = offsetof(struct dirent, d_name) + item->d_namlen + 1;
        size_t recordSize = item->d_reclen > nameSize ? item->d_reclen : nameSize;
        void *copy = kg_guest_heap_alloc(recordSize);
        if (!copy) { failed = 1; break; }
        memcpy(copy, item, recordSize);
        if (filter &&
            !(int)kg_call_guest(cpu, filter, (uint64_t)(uintptr_t)copy, 0, error, errorSize)) {
            continue;
        }
        if (count == capacity) {
            size_t fresh = capacity ? capacity * 2 : 32;
            uint64_t *grown = kg_guest_realloc(array, fresh * sizeof(uint64_t));
            if (!grown) { failed = 1; break; }
            array = grown;
            capacity = fresh;
        }
        array[count++] = (uint64_t)(uintptr_t)copy;
    }
    int readErrno = errno;
    closedir(directory);
    if (failed) {
        kg_set_guest_errno(ENOMEM);
        return -1;
    }
    if (readErrno && !count) {
        kg_set_guest_errno(readErrno);
        return -1;
    }
    if (getenv("KAGURA_TRACE_ROOT"))
        kg_proc_report("scandir: %s count=%zu filter=%d compar=%d\n", path, count,
                       filter ? 1 : 0, comparator ? 1 : 0);
    if (comparator && count > 1)
        kg_qsort(cpu, (uint64_t)(uintptr_t)array, count, sizeof(uint64_t),
                 comparator, error, errorSize);
    *(uint64_t *)(uintptr_t)namelistOut = (uint64_t)(uintptr_t)array;
    return (int)count;
}

// Bind one lazy/classic import slot to a guest trampoline.
static int kg_bind_slot(KGImage *image, KGSegment *segment, uint64_t offset, const char *name,
                        int64_t addend, int dylibOrdinal, char *error, size_t errorSize) {
    if (!segment) return kg_fail(error, errorSize, "bind without segment");
    if (!name || !name[0]) return kg_fail(error, errorSize, "bind without symbol");
    // Classic lazy streams name the stub binder first. Binds are resolved
    // eagerly here, so that slot is never called and stays zero.
    if (!strcmp(name, "dyld_stub_binder")) return 0;
    if (addend) return kg_fail(error, errorSize, "bind addend %lld unsupported",
                               (long long)addend);
    if (offset + sizeof(uint64_t) > segment->vmsize)
        return kg_fail(error, errorSize, "bind outside %s", segment->name);
    uint64_t target = kg_resolve_symbol(image, name, dylibOrdinal, error, errorSize);
    if (!target) return -1;
    memcpy((void *)(uintptr_t)(segment->host + offset), &target, sizeof(target));
    return 0;
}

// Walk a classic LC_DYLD_INFO bind or lazy-bind opcode stream. Lazy streams are
// resolved eagerly: every slot gets its trampoline now and DONE just resets the
// state for the next entry.
static int kg_apply_bind_stream(KGImage *image, uint32_t streamOff, uint32_t streamSize, int lazy,
                                char *error, size_t errorSize) {
    if (!streamSize) return 0;
    if (!image->symtab) return kg_fail(error, errorSize, "binds without a symbol table");
    if ((uint64_t)streamOff + streamSize > image->size)
        return kg_fail(error, errorSize, "bad bind range");
    const uint8_t *cursor = image->data + streamOff;
    const uint8_t *end = cursor + streamSize;
    KGSegment *segment = NULL;
    uint64_t offset = 0;
    const char *name = NULL;
    int64_t addend = 0;
    int dylibOrdinal = 0;
    while (cursor < end) {
        uint8_t byte = *cursor++;
        uint8_t opcode = byte & 0xF0, immediate = byte & 0x0F;
        switch (opcode) {
            case 0x00: // DONE
                if (!lazy) return 0;
                segment = NULL;
                offset = 0;
                name = NULL;
                addend = 0;
                dylibOrdinal = 0;
                break;
            case 0x10: // SET_DYLIB_ORDINAL_IMM
                dylibOrdinal = immediate;
                break;
            case 0x20: // SET_DYLIB_ORDINAL_ULEB
                dylibOrdinal = (int)kg_uleb(&cursor, end);
                break;
            case 0x30: // SET_DYLIB_SPECIAL_IMM (flat lookup)
                dylibOrdinal = 0;
                break;
            case 0x40: { // SET_SYMBOL_TRAILING_FLAGS_IMM
                name = (const char *)cursor;
                while (cursor < end && *cursor) cursor++;
                if (cursor < end) cursor++;
                break;
            }
            case 0x50: // SET_TYPE_IMM
                break;
            case 0x60: // SET_ADDEND_SLEB
                addend = kg_sleb(&cursor, end);
                break;
            case 0x70: // SET_SEGMENT_AND_OFFSET_ULEB
                if (immediate >= image->nsegments)
                    return kg_fail(error, errorSize, "bad bind segment %u", immediate);
                segment = &image->segments[immediate];
                offset = kg_uleb(&cursor, end);
                break;
            case 0x80: // ADD_ADDR_ULEB
                offset += kg_uleb(&cursor, end);
                break;
            case 0x90: // DO_BIND
                if (kg_bind_slot(image, segment, offset, name, addend, dylibOrdinal,
                                 error, errorSize) != 0)
                    return -1;
                offset += sizeof(uint64_t);
                break;
            case 0xA0: // DO_BIND_ADD_ADDR_ULEB
                if (kg_bind_slot(image, segment, offset, name, addend, dylibOrdinal,
                                 error, errorSize) != 0)
                    return -1;
                offset += kg_uleb(&cursor, end) + sizeof(uint64_t);
                break;
            case 0xB0: // DO_BIND_ADD_ADDR_IMM_SCALED
                if (kg_bind_slot(image, segment, offset, name, addend, dylibOrdinal,
                                 error, errorSize) != 0)
                    return -1;
                offset += (uint64_t)immediate * sizeof(uint64_t) + sizeof(uint64_t);
                break;
            case 0xC0: { // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                uint64_t count = kg_uleb(&cursor, end);
                uint64_t skip = kg_uleb(&cursor, end);
                for (uint64_t index = 0; index < count; index++) {
                    if (kg_bind_slot(image, segment, offset, name, addend, dylibOrdinal,
                                 error, errorSize) != 0)
                        return -1;
                    offset += skip + sizeof(uint64_t);
                }
                break;
            }
            default:
                return kg_fail(error, errorSize, "unsupported bind opcode %#x", opcode);
        }
    }
    return 0;
}

static int kg_apply_classic_binds(KGLoadedImage *loaded, char *error, size_t errorSize) {
    KGImage *image = &loaded->image;
    if (!image->dyldInfo) return 0;
    if (kg_apply_bind_stream(image, image->dyldInfo->bind_off, image->dyldInfo->bind_size, 0,
                             error, errorSize) != 0)
        return -1;
    if (kg_apply_bind_stream(image, image->dyldInfo->lazy_bind_off,
                             image->dyldInfo->lazy_bind_size, 1, error, errorSize) != 0)
        return -1;
    return 0;
}

static const char *kg_chained_import(const struct dyld_chained_fixups_header *header,
                                     uint32_t ordinal, int *dylibOrdinal) {
    const uint8_t *imports = (const uint8_t *)header + header->imports_offset;
    const char *symbols = (const char *)header + header->symbols_offset;
    *dylibOrdinal = 0;
    if (header->symbols_format != 0) return NULL;
    if (header->imports_format == DYLD_CHAINED_IMPORT) {
        struct dyld_chained_import value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        *dylibOrdinal = (int8_t)value.lib_ordinal;
        return symbols + value.name_offset;
    }
    if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND) {
        struct dyld_chained_import_addend value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        if (value.addend) return NULL;
        *dylibOrdinal = (int8_t)value.lib_ordinal;
        return symbols + value.name_offset;
    }
    if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) {
        struct dyld_chained_import_addend64 value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        if (value.addend) return NULL;
        *dylibOrdinal = (int16_t)value.lib_ordinal;
        return symbols + value.name_offset;
    }
    return NULL;
}

static int kg_apply_chained(KGLoadedImage *loaded, char *error, size_t errorSize) {
    KGImage *image = &loaded->image;
    uint64_t base = loaded->base;
    int64_t slide = loaded->slide;
    if (!image->chainedOff || !image->chainedSize) return 0;
    if ((uint64_t)image->chainedOff + image->chainedSize > image->size)
        return kg_fail(error, errorSize, "bad chained-fixups range");
    const struct dyld_chained_fixups_header *header =
        (const void *)(image->data + image->chainedOff);
    if (header->fixups_version != 0) return kg_fail(error, errorSize, "unknown fixups version");
    const uint8_t *starts = (const uint8_t *)header + header->starts_offset;
    const struct dyld_chained_starts_in_image *inImage = (const void *)starts;
    for (uint32_t segIndex = 0; segIndex < inImage->seg_count; segIndex++) {
        uint32_t infoOffset = inImage->seg_info_offset[segIndex];
        if (!infoOffset) continue;
        const struct dyld_chained_starts_in_segment *segmentInfo =
            (const void *)(starts + infoOffset);
        uint8_t *segmentBase = (uint8_t *)(base + (image->segments[segIndex].vmaddr - image->minVM));
        for (uint16_t page = 0; page < segmentInfo->page_count; page++) {
            uint16_t start = segmentInfo->page_start[page];
            if (start == 0xFFFF) continue;
            uint8_t *slot = segmentBase + (uint64_t)page * segmentInfo->page_size + start;
            for (;;) {
                uint64_t value = *(uint64_t *)slot;
                uint16_t next = (uint16_t)((value >> 51) & 0xFFF);
                int bind = (int)((value >> 63) & 1);
                if (bind) {
                    if (segmentInfo->pointer_format != DYLD_CHAINED_PTR_64 &&
                        segmentInfo->pointer_format != DYLD_CHAINED_PTR_64_OFFSET)
                        return kg_fail(error, errorSize, "unsupported bind pointer format %u",
                                       segmentInfo->pointer_format);
                    uint32_t ordinal = (uint32_t)(value & 0xFFFFFF);
                    int8_t addend = (int8_t)((value >> 24) & 0xFF);
                    int dylibOrdinal = 0;
                    const char *name = kg_chained_import(header, ordinal, &dylibOrdinal);
                    if (!name)
                        return kg_fail(error, errorSize, "unreadable import %u", ordinal);
                    uint64_t target = kg_resolve_symbol(image, name, dylibOrdinal,
                                                        error, errorSize);
                    if (!target) return -1;
                    // A bind addend means &symbol + n. Do not offset a host
                    // import trampoline: it is already the call target.
                    int hostImport = target >= g_trampoline_page &&
                                     target < g_trampoline_page + KG_IMPORT_PAGE;
                    if (addend && !hostImport) target += (int64_t)addend;
                    *(uint64_t *)slot = target;
                } else {
                    uint64_t target = value & 0xFFFFFFFFFULL;
                    uint64_t high8 = (value >> 36) & 0xFF;
                    if (segmentInfo->pointer_format == DYLD_CHAINED_PTR_64) {
                        target |= high8 << 56;
                        *(uint64_t *)slot = target + (uint64_t)slide;
                    } else if (segmentInfo->pointer_format == DYLD_CHAINED_PTR_64_OFFSET) {
                        *(uint64_t *)slot = base + target;
                    } else {
                        return kg_fail(error, errorSize, "unsupported chained pointer format %u",
                                       segmentInfo->pointer_format);
                    }
                }
                if (!next) break;
                slot += (uint64_t)next * 4;
            }
        }
    }
    return 0;
}

static uint64_t kg_symbol_entry(const KGImage *image) {
    if (!image->symtab) return 0;
    const struct symtab_command *symtab = image->symtab;
    if ((uint64_t)symtab->symoff + (uint64_t)symtab->nsyms * sizeof(struct nlist_64) > image->size)
        return 0;
    const struct nlist_64 *symbols = (const void *)(image->data + symtab->symoff);
    const char *strings = (const char *)(image->data + symtab->stroff);
    for (uint32_t index = 0; index < symtab->nsyms; index++) {
        const char *name = strings + symbols[index].n_un.n_strx;
        if (!strcmp(name, "_start") || !strcmp(name, "_main")) return symbols[index].n_value;
    }
    return 0;
}

static void kg_unmap_loaded(void) {
    for (int index = 0; index < g_imageCount; index++)
        munmap((void *)(uintptr_t)g_images[index].base, (size_t)g_images[index].mapSize);
    g_imageCount = 0;
}

static int kg_apply_all_binds(char *error, size_t errorSize) {
    for (int index = 0; index < g_imageCount; index++) {
        if (kg_apply_classic_binds(&g_images[index], error, errorSize) != 0) return -1;
        if (kg_apply_chained(&g_images[index], error, errorSize) != 0) return -1;
    }
    return 0;
}

int KGMachOLoad(const char *path, int argc, char *const argv[],
                HvMachine *machine, HvCpu *cpu,
                char *error, size_t errorSize) {
    if (error && errorSize) error[0] = 0;
    kg_set_guest_root();
    kg_set_executable_dir(path);
    g_imageCount = 0;
    g_exportCount = 0;
    // A loaded image set gets its own TLS block and offsets: the TLV
    // descriptors are written into this set's images, and keeping the global
    // counters across exec() overflows the 64 KB block after a few programs,
    // after which distinct thread_locals alias each other.
    g_tlsBlock = 0;
    g_tlsUsed = 0;
    if (!g_origin_pid) g_origin_pid = getpid();

    // Guest import trampolines (first 16 KB) and data proxies (second 16 KB).
    // Each import becomes `movz x16,#sel; svc #0x80|0x81; ret`, so the guest
    // never branches into host libc text (Henge would translate it as guest
    // code). Imported data symbols get a guest slot holding the host value.
    const uint64_t importSize = KG_IMPORT_PAGE * 2;
    void *importPages = mmap(NULL, (size_t)importSize, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
    if (importPages == MAP_FAILED)
        return kg_fail(error, errorSize, "mmap import pages: %s", strerror(errno));
    memset(importPages, 0, (size_t)importSize);
    g_trampoline_page = (uint64_t)(uintptr_t)importPages;
    g_trampoline_count = 0;
    g_data_page = g_trampoline_page + KG_IMPORT_PAGE;
    g_data_count = 0;

    // Libc results handed to the guest must live in guest RAM, so malloc comes
    // from a guest heap instead of the host heap.
    void *heap = mmap(NULL, KG_GUEST_HEAP_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (heap == MAP_FAILED) {
        munmap(importPages, (size_t)importSize);
        return kg_fail(error, errorSize, "mmap guest heap: %s", strerror(errno));
    }
    // Anonymous memory is already zero; touching 256 MB up front would count
    // against the app's resident limit.
    g_guest_heap = heap;
    g_guest_heap_used = 0;
    const char *progname = strrchr(path, '/');
    g_guest_progname = kg_guest_strdup(progname ? progname + 1 : path);
    snprintf(g_guest_path, sizeof(g_guest_path), "/usr/bin:/bin:/usr/sbin:/sbin");

    int mainIndex = kg_load_guest_image(path, NULL, 1, 0, error, errorSize);
    if (mainIndex < 0) {
        munmap(heap, KG_GUEST_HEAP_SIZE);
        munmap(importPages, (size_t)importSize);
        return -1;
    }
    if (kg_apply_all_binds(error, errorSize) != 0) {
        kg_unmap_loaded();
        munmap(heap, KG_GUEST_HEAP_SIZE);
        munmap(importPages, (size_t)importSize);
        return -1;
    }

    for (int index = 0; index < g_imageCount; index++) {
        if (hv_machine_add_ram(machine, g_images[index].base, g_images[index].mapSize,
                               (void *)(uintptr_t)g_images[index].base, 0) != 0) {
            munmap(heap, KG_GUEST_HEAP_SIZE);
            munmap(importPages, (size_t)importSize);
            return kg_fail(error, errorSize, "hv_machine_add_ram image %d failed", index);
        }
    }
    if (hv_machine_add_ram(machine, (uint64_t)(uintptr_t)importPages, importSize,
                           importPages, 0) != 0) {
        munmap(heap, KG_GUEST_HEAP_SIZE);
        munmap(importPages, (size_t)importSize);
        return kg_fail(error, errorSize, "hv_machine_add_ram import pages failed");
    }
    if (hv_machine_add_ram(machine, (uint64_t)(uintptr_t)heap, KG_GUEST_HEAP_SIZE,
                           heap, 0) != 0) {
        munmap(heap, KG_GUEST_HEAP_SIZE);
        return kg_fail(error, errorSize, "hv_machine_add_ram heap failed");
    }
    const size_t stackSize = 1u << 20;
    uint8_t *stack = mmap(NULL, stackSize, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stack == MAP_FAILED) return kg_fail(error, errorSize, "mmap stack failed");
    if (hv_machine_add_ram(machine, (uint64_t)(uintptr_t)stack, stackSize, stack, 0) != 0)
        return kg_fail(error, errorSize, "hv_machine_add_ram stack failed");
    // The emulated fork scheduler swaps this region's contents per process.
    g_processStackBase = stack;
    g_processStackSize = stackSize;

    // Returning from a bare `_main` entry has no caller: point LR at an exit
    // trampoline so `ret` becomes exit(x0) instead of jumping to garbage.
    uint64_t exitStub = kg_make_trampoline(1 /* exit */, KG_SVC_SYSCALL, error, errorSize);
    if (!exitStub) return -1;

    hv_cpu_reset(cpu, machine);
    uint64_t tlsBlock = kg_tls_allocate();
    if (tlsBlock) cpu->tpidr_el0 = tlsBlock;
    if (getenv("KAGURA_DEADLOCK_TRACE"))
        kg_proc_report("tls: pid=%d block=%llx used=%zu of %u images=%d\n",
                       getpid(), (unsigned long long)tlsBlock, g_tlsUsed,
                       (unsigned)KG_TLS_BLOCK_SIZE, g_imageCount);
    cpu->cpacr_el1 = 3u << 20;
    // User mode: Henge normally starts at EL1; a Darwin process runs at EL0 so
    // `svc #0x80` goes to the host syscall hook instead of an EL1 vector.
    cpu->el = 0;
    cpu->spsel = 0;
    // Leave room above SP: the host-call thunk copies a window of outgoing
    // arguments from above the guest SP.
    uint64_t top = (uint64_t)(uintptr_t)stack + stackSize - 0x1000;
    // argv/envp live above the initial SP: the guest's frames grow down, so
    // anything below SP would be clobbered by main's locals. Strings are packed
    // first, then the pointer vectors.
    uint64_t stackEnd = (uint64_t)(uintptr_t)stack + stackSize;
    uint64_t stringCursor = top + 0x200;
    uint64_t stringLimit = stackEnd - 0x40;
    int guestArgc = argc > 0 ? argc : 1;
    if (guestArgc > 63) guestArgc = 63;
    uint64_t arguments[63];
    for (int index = 0; index < guestArgc; index++) {
        const char *text = (argv && index < argc && argv[index]) ? argv[index] : path;
        size_t length = strlen(text) + 1;
        if (stringCursor + length > stringLimit) {
            text = "";
            length = 1;
        }
        memcpy((void *)(uintptr_t)stringCursor, text, length);
        arguments[index] = stringCursor;
        stringCursor += length;
    }
    stringCursor = (stringCursor + 7) & ~(uint64_t)7;
    uint64_t *guestArgv = (uint64_t *)(uintptr_t)stringCursor;
    for (int index = 0; index < guestArgc; index++) guestArgv[index] = arguments[index];
    guestArgv[guestArgc] = 0;
    uint64_t *guestEnv = guestArgv + guestArgc + 1;
    guestEnv[0] = 0;
    if (getenv("KG_TRACE"))
        for (int index = 0; index < guestArgc; index++)
            fprintf(stderr, "argv[%d]=%s\n", index, (const char *)(uintptr_t)arguments[index]);
    cpu->x[0] = (uint64_t)guestArgc;
    cpu->x[1] = (uint64_t)(uintptr_t)guestArgv;
    cpu->x[2] = (uint64_t)(uintptr_t)guestEnv;
    cpu->x[3] = 0;
    cpu->sp = top;
    cpu->sp_el0 = top;
    cpu->x[30] = exitStub;

    KGLoadedImage *loaded = &g_images[mainIndex];
    KGImage *image = &loaded->image;
    uint64_t entry = 0;
    if (image->hasEntry) {
        entry = image->textVM + (image->entryoff - image->textFileoff);
    } else if (image->hasThread) {
        entry = image->threadPC;
    } else {
        entry = kg_symbol_entry(image);
    }
    if (!entry) return kg_fail(error, errorSize, "no entry point");
    cpu->pc = entry + (uint64_t)loaded->slide;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "image base=%llx slide=%lld entry=%llx tramp=%llx heap=%llx stack=%llx\n",
                (unsigned long long)loaded->base, (long long)loaded->slide,
                (unsigned long long)cpu->pc, (unsigned long long)g_trampoline_page,
                (unsigned long long)(uintptr_t)heap, (unsigned long long)(uintptr_t)stack);
    return 0;
}

const char *KGHostImportName(uint64_t index) {
    if (index >= (uint64_t)g_host_import_count) return "?";
    return g_host_imports[index].name;
}


// --- guest function probes (diagnostics) -----------------------------------
// Internal C++ calls cannot be observed through the host-import shell. Henge
// reports every block entry while machine->block_probe is set, so recording
// exported function addresses is enough to see which of them run.
typedef struct {
    uint64_t target;
    const char *name;
} KGProbe;

static KGProbe g_probes[32];
static char g_probeNames[32][160];
static int g_probeCount;

static int g_probeWindow;

void kg_block_probe(HvCpu *cpu) {
    g_blockEntries++;
    KGDarwinJITLastGuestPc = cpu->pc;
    if (g_traceBuf && !g_traceZeroReported &&
        *(volatile unsigned char *)(uintptr_t)g_traceBuf == 0) {
        g_traceZeroReported = 1;
        uint32_t insn0 = 0, insn1 = 0;
        if (g_prevBlockPc && kg_guest_mapped(g_prevBlockPc, 8)) {
            memcpy(&insn0, (const void *)(uintptr_t)g_prevBlockPc, 4);
            memcpy(&insn1, (const void *)(uintptr_t)(g_prevBlockPc + 4), 4);
        }
        const char *importName = "?";
        unsigned importSlot = 0;
        if ((insn0 & 0xffe0001fu) == 0xd2800010u || (insn0 & 0xffe0001fu) == 0xd2800010u) {
            importSlot = (insn0 >> 5) & 0xffffu;
            importName = KGHostImportName(importSlot);
        } else if ((insn0 & 0xffe0001fu) == 0xd2800010u) {
            importSlot = (insn0 >> 5) & 0xffffu;
            importName = KGHostImportName(importSlot);
        }
        kg_proc_report("trace-zero pid=%d prev=%llx now=%llx buf=%llx insn=%08x %08x import=%s(%u)\n",
                       kg_proc_current() ? kg_proc_current()->pid : -1,
                       (unsigned long long)g_prevBlockPc,
                       (unsigned long long)cpu->pc,
                       (unsigned long long)g_traceBuf,
                       (unsigned)insn0, (unsigned)insn1, importName, importSlot);
    }
    g_prevBlockPc = cpu->pc;
    {
        static int childPid;
        static int childBlocks;
        const char *childTrace = getenv("KAGURA_CHILD_TRACE");
        if (childTrace && !childPid) childPid = atoi(childTrace);
        KGProc *childProc = kg_proc_current();
        if (childPid && childProc && childProc->pid == childPid && childBlocks < 20000) {
            childBlocks++;
            kg_proc_report("child %llx lr=%llx x0=%llx x1=%llx x2=%llx x3=%llx\n",
                           (unsigned long long)cpu->pc,
                           (unsigned long long)cpu->x[30],
                           (unsigned long long)cpu->x[0], (unsigned long long)cpu->x[1],
                           (unsigned long long)cpu->x[2], (unsigned long long)cpu->x[3]);
        }
    }
    if (g_blockPrintCountdown > 0) {
        g_blockPrintCountdown--;
        kg_proc_report("block %llx lr=%llx x0=%llx\n", (unsigned long long)cpu->pc,
                       (unsigned long long)cpu->x[30], (unsigned long long)cpu->x[0]);
    }
    if (getenv("KAGURA_WATCHDOG") && g_probeCount == 0) {
        static uint64_t recent[8];
        static uint64_t count;
        recent[count & 7] = cpu->pc;
        if (++count % 200000 == 0) {
            char line[256];
            int used = 0;
            for (int index = 0; index < 8; index++)
                used += snprintf(line + used, sizeof(line) - (size_t)used, " %llx",
                                 (unsigned long long)recent[(count + index) & 7]);
            kg_proc_report("blocks:%s\n", line);
        }
    }
    if (g_probeWindow > 0) {
        g_probeWindow--;
        fprintf(stderr, "blk %llx lr=%llx x0=%llx\n", (unsigned long long)cpu->pc,
                (unsigned long long)cpu->x[30], (unsigned long long)cpu->x[0]);
    }
    for (int index = 0; index < g_probeCount; index++) {
        if (g_probes[index].target != cpu->pc) continue;
        fprintf(stderr, "probe: %s pid=%d x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx sp=%llx\n",
                g_probes[index].name,
                kg_proc_current() ? kg_proc_current()->pid : -1,
                (unsigned long long)cpu->x[0], (unsigned long long)cpu->x[1],
                (unsigned long long)cpu->x[2], (unsigned long long)cpu->x[3],
                (unsigned long long)cpu->x[30], (unsigned long long)cpu->sp);
        if (strstr(g_probes[index].name, "Startup")) g_probeWindow = 400;
        break;
    }
}

static void kg_install_probes(void) {
    const char *list = getenv("KAGURA_GUEST_PROBES");
    if (!list || !getenv("KAGURA_GUEST_PROBE_REPORT")) return;
    char buffer[1024];
    snprintf(buffer, sizeof(buffer), "%s", list);
    char *save = NULL;
    for (char *token = strtok_r(buffer, ",", &save); token; token = strtok_r(NULL, ",", &save)) {
        if (g_probeCount >= 32) break;
        uint64_t target = 0;
        for (int image = 0; image < g_imageCount && !target; image++)
            target = kg_find_export(token, image);
        if (!target) {
            fprintf(stderr, "probe: %s not found\n", token);
            continue;
        }
        snprintf(g_probeNames[g_probeCount], sizeof(g_probeNames[0]), "%s", token);
        g_probes[g_probeCount].target = target;
        g_probes[g_probeCount].name = g_probeNames[g_probeCount];
        g_probeCount++;
    }
    for (int index = 0; index < g_probeCount; index++)
        fprintf(stderr, "probe: %s target=%llx\n", g_probes[index].name,
                (unsigned long long)g_probes[index].target);
}

int KGSyscall(HvCpu *cpu, uint32_t immediate) {
    if (immediate == KG_SVC_GUEST_RETURN) {
        g_guest_returned = 1;
        cpu->halted = 1;
        return 1;
    }
    if (getenv("KG_TRACE"))
        fprintf(stderr, "svc #%u nr=%llu pc=%llx lr=%llx\n", immediate,
                (unsigned long long)cpu->x[16], (unsigned long long)cpu->pc,
                (unsigned long long)cpu->x[30]);
    if (immediate == KG_SVC_HOST_CALL) {
        uint64_t index = cpu->x[16];
        if (index >= (uint64_t)g_host_import_count) {
            cpu->x[0] = (uint64_t)(int64_t)-ENOSYS;
            return 1;
        }
        KGHostImport *entry = &g_host_imports[index];
        g_currentHostCall = entry->name;
        {
            static int seqPid;
            const char *seqEnv = getenv("KAGURA_CALL_SEQ_PID");
            if (seqEnv && !seqPid) seqPid = atoi(seqEnv);
            if (seqPid && g_currentProc >= 0 && g_procs[g_currentProc].pid == seqPid)
                kg_proc_report("seq %s x0=%llx x1=%llx lr=%llx\n", entry->name,
                               (unsigned long long)cpu->x[0],
                               (unsigned long long)cpu->x[1],
                               (unsigned long long)cpu->x[30]);
        }
        int trace = kg_trace_on();
        int traceThis = 0;
        if (getenv("KAGURA_TRACE_ROOT") && g_currentProc == 0) traceThis = 1;
        if (getenv("KAGURA_TRACE_PID") && g_currentProc >= 0 &&
            atoi(getenv("KAGURA_TRACE_PID")) == g_procs[g_currentProc].pid) traceThis = 1;
        const char *traceProg = getenv("KAGURA_TRACE_PROG");
        if (traceProg && g_guest_progname && !strcmp(traceProg, g_guest_progname)) traceThis = 1;
        int printName = (!strcmp(entry->name, "_fputs") || !strcmp(entry->name, "_fprintf") ||
                         !strcmp(entry->name, "_fwrite"));
        int printStderr = 0;
        if (printName) {
            uint64_t streamArgument = !strcmp(entry->name, "_fputs") ? cpu->x[1]
                                     : !strcmp(entry->name, "_fwrite") ? cpu->x[3] : cpu->x[0];
            FILE *streamFile = (FILE *)(uintptr_t)kg_file_host(streamArgument);
            if (streamFile && (streamFile == stderr || streamFile == stdout)) printStderr = 1;
        }
        if (traceThis && printName) {
            FILE *traceStream = (FILE *)(uintptr_t)kg_file_host(
                !strcmp(entry->name, "_fputs") ? cpu->x[1]
                : !strcmp(entry->name, "_fwrite") ? cpu->x[3] : cpu->x[0]);
            const uint64_t *traceStack = (const uint64_t *)(uintptr_t)cpu->sp;
            kg_proc_report("dbg[%s] stream=%p fd=%d fmt=\"%.120s\" sp=%llx [%llx %llx %llx %llx]\n",
                           entry->name, (void *)traceStream,
                           traceStream ? fileno(traceStream) : -1,
                           !strcmp(entry->name, "_fputs") ? ""
                               : (const char *)(uintptr_t)cpu->x[1],
                           (unsigned long long)cpu->sp,
                           traceStack ? (unsigned long long)traceStack[0] : 0,
                           traceStack ? (unsigned long long)traceStack[1] : 0,
                           traceStack ? (unsigned long long)traceStack[2] : 0,
                           traceStack ? (unsigned long long)traceStack[3] : 0);
        }
        if ((traceThis || printStderr) && printName) {
            char clipped[256];
            clipped[0] = 0;
            uint64_t streamArg = 0;
            if (!strcmp(entry->name, "_fputs")) {
                streamArg = cpu->x[1];
                const char *text = (const char *)(uintptr_t)cpu->x[0];
                size_t used = 0;
                while (text && text[used] && used < sizeof(clipped) - 1) {
                    clipped[used] = text[used];
                    used++;
                }
                clipped[used] = 0;
            } else if (!strcmp(entry->name, "_fprintf")) {
                streamArg = cpu->x[0];
                const char *format = (const char *)(uintptr_t)cpu->x[1];
                // fprintf's variadic arguments live on the guest stack (Apple
                // arm64 ABI), so the va_list points at the call's SP.
                if (format) vsnprintf(clipped, sizeof(clipped), format,
                                      (va_list)(uintptr_t)cpu->sp);
            } else {
                streamArg = cpu->x[3];
                const char *text = (const char *)(uintptr_t)cpu->x[0];
                size_t length = (size_t)(cpu->x[1] * cpu->x[2]);
                if (length > sizeof(clipped) - 1) length = sizeof(clipped) - 1;
                if (text && length) {
                    memcpy(clipped, text, length);
                    clipped[length] = 0;
                }
            }
            FILE *stream = (FILE *)(uintptr_t)kg_file_host(streamArg);
            int streamFd = stream ? fileno(stream) : -1;
            char path[256] = {0};
            if (streamFd >= 0) fcntl(streamFd, F_GETPATH, path);
            kg_proc_report("print[%d %s fd=%d path=%s]: %s\n",
                           g_procs[g_currentProc].pid, entry->name, streamFd, path, clipped);
        }
        if (traceThis) {
            char args[200];
            if (!strcmp(entry->name, "_strcmp") || !strcmp(entry->name, "_strncmp")) {
                const char *left = (const char *)(uintptr_t)cpu->x[0];
                const char *right = (const char *)(uintptr_t)cpu->x[1];
                snprintf(args, sizeof(args), "_strcmp(\"%s\",\"%s\")",
                         left ? left : "?", right ? right : "?");
            } else if (!strcmp(entry->name, "_open") || !strcmp(entry->name, "_fopen") ||
                       !strcmp(entry->name, "_opendir") || !strcmp(entry->name, "_stat") ||
                       !strcmp(entry->name, "_unlink") || !strcmp(entry->name, "_rmdir") ||
                       !strcmp(entry->name, "_openat") || !strcmp(entry->name, "_unlinkat")) {
                int pathIndex = (!strcmp(entry->name, "_openat") ||
                                 !strcmp(entry->name, "_unlinkat") ||
                                 !strcmp(entry->name, "_fstatat") ||
                                 !strcmp(entry->name, "_mkdirat") ||
                                 !strcmp(entry->name, "_renameat") ||
                                 !strcmp(entry->name, "_linkat") ||
                                 !strcmp(entry->name, "_readlinkat") ||
                                 !strcmp(entry->name, "_fchmodat") ||
                                 !strcmp(entry->name, "_fchownat") ||
                                 !strcmp(entry->name, "_utimensat") ||
                                 !strcmp(entry->name, "_faccessat")) ? 1 : 0;
                const char *path = (const char *)(uintptr_t)cpu->x[pathIndex];
                snprintf(args, sizeof(args), "%s[%d](\"%s\",%llx)", entry->name,
                         g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                         path ? path : "?", (unsigned long long)cpu->x[pathIndex + 1]);
            } else if (!strcmp(entry->name, "_strcat") || !strcmp(entry->name, "_strcpy")) {
                const char *dst = (const char *)(uintptr_t)cpu->x[0];
                const char *src = (const char *)(uintptr_t)cpu->x[1];
                snprintf(args, sizeof(args), "%s(dst=%llx \"%s\", src=\"%s\")", entry->name,
                         (unsigned long long)cpu->x[0], dst ? dst : "?", src ? src : "?");
            } else if (!strcmp(entry->name, "_getenv")) {
                const char *name = (const char *)(uintptr_t)cpu->x[0];
                snprintf(args, sizeof(args), "_getenv(\"%s\")", name ? name : "?");
            } else {
                snprintf(args, sizeof(args), "%s(%llx,%llx,%llx,%llx) pc=%llx",
                         entry->name, (unsigned long long)cpu->x[0],
                         (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[2],
                         (unsigned long long)cpu->x[3], (unsigned long long)cpu->pc);
            }
            kg_proc_report("root: %s\n", args);
        }
        if (g_currentProc >= 0) {
            int slotIndex = g_procTraceCounts[g_currentProc] < KG_LAST_CALLS
                ? g_procTraceCounts[g_currentProc] : 0;
            (void)slotIndex;
            int ring = g_currentProc;
            int at = g_lastCallCount[ring] % KG_LAST_CALLS;
            g_lastCalls[ring][at].name = entry->name;
            g_lastCalls[ring][at].x0 = cpu->x[0];
            g_lastCalls[ring][at].x1 = cpu->x[1];
            g_lastCalls[ring][at].x2 = cpu->x[2];
            g_lastCallCount[ring]++;
        }
        if (getenv("KAGURA_PROC_TRACE") && g_currentProc >= 0) {
            if (g_procTraceCounts[g_currentProc] < 60) {
                g_procTraceCounts[g_currentProc]++;
                fprintf(stderr, "call[%d] %s x0=%llx x1=%llx x2=%llx pc=%llx\n",
                        g_procs[g_currentProc].pid, entry->name,
                        (unsigned long long)cpu->x[0], (unsigned long long)cpu->x[1],
                        (unsigned long long)cpu->x[2], (unsigned long long)cpu->pc);
            }
        }
        if (trace)
            fprintf(stderr, "host %s(%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx) pc=%llx"
                    " sp=%llx lr=%llx pid=%d [%llx %llx]\n",
                    entry->name, (unsigned long long)cpu->x[0],
                    (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[2],
                    (unsigned long long)cpu->x[3], (unsigned long long)cpu->x[4],
                    (unsigned long long)cpu->x[5], (unsigned long long)cpu->x[6],
                    (unsigned long long)cpu->x[7], (unsigned long long)cpu->pc,
                    (unsigned long long)cpu->sp, (unsigned long long)cpu->x[30], (int)getpid(),
                    (unsigned long long)*(uint64_t *)(uintptr_t)cpu->sp,
                    (unsigned long long)*(uint64_t *)(uintptr_t)(cpu->sp + 8));
        if (getenv("KG_TRACE") && !strcmp(entry->name, "_vasprintf")) {
            uint64_t va = cpu->x[2];
            fprintf(stderr, "  vasprintf fmt=%s va=%llx words=%llx %llx %llx\n",
                    (const char *)(uintptr_t)cpu->x[1], (unsigned long long)va,
                    (unsigned long long)((uint64_t *)(uintptr_t)va)[0],
                    (unsigned long long)((uint64_t *)(uintptr_t)va)[1],
                    (unsigned long long)((uint64_t *)(uintptr_t)va)[2]);
        }
        switch (entry->kind) {
            case KGHostMallocKind:
                cpu->x[0] = (uint64_t)(uintptr_t)kg_guest_heap_alloc((size_t)cpu->x[0]);
                if (trace && !cpu->x[0])
                    fprintf(stderr, "  malloc(%llu) failed used=%zu\n",
                            (unsigned long long)cpu->x[0], g_guest_heap_used);
                break;
            case KGHostCallocKind: {
                size_t count = (size_t)cpu->x[0], itemSize = (size_t)cpu->x[1];
                if (itemSize && count > SIZE_MAX / itemSize) { cpu->x[0] = 0; break; }
                void *fresh = kg_guest_heap_alloc(count * itemSize);
                if (fresh) memset(fresh, 0, count * itemSize);
                if (trace && !fresh)
                    fprintf(stderr, "  calloc(%zu,%zu) failed used=%zu\n", count, itemSize,
                            g_guest_heap_used);
                cpu->x[0] = (uint64_t)(uintptr_t)fresh;
                break;
            }
            case KGHostReallocKind:
                cpu->x[0] = (uint64_t)(uintptr_t)kg_guest_realloc((void *)(uintptr_t)cpu->x[0],
                                                                  (size_t)cpu->x[1]);
                break;
            case KGHostFreeKind:
                kg_guest_free((void *)(uintptr_t)cpu->x[0]);
                cpu->x[0] = 0;
                break;
            case KGHostErrnoKind:
                // errno is only updated after a failing host call; refreshing
                // it here would resurrect stale values (and break loops that
                // clear errno before readdir).
                cpu->x[0] = entry->guest;
                break;
            case KGHostPrognameKind:
                cpu->x[0] = (uint64_t)(uintptr_t)g_guest_progname;
                break;
            case KGHostAbortKind:
                if (!strcmp(entry->name, "_SLJIT_UPDATE_WX_FLAGS"))
                    kg_proc_report("proc: unsupported SLJIT executable memory transition\n");
                g_guest_exit_status = 134;
                cpu->x[0] = 134; // SIGABRT status
                cpu->halted = 1;
                break;
            case KGHostForkKind: {
                // Only the harness opts in: forking the KAGURA app would copy its
                // UI threads, which is unsafe. The child finishes its guest
                // program and exits with the guest status.
                if (!getenv("KAGURA_GUEST_FORK")) {
                    kg_set_guest_errno(ENOSYS);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                // Flush before the split so the child does not inherit a
                // duplicate copy of pending output, and its own flush at exit
                // only writes its data.
                fflush(NULL);
                const char *mode = getenv("KAGURA_GUEST_FORK");
                if (trace) fprintf(stderr, "fork mode=%s\n", mode ? mode : "(null)");
                if (mode && !strcmp(mode, "sequential")) {
                    char forkError[256] = {0};
                    int pid = kg_sequential_fork(cpu, forkError, sizeof(forkError));
                    if (trace) fprintf(stderr, "sequential fork -> %d (%s)\n", pid, forkError);
                    if (pid < 0) {
                        kg_set_guest_errno(ENOMEM);
                        cpu->x[0] = (uint64_t)(int64_t)-1;
                    } else {
                        cpu->x[0] = (uint64_t)(int64_t)pid;
                    }
                    break;
                }
                if (mode && !strcmp(mode, "inprocess")) {
                    if (getenv("KAGURA_FORK_TRACE")) {
                        KGProc *parent = kg_proc_current();
                        char fds[200]; int used = 0; fds[0] = 0;
                        for (int fd = 0; fd < 12; fd++)
                            used += snprintf(fds + used, sizeof(fds) - (size_t)used, " %d:%d",
                                             fd, fcntl(fd, F_GETFD) >= 0);
                        kg_proc_report("fork-parent pid=%d map=%d/%d/%d saved=%d/%d/%d host=%s\n",
                                       parent ? parent->pid : -1,
                                       parent ? parent->fdMap[0] : -9,
                                       parent ? parent->fdMap[1] : -9,
                                       parent ? parent->fdMap[2] : -9,
                                       parent ? parent->stdioFds[0] : -9,
                                       parent ? parent->stdioFds[1] : -9,
                                       parent ? parent->stdioFds[2] : -9, fds);
                    }
                    int pid = kg_proc_fork(cpu);
                    cpu->x[0] = (uint64_t)(int64_t)pid;
                    if (pid < 0 && trace) fprintf(stderr, "in-process fork failed\n");
                    break;
                }
                if (KGDarwinJITReportLine) KGDarwinJITReportLine("fork: calling fork\n");
                errno = 0;
                pid_t pid = fork();
                int forkErrno = errno;
                if (KGDarwinJITReportLine)
                    KGDarwinJITReportLine("fork: parent got pid=%d errno=%d (%s)\n",
                                          (int)pid, forkErrno, strerror(forkErrno));
                if (pid < 0 && forkErrno == EPERM) {
                    // iOS denies process-fork; emulate it inside this process.
                    g_forkFellBack = 1;
                    int emulated = kg_proc_fork(cpu);
                    if (KGDarwinJITReportLine)
                        KGDarwinJITReportLine("fork: EPERM, in-process pid=%d\n", emulated);
                    cpu->x[0] = (uint64_t)(int64_t)emulated;
                    break;
                }
                if (pid == 0) g_fork_child = 1;
                cpu->x[0] = (uint64_t)(int64_t)pid;
                break;
            }
            case KGHostOsIdentityKind:
                cpu->x[0] = 0; // fakeroot: uid/gid 0, set* succeed
                break;
            case KGHostChdirKind:
                if (getenv("KAGURA_FD_DEBUG"))
                    kg_proc_report("chdir[%d] %s\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (const char *)(uintptr_t)cpu->x[0]);
                kg_set_virtual_cwd((const char *)(uintptr_t)cpu->x[0]);
                cpu->x[0] = 0;
                break;
            case KGHostCloseKind: {
                int guestFd = (int)cpu->x[0];
                KGProc *closer = kg_proc_current();
                int fd = kg_fd_resolve(closer, guestFd);
                if (getenv("KAGURA_FD_DEBUG"))
                    kg_proc_report("close[%d] guest=%d host=%d pipe=%d refs=%d\n",
                                   closer ? closer->pid : -1, guestFd, fd,
                                   (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdPipe[fd] : 0,
                                   (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdRefs[fd] : -1);
                if (kg_inprocess_mode() && kg_fd_closed_for(kg_proc_current(), fd)) {
                    kg_set_guest_errno(EBADF);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                if (kg_inprocess_mode() && closer && guestFd >= 0 &&
                    guestFd < KG_MAX_TRACKED_FDS && closer->fdMap[guestFd] > 0) {
                    int mappedClosed = kg_fd_mark_closed(closer, fd);
                    kg_pipe_release_fd(closer, fd);
                    closer->fdMap[guestFd] = -1;
                    if (!mappedClosed) {
                        cpu->x[0] = 0;
                        break;
                    }
                    g_fdPipe[fd] = 0;
                    g_fdPipeWrite[fd] = 0;
                    if (fd > 2) close(fd);
                    cpu->x[0] = 0;
                    break;
                }
                if (kg_inprocess_mode() && fd >= 0 && fd < KG_MAX_TRACKED_FDS) {
                    int reallyClosed = kg_fd_mark_closed(closer, fd);
                    kg_pipe_release_fd(closer, fd);
                    if (!reallyClosed) {
                        cpu->x[0] = 0;
                        break;
                    }
                    // The host descriptor number is free again; a later open
                    // must not inherit this pipe mapping.
                    g_fdPipe[fd] = 0;
                    g_fdPipeWrite[fd] = 0;
                    // The host app owns stdin/stdout/stderr; a guest close
                    // detaches the guest copy without taking them away.
                    if (fd <= 2) {
                        cpu->x[0] = 0;
                        break;
                    }
                }
                // Keep the parent's saved descriptors alive while the child runs.
                if (kg_fd_is_protected(fd)) {
                    cpu->x[0] = 0;
                    break;
                }
                if (getenv("KAGURA_PROC_TRACE") && fd >= 0 && fd <= 2)
                    kg_proc_report("close-stdio: pid=%d guest=%d host=%d refs=%d\n",
                                   closer ? closer->pid : -1, guestFd, fd,
                                   (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdRefs[fd] : -1);
                errno = 0;
                int closed = close(fd);
                int closeErrno = errno;
                if (closed != 0 && closeErrno) kg_set_guest_errno(closeErrno);
                cpu->x[0] = (uint64_t)(int64_t)closed;
                break;
            }
            case KGHostPipeKind: {
                int *out = (int *)(uintptr_t)cpu->x[0];
                if (!kg_inprocess_mode()) {
                    errno = 0;
                    int created = pipe(out);
                    int pipeErrno = errno;
                    if (created != 0 && pipeErrno) kg_set_guest_errno(pipeErrno);
                    cpu->x[0] = (uint64_t)(int64_t)created;
                    break;
                }
                int created = kg_pipe_create(out);
                cpu->x[0] = (uint64_t)(int64_t)created;
                if (created != 0) kg_set_guest_errno(EMFILE);
                break;
            }
            case KGHostReadKind: {
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                if (kg_inprocess_mode() && kg_fd_closed_for(kg_proc_current(), fd)) {
                    kg_set_guest_errno(EBADF);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                if (kg_pipe_read_would_block(fd)) {
                    KGProc *proc = kg_proc_current();
                    proc->blockedPipe = g_fdPipe[fd] - 1;
                    proc->state = KGProcBlockedRead;
                    g_procYield = 1;
                    hv_user_svc_redirect = 1;
                    cpu->halted = 1;
                    break;
                }
                errno = 0;
                // A pipe whose writers are logically gone must not block the
                // host even if a stray descriptor still keeps it open.
                int pipeReadFlags = -1;
                int pipeEphemeralEof = 0;
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd] && !g_fdPipeWrite[fd]) {
                    pipeReadFlags = fcntl(fd, F_GETFL);
                    if (pipeReadFlags >= 0 && !(pipeReadFlags & O_NONBLOCK))
                        fcntl(fd, F_SETFL, pipeReadFlags | O_NONBLOCK);
                }
                ssize_t got = read(fd, (void *)(uintptr_t)cpu->x[1], (size_t)cpu->x[2]);
                int readErrno = errno;
                if (pipeReadFlags >= 0) {
                    if (got < 0 && readErrno == EAGAIN &&
                        g_pipes[g_fdPipe[fd] - 1].writers <= 0) {
                        got = 0;
                        readErrno = 0;
                        pipeEphemeralEof = 1;
                    }
                    fcntl(fd, F_SETFL, pipeReadFlags);
                }
                (void)pipeEphemeralEof;
                if (kg_pipe_trace_on() && fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                    kg_proc_report("pipe-read pid=%d fd=%d got=%lld errno=%d pipe=%d eof=%d ephemeral=%d writers=%d readers=%d rfd=%d wfd=%d\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (int)cpu->x[0], (long long)got, readErrno,
                                   g_fdPipe[fd] - 1, got == 0, pipeEphemeralEof,
                                   g_pipes[g_fdPipe[fd] - 1].writers,
                                   g_pipes[g_fdPipe[fd] - 1].readers,
                                   g_pipes[g_fdPipe[fd] - 1].readFd,
                                   g_pipes[g_fdPipe[fd] - 1].writeFd);
                if (getenv("KAGURA_STDIN_TRACE") && (int)cpu->x[0] == 0 && got > 0) {
                    char dump[240];
                    int used = 0;
                    for (ssize_t at = 0; at < got && at < 60 && used < (int)sizeof(dump) - 8; at++) {
                        unsigned char ch = ((const unsigned char *)(uintptr_t)cpu->x[1])[at];
                        if (ch == '\n') { dump[used++] = '\\'; dump[used++] = 'n'; }
                        else if (ch == '\r') { dump[used++] = '\\'; dump[used++] = 'r'; }
                        else if (ch < 0x20 || ch >= 0x7f) used += snprintf(dump + used, sizeof(dump) - used, "\\x%02x", ch);
                        else dump[used++] = (char)ch;
                    }
                    dump[used] = 0;
                    kg_proc_report("stdin-data pid=%d len=%lld \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (long long)got, dump);
                    const unsigned char *bytes = (const unsigned char *)(uintptr_t)cpu->x[1];
                    size_t lineStart = 0;
                    for (ssize_t at = 0; at <= got; at++) {
                        int end = at == got || bytes[at] == '\n';
                        if (!end) continue;
                        int bad = 0;
                        for (size_t k = lineStart; k < (size_t)at; k++)
                            if (bytes[k] < 0x20 || bytes[k] >= 0x7f) { bad = 1; break; }
                        if (bad) {
                            char badDump[200];
                            int usedBad = 0;
                            size_t limit = lineStart + 80 < (size_t)at ? lineStart + 80 : (size_t)at;
                            for (size_t k = lineStart; k < limit && usedBad < (int)sizeof(badDump) - 6; k++) {
                                unsigned char ch = bytes[k];
                                if (ch < 0x20 || ch >= 0x7f)
                                    usedBad += snprintf(badDump + usedBad, sizeof(badDump) - usedBad, "\\x%02x", ch);
                                else badDump[usedBad++] = (char)ch;
                            }
                            badDump[usedBad] = 0;
                            kg_proc_report("stdin-bad pid=%d at=%zu \"%s\"\n",
                                           kg_proc_current() ? kg_proc_current()->pid : -1,
                                           lineStart, badDump);
                        }
                        lineStart = (size_t)at + 1;
                    }
                }
                if (getenv("KAGURA_STDIN_TRACE") && (int)cpu->x[0] == 0)
                    kg_proc_report("stdin-read pid=%d host=%d got=%lld errno=%d pipe=%d map=%d writers=%d\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1, fd,
                                   (long long)got, readErrno,
                                   (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdPipe[fd] : -2,
                                   (kg_proc_current() && (int)cpu->x[0] < KG_MAX_TRACKED_FDS)
                                       ? kg_proc_current()->fdMap[(int)cpu->x[0]] : -2,
                                   (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                                       ? g_pipes[g_fdPipe[fd] - 1].writers : -2);
                if (getenv("KAGURA_READ_DUMP") && got > 0 && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv") && (fd < 0 || fd >= KG_MAX_TRACKED_FDS ||
                    !g_fdPipe[fd])) {
                    char dump[200];
                    int used = 0;
                    for (ssize_t at = 0; at < got && at < 80 && used < (int)sizeof(dump) - 6; at++) {
                        unsigned char ch = ((const unsigned char *)(uintptr_t)cpu->x[1])[at];
                        if (ch == '\n') { dump[used++] = '\\'; dump[used++] = 'n'; }
                        else if (ch < 0x20 || ch >= 0x7f)
                            used += snprintf(dump + used, sizeof(dump) - used, "\\x%02x", ch);
                        else dump[used++] = (char)ch;
                    }
                    dump[used] = 0;
                    kg_proc_report("file-read pid=%d fd=%d len=%lld \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (int)cpu->x[0], (long long)got, dump);
                }
                if (got < 0 && readErrno) kg_set_guest_errno(readErrno);
                if (got > 0 && fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                    g_pipes[g_fdPipe[fd] - 1].bytesRead += got;
                // Space just opened up: let a writer blocked on a full pipe run.
                if (got > 0 && fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                    kg_proc_wake_pipe(g_fdPipe[fd] - 1);
                if ((getenv("KG_TRACE") || getenv("KAGURA_IO_TRACE")) && (int)cpu->x[0] >= 0)
                    fprintf(stderr, "  guest read pid=%d fd=%d -> %lld errno=%d pipe=%d\n",
                            kg_proc_current() ? kg_proc_current()->pid : -1,
                            (int)cpu->x[0], (long long)got, readErrno,
                            (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdPipe[fd] : -1);
                cpu->x[0] = (uint64_t)got;
                break;
            }
            case KGHostReadlinkKind: {
                int at = !strcmp(entry->name, "_readlinkat");
                const char *path = (const char *)(uintptr_t)cpu->x[at ? 1 : 0];
                char *out = (char *)(uintptr_t)cpu->x[at ? 2 : 1];
                size_t capacity = (size_t)cpu->x[at ? 3 : 2];
                char mapped[KG_PATH_MAX * 2], target[KG_PATH_MAX * 2];
                const char *hostPath = path;
                if (path && (!at || path[0] == '/' || (int)cpu->x[0] == AT_FDCWD) &&
                    kg_translate_guest_path(path, mapped, sizeof(mapped))) hostPath = mapped;
                errno = 0;
                ssize_t n = capacity == 0 ? (errno = EINVAL, -1) :
                    at ? readlinkat(kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]),
                                    hostPath, target, sizeof(target)) :
                         readlink(hostPath, target, sizeof(target));
                if (n < 0) {
                    kg_set_guest_errno(errno);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                size_t rootLength = strlen(g_guest_root);
                if (rootLength && (size_t)n >= rootLength &&
                    !memcmp(target, g_guest_root, rootLength) &&
                    ((size_t)n == rootLength || target[rootLength] == '/') &&
                    (size_t)n - rootLength + 7 <= sizeof(target)) {
                    size_t remaining = (size_t)n - rootLength;
                    memmove(target + 7, target + rootLength, remaining);
                    memcpy(target, "/var/jb", 7);
                    n = (ssize_t)(remaining + 7);
                }
                size_t count = (size_t)n < capacity ? (size_t)n : capacity;
                memcpy(out, target, count);
                cpu->x[0] = count;
                break;
            }
            case KGHostWriteKind: {
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                if (kg_inprocess_mode() && kg_fd_closed_for(kg_proc_current(), fd)) {
                    if (getenv("KAGURA_FD_DEBUG"))
                        kg_proc_report("write-closed[%d] guest=%d host=%d refs=%d\n",
                                       g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                       (int)cpu->x[0], fd,
                                       ((int)cpu->x[0] >= 0 && (int)cpu->x[0] < KG_MAX_TRACKED_FDS)
                                           ? g_fdRefs[(int)cpu->x[0]] : -1);
                    kg_set_guest_errno(EBADF);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                errno = 0;
                // The runtime keeps the pipe's read descriptor open even after
                // every guest reader closed, so the kernel would never deliver
                // EPIPE. Answer with EPIPE once no process holds a reader.
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd] && g_fdPipeWrite[fd] &&
                    g_pipes[g_fdPipe[fd] - 1].readers <= 0) {
                    if (kg_pipe_trace_on())
                        kg_proc_report("pipe-write-epipe pid=%d fd=%d pipe=%d\n",
                                       kg_proc_current() ? kg_proc_current()->pid : -1,
                                       (int)cpu->x[0], g_fdPipe[fd] - 1);
                    kg_set_guest_errno(EPIPE);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                // A full pipe would suspend this host thread (the scheduler is
                // single-threaded and the reader could never run). Write
                // non-blocking and yield to the reader instead; a partial count
                // is a legal short write for the guest.
                int pipeWriteFlags = -1;
                int pipeWriteWasBlocking = 0;
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd] && g_fdPipeWrite[fd]) {
                    pipeWriteFlags = fcntl(fd, F_GETFL);
                    if (pipeWriteFlags >= 0 && !(pipeWriteFlags & O_NONBLOCK)) {
                        fcntl(fd, F_SETFL, pipeWriteFlags | O_NONBLOCK);
                        pipeWriteWasBlocking = 1;
                    }
                }
                ssize_t put = write(fd, (const void *)(uintptr_t)cpu->x[1], (size_t)cpu->x[2]);
                int writeErrno = errno;
                if (pipeWriteFlags >= 0) fcntl(fd, F_SETFL, pipeWriteFlags);
                if (pipeWriteWasBlocking && put < 0 && writeErrno == EAGAIN) {
                    KGProc *proc = kg_proc_current();
                    if (!proc) {
                        kg_set_guest_errno(EAGAIN);
                        cpu->x[0] = (uint64_t)(int64_t)-1;
                        break;
                    }
                    if (kg_pipe_trace_on())
                        kg_proc_report("pipe-write-block pid=%d fd=%d pipe=%d writers=%d readers=%d\n",
                                       proc ? proc->pid : -1, (int)cpu->x[0],
                                       g_fdPipe[fd] - 1,
                                       g_pipes[g_fdPipe[fd] - 1].writers,
                                       g_pipes[g_fdPipe[fd] - 1].readers);
                    proc->blockedPipe = g_fdPipe[fd] - 1;
                    proc->state = KGProcBlockedWrite;
                    g_procYield = 1;
                    hv_user_svc_redirect = 1;
                    cpu->halted = 1;
                    break;
                }
                if (kg_pipe_trace_on() && fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                    kg_proc_report("pipe-write pid=%d fd=%d put=%lld errno=%d pipe=%d writers=%d readers=%d rfd=%d wfd=%d\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (int)cpu->x[0], (long long)put, writeErrno,
                                   g_fdPipe[fd] - 1,
                                   g_pipes[g_fdPipe[fd] - 1].writers,
                                   g_pipes[g_fdPipe[fd] - 1].readers,
                                   g_pipes[g_fdPipe[fd] - 1].readFd,
                                   g_pipes[g_fdPipe[fd] - 1].writeFd);
                if (getenv("KAGURA_READ_DUMP") && put > 0 && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv") && (int)cpu->x[0] > 2) {
                    char dump[220];
                    int used = 0;
                    for (ssize_t at = 0; at < put && at < 100 && used < (int)sizeof(dump) - 6; at++) {
                        unsigned char ch = ((const unsigned char *)(uintptr_t)cpu->x[1])[at];
                        if (ch == '\n') { dump[used++] = '\\'; dump[used++] = 'n'; }
                        else if (ch < 0x20 || ch >= 0x7f)
                            used += snprintf(dump + used, sizeof(dump) - used, "\\x%02x", ch);
                        else dump[used++] = (char)ch;
                    }
                    dump[used] = 0;
                    kg_proc_report("pipe-write-data pid=%d fd=%d len=%lld \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (int)cpu->x[0], (long long)put, dump);
                }
                if (put < 0 && writeErrno) kg_set_guest_errno(writeErrno);
                if (put < 0 && getenv("KAGURA_FD_DEBUG"))
                    kg_proc_report("write-fail[%d] guest=%d host=%d errno=%d refs=%d\n",
                                   g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                   (int)cpu->x[0], fd, writeErrno,
                                   ((int)cpu->x[0] >= 0 && (int)cpu->x[0] < KG_MAX_TRACKED_FDS)
                                       ? g_fdRefs[(int)cpu->x[0]] : -1);
                if (getenv("KAGURA_IO_TRACE"))
                    fprintf(stderr, "  guest write pid=%d fd=%d -> %lld errno=%d pipe=%d\n",
                            kg_proc_current() ? kg_proc_current()->pid : -1,
                            (int)cpu->x[0], (long long)put, writeErrno,
                            (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdPipe[fd] : -1);
                if ((fd == 1 || fd == 2) && put > 0) {
                    char text[201];
                    size_t length = (size_t)put < sizeof(text) - 1 ? (size_t)put : sizeof(text) - 1;
                    memcpy(text, (const void *)(uintptr_t)cpu->x[1], length);
                    text[length] = 0;
                    kg_proc_report("out[%d fd=%d]: %s\n",
                                   g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1, fd, text);
                }
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd] && g_fdPipeWrite[fd]) {
                    if (put > 0) g_pipes[g_fdPipe[fd] - 1].bytesWritten += put;
                    kg_proc_wake_pipe(g_fdPipe[fd] - 1);
                } else if (put > 0 && kg_inprocess_mode()) {
                    // A socket or inherited descriptor: wake select waiters
                    // so they can re-check (the scheduler is single-threaded).
                    for (int index = 0; index < KG_MAX_PROCS; index++) {
                        KGProc *waiting = &g_procs[index];
                        if (waiting->used && waiting->state == KGProcBlockedSelect)
                            waiting->state = KGProcRunnable;
                    }
                }
                cpu->x[0] = (uint64_t)put;
                break;
            }
            case KGHostDupKind: {
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                errno = 0;
                int duplicated = dup(fd);
                int dupErrno = errno;
                if (duplicated < 0 && dupErrno) kg_set_guest_errno(dupErrno);
                if (duplicated >= 0 && kg_inprocess_mode()) {
                    kg_fd_mark_open(kg_proc_current(), duplicated);
                    if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                        kg_pipe_register_fd(kg_proc_current(), duplicated, g_fdPipe[fd] - 1,
                                            g_fdPipeWrite[fd]);
                }
                cpu->x[0] = (uint64_t)(int64_t)duplicated;
                break;
            }
            case KGHostDup2Kind: {
                int oldFd = (int)cpu->x[0];
                int newFd = (int)cpu->x[1];
                if (oldFd == newFd) {
                    cpu->x[0] = (uint64_t)(int64_t)newFd;
                    break;
                }
                KGProc *proc = kg_proc_current();
                int hostOld = kg_fd_resolve(proc, oldFd);
                errno = 0;
                int duplicated = dup(hostOld);
                int dupErrno = errno;
                if (getenv("KAGURA_FD_DEBUG") && oldFd < 0) {
                    const uint64_t *stackWords = (const uint64_t *)(uintptr_t)cpu->sp;
                    char stackDump[1400];
                    int stackUsed = 0;
                    for (int index = 0; index < 128; index++)
                        stackUsed += snprintf(stackDump + stackUsed,
                                              sizeof(stackDump) - (size_t)stackUsed,
                                              "%s%llx", index ? " " : "",
                                              (unsigned long long)stackWords[index]);
                    kg_proc_report("dup2stack[%d] sp=%llx %s\n", proc ? proc->pid : -1,
                                   (unsigned long long)cpu->sp, stackDump);
                }
                if (getenv("KAGURA_FD_DEBUG"))
                    kg_proc_report("dup2[%d] %d->%d hostOld=%d dup=%d errno=%d sp=%llx x19=%llx x20=%llx x21=%llx x22=%llx x23=%llx x24=%llx x25=%llx\n",
                                   proc ? proc->pid : -1, oldFd, newFd, hostOld, duplicated,
                                   dupErrno, (unsigned long long)cpu->sp,
                                   (unsigned long long)cpu->x[19], (unsigned long long)cpu->x[20],
                                   (unsigned long long)cpu->x[21], (unsigned long long)cpu->x[22],
                                   (unsigned long long)cpu->x[23], (unsigned long long)cpu->x[24],
                                   (unsigned long long)cpu->x[25]);
                if (duplicated < 0) {
                    if (dupErrno) kg_set_guest_errno(dupErrno);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                if (kg_inprocess_mode() && proc && newFd >= 0 && newFd < KG_MAX_TRACKED_FDS) {
                    if (getenv("KAGURA_FORK_TRACE"))
                        kg_proc_report("dup2-in[%d] %d->%d dup=%d oldMap=%d oldStdio=%d\n",
                                       proc->pid, oldFd, newFd, duplicated,
                                       proc->fdMap[newFd < 3 ? newFd : 0],
                                       newFd < 3 ? proc->stdioFds[newFd] : -1);
                    int previous = proc->fdMap[newFd];
                    if (previous > 0) {
                        if (kg_fd_mark_closed(proc, previous)) {
                            if (g_fdPipe[previous]) kg_pipe_release_fd(proc, previous);
                            close(previous);
                        }
                    }
                    proc->fdMap[newFd] = duplicated;
                    kg_fd_mark_open(proc, duplicated);
                    if (hostOld >= 0 && hostOld < KG_MAX_TRACKED_FDS && g_fdPipe[hostOld])
                        kg_pipe_register_fd(proc, duplicated, g_fdPipe[hostOld] - 1,
                                            g_fdPipeWrite[hostOld]);
                    if (newFd >= 0 && newFd < 3) {
                        int previous = proc->stdioFds[newFd];
                        int copy = kg_stdio_dup(duplicated);
                        proc->stdioFds[newFd] = copy >= 0 ? copy : duplicated;
                        // Move the host descriptor now: the guest's stdio FILE
                        // wraps it, so a later switch is not enough.
                        dup2(duplicated, newFd);
                        if (previous > 2 && previous != proc->stdioFds[newFd])
                            close(previous);
                    }
                    cpu->x[0] = (uint64_t)(int64_t)newFd;
                } else {
                    close(duplicated);
                    errno = 0;
                    duplicated = dup2(oldFd, newFd);
                    if (duplicated < 0) kg_set_guest_errno(errno);
                    cpu->x[0] = (uint64_t)(int64_t)duplicated;
                }
                break;
            }
            case KGHostSeekKind: {
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd]) {
                    // Behave like a pipe: tools use ESPIPE to detect one.
                    kg_set_guest_errno(ESPIPE);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                errno = 0;
                off_t moved = lseek(fd, (off_t)cpu->x[1], (int)cpu->x[2]);
                int seekErrno = errno;
                if (moved < 0 && seekErrno) kg_set_guest_errno(seekErrno);
                cpu->x[0] = (uint64_t)moved;
                break;
            }
            case KGHostFileSeekKind: {
                FILE *file = (FILE *)(uintptr_t)cpu->x[0];
                const char *called = entry->name;
                if (!strcmp(called, "_fseeko") || !strcmp(called, "_fseeko64")) {
                    errno = 0;
                    int result = fseeko(file, (off_t)cpu->x[1], (int)cpu->x[2]);
                    int seekErrno = errno;
                    if (result != 0 && seekErrno) kg_set_guest_errno(seekErrno);
                    cpu->x[0] = (uint64_t)(int64_t)result;
                } else if (!strcmp(called, "_ftello") || !strcmp(called, "_ftello64")) {
                    errno = 0;
                    off_t position = ftello(file);
                    int seekErrno = errno;
                    if (position < 0 && seekErrno) kg_set_guest_errno(seekErrno);
                    cpu->x[0] = (uint64_t)position;
                } else if (!strcmp(called, "_fgetpos")) {
                    fpos_t *position = (fpos_t *)(uintptr_t)cpu->x[1];
                    cpu->x[0] = (uint64_t)(int64_t)(position ? fgetpos(file, position) : -1);
                } else {
                    const fpos_t *position = (const fpos_t *)(uintptr_t)cpu->x[1];
                    cpu->x[0] = (uint64_t)(int64_t)(position ? fsetpos(file, position) : -1);
                }
                break;
            }
            case KGHostFstatKind: {
                kg_proc_report("DBG enter fstat pid=%d\n", g_currentProc);
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd]) {
                    struct stat *status = (struct stat *)(uintptr_t)cpu->x[1];
                    if (status) {
                        memset(status, 0, sizeof(*status));
                        status->st_mode = S_IFIFO | 0600;
                        status->st_nlink = 1;
                        status->st_blksize = 4096;
                    }
                    cpu->x[0] = 0;
                    break;
                }
                errno = 0;
                int result = fstat(fd, (struct stat *)(uintptr_t)cpu->x[1]);
                int statErrno = errno;
                {
                    const char *traceProg = getenv("KAGURA_TRACE_PROG");
                    struct stat *st = (struct stat *)(uintptr_t)cpu->x[1];
                    kg_proc_report("DBG fstat prog=%s trace=%s pid=%d\n",
                                   g_guest_progname ? g_guest_progname : "?",
                                   traceProg ? traceProg : "?", g_currentProc);
                    if (traceProg && ((g_guest_progname && !strcmp(traceProg, g_guest_progname)) ||
                                      (g_currentProc >= 0 && atoi(traceProg) == g_procs[g_currentProc].pid))) {
                        kg_proc_report("fstat[%d] fd=%d -> %d mode=%o pipe=%d\n",
                                       g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                       fd, result, result == 0 && st ? (unsigned)st->st_mode : 0,
                                       (fd >= 0 && fd < KG_MAX_TRACKED_FDS) ? g_fdPipe[fd] : 0);
                    }
                }
                if (result != 0 && statErrno) kg_set_guest_errno(statErrno);
                cpu->x[0] = (uint64_t)(int64_t)result;
                break;
            }
            case KGHostIsattyKind:
                cpu->x[0] = (uint64_t)isatty(kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]));
                break;
            case KGHostFcntlKind: {
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                int command = (int)cpu->x[1];
                // fcntl is variadic, so Apple's arm64 ABI passes its third
                // argument on the stack, not in x2.
                uint64_t variadic = cpu->sp ? *(const uint64_t *)(uintptr_t)cpu->sp : 0;
                errno = 0;
                int result = fcntl(fd, command, (void *)(uintptr_t)variadic);
                int fcntlErrno = errno;
                if (result < 0 && fcntlErrno) kg_set_guest_errno(fcntlErrno);
                if (result >= 0 && kg_inprocess_mode() &&
                    (command == F_DUPFD || command == F_DUPFD_CLOEXEC)) {
                    kg_fd_mark_open(kg_proc_current(), result);
                    if (fd >= 0 && fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd])
                        kg_pipe_register_fd(kg_proc_current(), result, g_fdPipe[fd] - 1,
                                            g_fdPipeWrite[fd]);
                }
                if (trace)
                    fprintf(stderr, "  fcntl fd=%d cmd=%d arg=%llx -> %d errno=%d\n", fd, command,
                            (unsigned long long)variadic, result, fcntlErrno);
                cpu->x[0] = (uint64_t)(int64_t)result;
                break;
            }
            case KGHostVfprintfKind: {
                // Diagnostic: show what the guest prints even when its stream
                // no longer reaches the host terminal.
                if (getenv("KAGURA_STDIO_TRACE")) {
                    FILE *stream = (FILE *)(uintptr_t)kg_file_host(cpu->x[0]);
                    const char *format = (const char *)(uintptr_t)cpu->x[1];
                    if (stream && format && (stream == stdout || stream == stderr)) {
                        char text[512];
                        va_list copy;
                        va_list source = (va_list)(uintptr_t)cpu->x[2];
                        va_copy(copy, source);
                        int length = vsnprintf(text, sizeof(text), format, copy);
                        va_end(copy);
                        (void)length;
                        kg_proc_report("stdio[%d]: %s",
                                       g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                       text);
                    }
                }
                g_kg_call_fn = entry->address;
                g_kg_call_x8 = cpu->x[8];
                g_kg_call_sp = cpu->sp;
                cpu->x[0] = kg_host_call_stacked(cpu->x[0], cpu->x[1], cpu->x[2],
                                                 cpu->x[3], cpu->x[4], cpu->x[5],
                                                 cpu->x[6], cpu->x[7]);
                break;
            }
            case KGHostNopKind:
                break;
            case KGHostMmapKind: {
                // A host mmap returns host memory the guest cannot address.
                // Back file maps with a guest-heap copy and anonymous maps
                // with zeroed guest memory.
                size_t length = (size_t)cpu->x[1];
                int protection = (int)cpu->x[2];
                int flags = (int)cpu->x[3];
                int fd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[4]);
                off_t offset = (off_t)cpu->x[5];
                (void)protection;
                if (length == 0) {
                    kg_set_guest_errno(EINVAL);
                    cpu->x[0] = (uint64_t)(intptr_t)-1;
                    break;
                }
                uint8_t *buffer = kg_guest_heap_alloc(length);
                if (!buffer) {
                    kg_set_guest_errno(ENOMEM);
                    cpu->x[0] = (uint64_t)(intptr_t)-1;
                    break;
                }
                memset(buffer, 0, length);
                if (fd >= 0 && !(flags & MAP_ANON)) {
                    size_t done = 0;
                    while (done < length) {
                        errno = 0;
                        ssize_t got = pread(fd, buffer + done, length - done, offset + (off_t)done);
                        if (got < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        if (got == 0) break;
                        done += (size_t)got;
                    }
                }
                cpu->x[0] = (uint64_t)(uintptr_t)buffer;
                break;
            }
            case KGHostMunmapKind:
                cpu->x[0] = 0;
                break;
            case KGHostGetlineKind: {
                // getline() allocates with the host malloc, which the guest
                // cannot read; copy the line into a guest buffer instead.
                int delimited = !strcmp(entry->name, "_getdelim");
                uint64_t linePointerArg = cpu->x[0];
                uint64_t sizeArg = cpu->x[1];
                int delimiter = delimited ? (int)cpu->x[2] : '\n';
                FILE *stream = (FILE *)(uintptr_t)kg_file_host(cpu->x[delimited ? 3 : 2]);
                if (!stream || !linePointerArg || !sizeArg) {
                    kg_set_guest_errno(EINVAL);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                // Do not let libc block the host thread on a pipe another
                // emulated process has to fill: read non-blocking and yield.
                int hostFd = fileno(stream);
                int streamFlags = hostFd >= 0 ? fcntl(hostFd, F_GETFL, 0) : -1;
                if (streamFlags >= 0 && hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS &&
                    g_fdPipe[hostFd] && !g_fdPipeWrite[hostFd])
                    fcntl(hostFd, F_SETFL, streamFlags | O_NONBLOCK);
                char *hostLine = NULL;
                size_t hostSize = 0;
                errno = 0;
                ssize_t got = delimited ? getdelim(&hostLine, &hostSize, delimiter, stream)
                                        : getline(&hostLine, &hostSize, stream);
                int lineErrno = errno;
                if (streamFlags >= 0 && hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS &&
                    g_fdPipe[hostFd] && !g_fdPipeWrite[hostFd])
                    fcntl(hostFd, F_SETFL, streamFlags);
                if (got < 0 && (lineErrno == EAGAIN || lineErrno == EWOULDBLOCK)) {
                    int pipeSlot = (hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS)
                                       ? g_fdPipe[hostFd] : 0;
                    KGProc *reader = kg_proc_current();
                    if (pipeSlot && reader && g_pipes[pipeSlot - 1].writers > 0) {
                        free(hostLine);
                        reader->blockedPipe = pipeSlot - 1;
                        reader->state = KGProcBlockedRead;
                        g_procYield = 1;
                        hv_user_svc_redirect = 1;
                        cpu->halted = 1;
                        break;
                    }
                    kg_set_guest_errno(lineErrno);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    free(hostLine);
                    break;
                }
                if (got < 0 && getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv"))
                    kg_proc_report("getline-eof pid=%d fd=%d errno=%d pos=%lld size=%lld\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   hostFd, lineErrno,
                                   hostFd >= 0 ? (long long)lseek(hostFd, 0, SEEK_CUR) : -1,
                                   hostFd >= 0 ? (long long)lseek(hostFd, 0, SEEK_END) : -1);
                if (got >= 0 && getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv")) {
                    char dump[200];
                    int used = 0;
                    for (ssize_t at = 0; at < got && at < 70 && used < (int)sizeof(dump) - 6; at++) {
                        unsigned char ch = (unsigned char)hostLine[at];
                        if (ch == '\n') { dump[used++] = '\\'; dump[used++] = 'n'; }
                        else if (ch < 0x20 || ch >= 0x7f)
                            used += snprintf(dump + used, sizeof(dump) - used, "\\x%02x", ch);
                        else dump[used++] = (char)ch;
                    }
                    dump[used] = 0;
                    kg_proc_report("getline-data pid=%d len=%lld \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (long long)got, dump);
                }
                if (got >= 0) {
                    char **guestLine = (char **)(uintptr_t)linePointerArg;
                    size_t *guestSize = (size_t *)(uintptr_t)sizeArg;
                    char *buffer = *guestLine;
                    if (!buffer || *guestSize < (size_t)got + 1) {
                        buffer = kg_guest_heap_alloc((size_t)got + 1);
                        if (buffer) { *guestLine = buffer; *guestSize = (size_t)got + 1; }
                    }
                    if (!buffer) {
                        free(hostLine);
                        kg_set_guest_errno(ENOMEM);
                        cpu->x[0] = (uint64_t)(int64_t)-1;
                        break;
                    }
                    if (got > 0) memcpy(buffer, hostLine, (size_t)got);
                    buffer[got] = 0;
                } else if (lineErrno) {
                    kg_set_guest_errno(lineErrno);
                }
                free(hostLine);
                cpu->x[0] = (uint64_t)(int64_t)got;
                break;
            }
            case KGHostGetaddrinfoKind: {
                // The resolver returns host memory: build the whole chain in
                // the guest heap so the method can walk it.
                const char *node = (const char *)(uintptr_t)cpu->x[0];
                const char *service = (const char *)(uintptr_t)cpu->x[1];
                const struct addrinfo *hints = (const struct addrinfo *)(uintptr_t)cpu->x[2];
                struct addrinfo **resultOut = (struct addrinfo **)(uintptr_t)cpu->x[3];
                struct addrinfo hostHints;
                memset(&hostHints, 0, sizeof(hostHints));
                if (hints) {
                    hostHints.ai_flags = hints->ai_flags;
                    hostHints.ai_family = hints->ai_family;
                    hostHints.ai_socktype = hints->ai_socktype;
                    hostHints.ai_protocol = hints->ai_protocol;
                }
                struct addrinfo *result = NULL;
                int code = getaddrinfo(node, service, hints ? &hostHints : NULL, &result);
                struct addrinfo *head = NULL, *tail = NULL;
                for (struct addrinfo *entry = result; entry; entry = entry->ai_next) {
                    struct addrinfo *copy = kg_guest_heap_alloc(sizeof(*copy));
                    if (!copy) break;
                    memset(copy, 0, sizeof(*copy));
                    copy->ai_flags = entry->ai_flags;
                    copy->ai_family = entry->ai_family;
                    copy->ai_socktype = entry->ai_socktype;
                    copy->ai_protocol = entry->ai_protocol;
                    copy->ai_addrlen = entry->ai_addrlen;
                    if (entry->ai_addr && entry->ai_addrlen) {
                        void *address = kg_guest_heap_alloc(entry->ai_addrlen);
                        if (address) { memcpy(address, entry->ai_addr, entry->ai_addrlen); copy->ai_addr = address; }
                    }
                    if (entry->ai_canonname)
                        copy->ai_canonname = kg_guest_strdup(entry->ai_canonname);
                    if (tail) tail->ai_next = copy; else head = copy;
                    tail = copy;
                }
                if (result) freeaddrinfo(result);
                if (resultOut) *resultOut = head;
                cpu->x[0] = (uint64_t)(int64_t)code;
                break;
            }
            case KGHostFreeaddrinfoKind:
                cpu->x[0] = 0;
                break;
            case KGHostKillKind: {
                // apt signals its method process on shutdown; the pid is one of
                // ours, never a host pid. Delivering a host signal would hit an
                // unrelated process.
                int pid = (int)cpu->x[0];
                int signal = (int)cpu->x[1];
                int index = kg_proc_pid_index(pid);
                if (index > 0) {
                    KGProc *target = &g_procs[index];
                    if (target->state != KGProcZombie) {
                        target->exitStatus = ((128 + (signal & 0x7f)) & 0xff) << 8;
                        target->state = KGProcZombie;
                        kg_proc_drop_fds(target);
                        kg_proc_close_stdio(target);
                        kg_proc_wake_select(0);
                        kg_proc_wake_waiters(target);
                        kg_proc_report("proc: %d killed by signal %d\n", pid, signal);
                    }
                    cpu->x[0] = 0;
                } else if (pid == (int)getpid()) {
                    cpu->x[0] = 0;
                } else {
                    kg_set_guest_errno(ESRCH);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                }
                break;
            }
            case KGHostSelectKind: {
                int nfds = (int)cpu->x[0];
                fd_set *readSet = (fd_set *)(uintptr_t)cpu->x[1];
                fd_set *writeSet = (fd_set *)(uintptr_t)cpu->x[2];
                fd_set *exceptSet = (fd_set *)(uintptr_t)cpu->x[3];
                struct timeval *timeout = (struct timeval *)(uintptr_t)cpu->x[4];
                struct timeval pselectTimeout;
                if (!strcmp(entry->name, "_pselect")) {
                    // pselect takes a timespec (and a signal mask, ignored
                    // here); convert so the cooperative path is shared.
                    const struct timespec *ts =
                        (const struct timespec *)(uintptr_t)cpu->x[4];
                    if (ts) {
                        pselectTimeout.tv_sec = ts->tv_sec;
                        pselectTimeout.tv_usec = ts->tv_nsec / 1000;
                        timeout = &pselectTimeout;
                    } else {
                        timeout = NULL;
                    }
                }
                KGProc *proc = kg_proc_current();
                // Always drive select cooperatively: a blocking host select
                // would stop the emulated method processes that must produce
                // the data. apt uses socketpairs as well as pipes here.
                int virtual = 0;
                for (int fd = 0; fd < nfds; fd++)
                    if (fd < KG_MAX_TRACKED_FDS && g_fdPipe[fd]) { virtual = 1; break; }
                fd_set readyRead, readyWrite;
                FD_ZERO(&readyRead);
                FD_ZERO(&readyWrite);
                int ready = 0;
                for (int fd = 0; fd < nfds && fd < FD_SETSIZE; fd++) {
                    int hostFd = kg_fd_resolve(proc, fd);
                    int index = (hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS)
                                    ? g_fdPipe[hostFd] : 0;
                    int reading = readSet && FD_ISSET(fd, readSet);
                    int writing = writeSet && FD_ISSET(fd, writeSet);
                    if (!reading && !writing) continue;
                    if (index) {
                        if (writing) {
                            FD_SET(fd, &readyWrite);
                            ready++;
                        } else if (reading && kg_pipe_read_ready(hostFd)) {
                            FD_SET(fd, &readyRead);
                            ready++;
                        }
                        continue;
                    }
                    if (writing) {
                        // A socket waiting for connect completion becomes
                        // writable only when the connection is established:
                        // ask the host instead of assuming it always is.
                        fd_set one;
                        FD_ZERO(&one);
                        FD_SET(hostFd, &one);
                        struct timeval zero = {0, 0};
                        if (select(hostFd + 1, NULL, &one, NULL, &zero) > 0) {
                            FD_SET(fd, &readyWrite);
                            ready++;
                        }
                        continue;
                    }
                    fd_set one;
                    FD_ZERO(&one);
                    FD_SET(hostFd, &one);
                    struct timeval zero = {0, 0};
                    if (select(hostFd + 1, &one, NULL, NULL, &zero) > 0) {
                        FD_SET(fd, &readyRead);
                        ready++;
                    }
                }
                if (getenv("KG_TRACE")) {
                    fprintf(stderr, "select pid=%d lr=%llx nfds=%d virtual=%d ready=%d timeout=%ld.%06ld",
                            kg_proc_current() ? kg_proc_current()->pid : -1,
                            (unsigned long long)cpu->x[30],
                            nfds, virtual, ready,
                            timeout ? (long)timeout->tv_sec : -1,
                            timeout ? (long)timeout->tv_usec : 0);
                    for (int fd = 0; fd < nfds && fd < FD_SETSIZE; fd++)
                        if ((readSet && FD_ISSET(fd, readSet)) ||
                            (writeSet && FD_ISSET(fd, writeSet))) {
                            int hostFd = kg_fd_resolve(kg_proc_current(), fd);
                            int slot = (hostFd >= 0 && hostFd < KG_MAX_TRACKED_FDS)
                                           ? g_fdPipe[hostFd] : 0;
                            fprintf(stderr, " fd%d%s%s(host=%d pipe=%d readers=%d writers=%d rfd=%d wfd=%d wr=%d)",
                                    fd,
                                    readSet && FD_ISSET(fd, readSet) ? "r" : "",
                                    writeSet && FD_ISSET(fd, writeSet) ? "w" : "",
                                    hostFd, slot,
                                    slot ? g_pipes[slot - 1].readers : -1,
                                    slot ? g_pipes[slot - 1].writers : -1,
                                    slot ? g_pipes[slot - 1].readFd : -1,
                                    slot ? g_pipes[slot - 1].writeFd : -1,
                                    slot ? g_fdRefs[g_pipes[slot - 1].writeFd] : -1);
                        }
                    fprintf(stderr, "\n");
                }
                if (ready == 0) {
                    int immediate = proc && proc->selectTimedOut;
                    if (getenv("KAGURA_STDIN_TRACE") && proc && readSet && nfds >= 1)
                        kg_proc_report("select-zero pid=%d immediate=%d timeout=%s nfds=%d\n",
                                       proc->pid, immediate, timeout ? "yes" : "no", nfds);
                    if (proc) proc->selectTimedOut = 0;
                    int wait = timeout == NULL ||
                               timeout->tv_sec > 0 || timeout->tv_usec > 0;
                    if (!immediate && wait && proc) {
                        if (getenv("KG_TRACE"))
                            fprintf(stderr, "select pid=%d BLOCK timeout=%ld.%06ld\n",
                                    proc->pid,
                                    timeout ? (long)timeout->tv_sec : -1,
                                    timeout ? (long)timeout->tv_usec : 0);
                        proc->state = KGProcBlockedSelect;
                        proc->selectNfds = nfds;
                        if (readSet) { proc->selectRead = *readSet; proc->selectHasRead = 1; }
                        else proc->selectHasRead = 0;
                        if (writeSet) { proc->selectWrite = *writeSet; proc->selectHasWrite = 1; }
                        else proc->selectHasWrite = 0;
                        if (exceptSet) { proc->selectExcept = *exceptSet; proc->selectHasExcept = 1; }
                        else proc->selectHasExcept = 0;
                        if (timeout)
                            proc->selectDeadline = kg_monotonic_ns() +
                                (uint64_t)timeout->tv_sec * 1000000000ull +
                                (uint64_t)timeout->tv_usec * 1000ull;
                        else
                            proc->selectDeadline = 0;
                        g_procYield = 1;
                        hv_user_svc_redirect = 1;
                        cpu->halted = 1;
                        break;
                    }
                    if (readSet) FD_ZERO(readSet);
                    if (writeSet) FD_ZERO(writeSet);
                    if (exceptSet) FD_ZERO(exceptSet);
                    cpu->x[0] = 0;
                    break;
                }
                if (readSet) *readSet = readyRead;
                if (writeSet) *writeSet = readyWrite;
                if (exceptSet) FD_ZERO(exceptSet);
                cpu->x[0] = (uint64_t)ready;
                break;
            }
            case KGHostPopenKind: {
                char popenError[256] = {0};
                cpu->x[0] = kg_popen((const char *)(uintptr_t)cpu->x[0],
                                     (const char *)(uintptr_t)cpu->x[1],
                                     kg_proc_current(), popenError, sizeof(popenError));
                break;
            }
            case KGHostPcloseKind: {
                FILE *file = (FILE *)(uintptr_t)kg_file_host(cpu->x[0]);
                cpu->x[0] = file ? (uint64_t)(int64_t)fclose(file) : (uint64_t)(int64_t)-1;
                break;
            }
            case KGHostLconvKind: {
                // struct lconv (and its strings) lives in host memory; the
                // guest cannot read it, so copy it into the guest heap.
                struct lconv *host = !strcmp(entry->name, "_localeconv_l")
                                         ? localeconv_l((locale_t)(uintptr_t)cpu->x[0])
                                         : localeconv();
                if (!host) {
                    cpu->x[0] = 0;
                    break;
                }
                struct lconv *guest = kg_guest_heap_alloc(sizeof(*guest));
                if (!guest) {
                    cpu->x[0] = 0;
                    break;
                }
                *guest = *host;
                guest->decimal_point = kg_guest_strdup(host->decimal_point);
                guest->thousands_sep = kg_guest_strdup(host->thousands_sep);
                guest->grouping = kg_guest_strdup(host->grouping);
                guest->int_curr_symbol = kg_guest_strdup(host->int_curr_symbol);
                guest->currency_symbol = kg_guest_strdup(host->currency_symbol);
                guest->mon_decimal_point = kg_guest_strdup(host->mon_decimal_point);
                guest->mon_thousands_sep = kg_guest_strdup(host->mon_thousands_sep);
                guest->mon_grouping = kg_guest_strdup(host->mon_grouping);
                guest->positive_sign = kg_guest_strdup(host->positive_sign);
                guest->negative_sign = kg_guest_strdup(host->negative_sign);
                cpu->x[0] = (uint64_t)(uintptr_t)guest;
                break;
            }
            case KGHostTlvKind: {
                // A __thread access whose descriptor has no key calls this.
                // Assign the descriptor a slot in the guest thread block and
                // return it; the caller caches the offset afterwards.
                uint64_t descriptor = cpu->x[0];
                uint64_t *fields = (uint64_t *)(uintptr_t)descriptor;
                if (fields && fields[1] == 0) {
                    uint64_t block = kg_tls_allocate();
                    if (block) {
                        fields[1] = 1;
                        fields[2] = g_tlsUsed;
                        if (g_tlsUsed + KG_TLS_SLOT_SIZE < KG_TLS_BLOCK_SIZE)
                            g_tlsUsed += KG_TLS_SLOT_SIZE;
                    }
                }
                cpu->x[0] = fields ? kg_tls_allocate() + fields[2] : 0;
                break;
            }
            case KGHostCxxNewKind:
                cpu->x[0] = (uint64_t)(uintptr_t)kg_guest_heap_alloc((size_t)cpu->x[0]);
                break;
            case KGHostCxxDeleteKind:
                kg_guest_free((void *)(uintptr_t)cpu->x[0]);
                cpu->x[0] = 0;
                break;
            case KGHostPasswdKind: {
                struct passwd *host = NULL;
                if (!strcmp(entry->name, "_getpwuid")) host = getpwuid((uid_t)cpu->x[0]);
                else if (!strcmp(entry->name, "_getpwnam"))
                    host = getpwnam((const char *)(uintptr_t)cpu->x[0]);
                else host = getpwent();
                cpu->x[0] = kg_guest_passwd(host);
                break;
            }
            case KGHostGroupKind: {
                struct group *host = NULL;
                if (!strcmp(entry->name, "_getgrgid")) host = getgrgid((gid_t)cpu->x[0]);
                else if (!strcmp(entry->name, "_getgrnam"))
                    host = getgrnam((const char *)(uintptr_t)cpu->x[0]);
                else host = getgrent();
                cpu->x[0] = kg_guest_group(host);
                break;
            }
            case KGHostWaitKind: {
                int waitAny = !strcmp(entry->name, "_wait") || !strcmp(entry->name, "_wait3");
                pid_t wanted = waitAny ? -1 : (pid_t)(int64_t)cpu->x[0];
                int *statusOut = (int *)(uintptr_t)cpu->x[waitAny ? 0 : 1];
                int options = !strcmp(entry->name, "_wait") ? 0 :
                    (int)cpu->x[waitAny ? 1 : 2];
                if (g_currentProc >= 0) {
                    int virtualStatus = 0;
                    int virtualPid = kg_proc_reap(wanted, &virtualStatus);
                    if (virtualPid >= 0) {
                        if (statusOut) *statusOut = virtualStatus;
                        if (getenv("KAGURA_PROC_TRACE"))
                            kg_proc_report("wait: %d reaped %d status=%d\n",
                                           kg_proc_current()->pid, virtualPid, virtualStatus);
                        cpu->x[0] = (uint64_t)virtualPid;
                        break;
                    }
                    int childIndex = wanted >= 0 ? kg_proc_pid_index(wanted) : -1;
                    int isVirtual = wanted >= 0 ? childIndex >= 0 &&
                        g_procs[childIndex].parentPID == kg_proc_current()->pid
                        : kg_proc_has_virtual_children();
                    if (isVirtual) {
                        if (options & 1 /* WNOHANG */) {
                            cpu->x[0] = 0;
                            break;
                        }
                        KGProc *proc = kg_proc_current();
                        proc->blockedChild = wanted;
                        proc->state = KGProcBlockedChild;
                        g_procYield = 1;
                        hv_user_svc_redirect = 1;
                        cpu->halted = 1;
                        break;
                    }
                }
                int childStatus = 0;
                int reaped = kg_take_child_status(wanted, &childStatus);
                if (reaped >= 0) {
                    if (statusOut) *statusOut = childStatus;
                    cpu->x[0] = (uint64_t)reaped;
                    break;
                }
                // Not one of ours: a real host child from KAGURA_GUEST_FORK=1.
                int hostStatus = 0;
                errno = 0;
                pid_t reapedHost = waitpid(wanted, &hostStatus, options);
                int waitErrno = errno;
                if (reapedHost > 0) {
                    if (statusOut) *statusOut = hostStatus;
                    cpu->x[0] = (uint64_t)reapedHost;
                } else if (reapedHost == 0) {
                    cpu->x[0] = 0;
                } else {
                    if (waitErrno) kg_set_guest_errno(waitErrno);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                }
                break;
            }
            case KGHostAsprintfKind: {
                g_kg_call_fn = entry->address;
                g_kg_call_x8 = cpu->x[8];
                g_kg_call_sp = cpu->sp;
                g_currentHostCall = entry->name;
                errno = 0;
                uint64_t result = kg_host_call_stacked(cpu->x[0], cpu->x[1], cpu->x[2],
                                                       cpu->x[3], cpu->x[4], cpu->x[5],
                                                       cpu->x[6], cpu->x[7]);
                g_currentHostCall = NULL;
                int callErrno = errno;
                char **output = (char **)(uintptr_t)cpu->x[0];
                if ((int64_t)result >= 0 && output && *output) {
                    char *hostText = *output;
                    char *guestText = kg_guest_strdup(hostText);
                    if (guestText) {
                        free(hostText);
                        *output = guestText;
                    }
                }
                if (callErrno && g_errno_slot) *(int *)(uintptr_t)g_errno_slot = callErrno;
                cpu->x[0] = result;
                break;
            }
            case KGHostGetcwdKind:
                if (!cpu->x[0]) {
                    // getcwd(NULL, 0) allocates; GNU tools (bash) use it.
                    const char *cwd = g_virtual_cwd;
                    char *guest = kg_guest_heap_alloc(strlen(cwd) + 1);
                    if (guest) {
                        memcpy(guest, cwd, strlen(cwd) + 1);
                        cpu->x[0] = (uint64_t)(uintptr_t)guest;
                    } else {
                        cpu->x[0] = 0;
                    }
                    break;
                }
                cpu->x[0] = kg_copy_cwd((char *)(uintptr_t)cpu->x[0], (size_t)cpu->x[1]) == 0
                                ? cpu->x[0]
                                : 0;
                break;
            case KGHostReaddirKind: {
                errno = 0;
                struct dirent *entry = readdir((DIR *)(uintptr_t)cpu->x[0]);
                int readdirErrno = errno;
                if (!entry) {
                    const char *traceProg = getenv("KAGURA_TRACE_PROG");
                    if (traceProg && g_guest_progname && !strcmp(traceProg, g_guest_progname))
                        kg_proc_report("readdir-end[%d] dir=%llx errno=%d\n",
                                       g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                       (unsigned long long)cpu->x[0], readdirErrno);
                    if (readdirErrno && g_errno_slot)
                        *(int *)(uintptr_t)g_errno_slot = readdirErrno;
                    cpu->x[0] = 0;
                    break;
                }
                uint64_t buffer = kg_directory_buffer(cpu->x[0]);
                if (!buffer) {
                    cpu->x[0] = 0;
                    break;
                }
                memcpy((void *)(uintptr_t)buffer, entry, sizeof(struct dirent));
                if (getenv("KAGURA_TRACE_ROOT") && g_currentProc == 0)
                    kg_proc_report("readdir[%d]: '%s' namlen=%d reclen=%d buffer=%llx\n",
                                   g_procs[g_currentProc].pid, entry->d_name,
                                   entry->d_namlen, entry->d_reclen,
                                   (unsigned long long)buffer);
                {
                    const char *traceProg = getenv("KAGURA_TRACE_PROG");
                    if (traceProg && g_guest_progname && !strcmp(traceProg, g_guest_progname))
                        kg_proc_report("readdir[%d] dir=%llx '%s' buffer=%llx\n",
                                       g_procs[g_currentProc].pid,
                                       (unsigned long long)cpu->x[0], entry->d_name,
                                       (unsigned long long)buffer);
                }
                cpu->x[0] = buffer;
                break;
            }
            case KGHostChownKind: {
                if (entry->pathArg >= 0 && entry->pathArg < 8) {
                    const char *guestPath = (const char *)(uintptr_t)cpu->x[entry->pathArg];
                    int uidIndex = (strcmp(entry->name, "_fchownat") == 0) ? 2 : 1;
                    int gidIndex = uidIndex + 1;
                    if (guestPath)
                        kg_owner_set(guestPath, (uint32_t)cpu->x[uidIndex],
                                     (uint32_t)cpu->x[gidIndex]);
                }
                cpu->x[0] = 0; // pretend chown succeeded
                break;
            }
            case KGHostGetenvKind: {
                const char *variable = (const char *)(uintptr_t)cpu->x[0];
                const char *value = NULL;
                if (variable && !strcmp(variable, "PATH") && g_guest_path[0])
                    value = g_guest_path;
                else if (variable && !strcmp(variable, "TMPDIR") && kg_guest_tmp_ready())
                    value = "/var/jb/tmp";
                else if (variable)
                    value = getenv(variable);
                cpu->x[0] = value ? (uint64_t)(uintptr_t)kg_guest_strdup(value) : 0;
                break;
            }
            case KGHostPutenvKind: {
                const char *value = (const char *)(uintptr_t)cpu->x[0];
                // putenv retains its argument; guest image memory can be
                // reclaimed at exec or reap while host environ remains live.
                char *copy = value ? strdup(value) : NULL;
                if (!copy) {
                    kg_set_guest_errno(value ? ENOMEM : EINVAL);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                errno = 0;
                int result = putenv(copy);
                if (result) {
                    int error = errno;
                    free(copy);
                    kg_set_guest_errno(error);
                }
                cpu->x[0] = (uint64_t)(int64_t)result;
                break;
            }
            case KGHostSetjmpKind:
                kg_setjmp(cpu);
                break;
            case KGHostLongjmpKind:
                if (trace) fprintf(stderr, "longjmp buf=%llx value=%llu\n",
                                   (unsigned long long)cpu->x[0],
                                   (unsigned long long)cpu->x[1]);
                kg_longjmp(cpu);
                break;
            case KGHostExecListKind: {
                // execl*(file, arg0, arg1, ..., NULL): variadic arguments live
                // on the guest stack (Apple ABI).
                char *arguments[KG_EXEC_MAX_ARGS];
                int count = 0;
                if (cpu->x[1]) arguments[count++] = (char *)(uintptr_t)cpu->x[1];
                uint64_t cursor = cpu->sp;
                for (int index = 0; index < KG_EXEC_MAX_ARGS; index++) {
                    uint64_t value = *(uint64_t *)(uintptr_t)cursor;
                    if (!value) break;
                    if (count < KG_EXEC_MAX_ARGS - 1) arguments[count++] = (char *)(uintptr_t)value;
                    cursor += 8;
                }
                arguments[count] = NULL;
                if (getenv("KAGURA_DEADLOCK_TRACE"))
                    kg_proc_report("exec-list pid=%d path=%s argc=%d\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   (const char *)(uintptr_t)cpu->x[0], count);
                if (!kg_request_exec((const char *)(uintptr_t)cpu->x[0], arguments)) {
                    kg_set_guest_errno(ENOENT);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                if (trace) fprintf(stderr, "exec requested -> %s\n", g_exec_path);
                cpu->halted = 1;
                break;
            }
            case KGHostExecKind:
                // x0 = path, x1 = argv, x2 = envp
                if (!kg_request_exec((const char *)(uintptr_t)cpu->x[0],
                                     (char *const *)(uintptr_t)cpu->x[1])) {
                    kg_set_guest_errno(ENOENT);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                if (trace) fprintf(stderr, "exec requested -> %s\n", g_exec_path);
                cpu->halted = 1;
                break;
            case KGHostFailKind:
                kg_set_guest_errno(ENOSYS);
                cpu->x[0] = (uint64_t)(int64_t)-1;
                break;
            case KGHostPosixSpawnKind: {
                // libiosexec implements execv/execvp with posix_spawn. Give the
                // new process a pending exec and let the scheduler load it, so
                // the caller keeps running and no guest code runs inside this
                // host call.
                uint64_t pidOut = cpu->x[0];
                const char *spawnPath = (const char *)(uintptr_t)cpu->x[1];
                char *const *spawnArgv = (char *const *)(uintptr_t)cpu->x[4];
                char resolved[KG_PATH_MAX] = {0};
                if (!spawnPath || kg_resolve_program(spawnPath, resolved, sizeof(resolved)) != 0) {
                    cpu->x[0] = 2; // ENOENT
                    break;
                }
                int childPid = kg_proc_fork(cpu);
                if (childPid < 0) {
                    cpu->x[0] = 11; // EAGAIN
                    break;
                }
                int childIndex = kg_proc_pid_index(childPid);
                KGProc *child = childIndex >= 0 ? &g_procs[childIndex] : NULL;
                if (child) {
                    child->execPending = 1;
                    snprintf(child->execPath, sizeof(child->execPath), "%s", resolved);
                    child->execArgc = 0;
                    for (int index = 0; index < KG_EXEC_MAX_ARGS; index++) {
                        const char *argument = spawnArgv ? spawnArgv[index] : NULL;
                        if (!spawnArgv && index == 0) argument = resolved;
                        if (!argument) break;
                        snprintf(child->execArgs[child->execArgc], KG_PATH_MAX, "%s", argument);
                        child->execArgc++;
                        if (!spawnArgv) break;
                    }
                    if (child->execArgc == 0) {
                        snprintf(child->execArgs[0], KG_PATH_MAX, "%s", resolved);
                        child->execArgc = 1;
                    }
                }
                if (pidOut) *(int *)(uintptr_t)pidOut = childPid;
                kg_proc_report("spawn: pid=%d child=%d path=%s\n",
                               kg_proc_current() ? kg_proc_current()->pid : -1,
                               childPid, resolved);
                cpu->x[0] = 0;
                break;
            }
            case KGHostPthreadOnceKind: {
                // libgnutls and libc++ call this with a guest init routine.
                // Running the callback through the interpreter keeps it inside
                // Henge; the host's pthread_once would call guest code natively.
                uint64_t control = cpu->x[0];
                uint64_t routine = cpu->x[1];
                uint32_t state = 0;
                if (control) memcpy(&state, (void *)(uintptr_t)control, sizeof(state));
                if (state != 0xffffffffu) {
                    if (control) {
                        uint32_t running = 0xfffffffeu;
                        memcpy((void *)(uintptr_t)control, &running, sizeof(running));
                    }
                    char onceError[256] = {0};
                    kg_call_guest(cpu, routine, 0, 0, onceError, sizeof(onceError));
                    if (control) {
                        uint32_t done = 0xffffffffu;
                        memcpy((void *)(uintptr_t)control, &done, sizeof(done));
                    }
                }
                cpu->x[0] = 0;
                break;
            }
            case KGHostQsortKind: {
                // Sort here and call the comparator through the interpreter.
                // The guest-side blob used to spin on device inside Henge's
                // translated code; a nested run works there (scandir uses it).
                char sortError[256] = {0};
                if (trace)
                    fprintf(stderr, "  qsort count=%llu size=%llu cmp=%llx\n",
                            (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[2],
                            (unsigned long long)cpu->x[3]);
                kg_qsort(cpu, cpu->x[0], (size_t)cpu->x[1], (size_t)cpu->x[2], cpu->x[3],
                         sortError, sizeof(sortError));
                cpu->x[0] = 0;
                break;
            }
            case KGHostTmResultKind: {
                struct tm *hostTm = (struct tm *)(uintptr_t)entry->address;
                struct tm *converted = NULL;
                if (!strcmp(entry->name, "_gmtime"))
                    converted = gmtime((const time_t *)(uintptr_t)cpu->x[0]);
                else
                    converted = localtime((const time_t *)(uintptr_t)cpu->x[0]);
                (void)hostTm;
                if (converted) {
                    // struct tm is libc-private in layout terms but every
                    // Darwin arm64 build uses the same 56-byte POSIX shape.
                    void *guest = kg_guest_heap_alloc(sizeof(struct tm));
                    if (guest) {
                        memcpy(guest, converted, sizeof(struct tm));
                        cpu->x[0] = (uint64_t)(uintptr_t)guest;
                    } else {
                        cpu->x[0] = 0;
                    }
                } else {
                    cpu->x[0] = 0;
                }
                break;
            }
            case KGHostTreeKind: {
                char treeError[256] = {0};
                if (!strcmp(entry->name, "_twalk")) {
                    kg_tree_walk(cpu, (KGTreeNode *)(uintptr_t)cpu->x[0], cpu->x[1], 0,
                                 treeError, sizeof(treeError));
                    cpu->x[0] = 0;
                } else if (!strcmp(entry->name, "_tdelete")) {
                    uint64_t treeKey = cpu->x[0];
                    cpu->x[0] = kg_tree_delete(cpu, treeKey, cpu->x[1], cpu->x[2],
                                               treeError, sizeof(treeError));
                } else {
                    uint64_t treeKey = cpu->x[0];
                    cpu->x[0] = kg_tree_search(cpu, treeKey, cpu->x[1], cpu->x[2],
                                               !strcmp(entry->name, "_tsearch"),
                                               treeError, sizeof(treeError));
                }
                if (treeError[0])
                    kg_proc_report("tree %s failed: %s\n", entry->name, treeError);
                break;
            }
            case KGHostBsearchKind: {
                // Same callback problem as qsort: the comparator is guest code.
                char searchError[256] = {0};
                uint64_t base = cpu->x[1];
                size_t count = (size_t)cpu->x[2], itemSize = (size_t)cpu->x[3];
                uint64_t comparator = cpu->x[4];
                uint64_t found = 0;
                if (base && comparator && itemSize) {
                    size_t low = 0, high = count;
                    while (low < high) {
                        size_t middle = low + (high - low) / 2;
                        uint8_t *element = (uint8_t *)(uintptr_t)(base + middle * itemSize);
                        int order = kg_qsort_compare(cpu, comparator,
                                                     (const void *)(uintptr_t)cpu->x[0],
                                                     element, searchError, sizeof(searchError));
                        if (order == 0) { found = (uint64_t)(uintptr_t)element; break; }
                        if (order < 0) high = middle; else low = middle + 1;
                    }
                }
                if (trace)
                    fprintf(stderr, "  bsearch count=%zu size=%zu cmp=%llx -> %llx\n",
                            count, itemSize, (unsigned long long)comparator,
                            (unsigned long long)found);
                cpu->x[0] = found;
                break;
            }
            case KGHostScandirKind: {
                char scanError[256] = {0};
                int scanned = kg_scandir(cpu, (const char *)(uintptr_t)cpu->x[0], cpu->x[1],
                                         cpu->x[2], cpu->x[3], scanError, sizeof(scanError));
                if (trace)
                    fprintf(stderr, "  scandir path=%s -> %d %s\n",
                            (const char *)(uintptr_t)cpu->x[0], scanned, scanError);
                cpu->x[0] = (uint64_t)(int64_t)scanned;
                break;
            }
            case KGHostStrdupKind: {
                const char *source = (const char *)(uintptr_t)cpu->x[0];
                void *fresh = NULL;
                if (source) {
                    size_t length = strlen(source);
                    if (entry->name[1] == 's' && !strcmp(entry->name + 1, "strndup")) {
                        size_t limit = (size_t)cpu->x[1];
                        if (length > limit) length = limit;
                    }
                    fresh = kg_guest_heap_alloc(length + 1);
                    if (fresh) { memcpy(fresh, source, length); ((char *)fresh)[length] = 0; }
                }
                cpu->x[0] = (uint64_t)(uintptr_t)fresh;
                break;
            }
            default: {
                // For stat, remember the guest path so ownership can be overlaid
                // on the host result.
                const char *ownershipPath = NULL;
                if (entry->kind == KGHostStatKind && entry->pathArg >= 0)
                    ownershipPath = (const char *)(uintptr_t)cpu->x[entry->pathArg];
                // Translate guest FILE proxies to host FILE pointers, and mirror
                // the structure around the call so flag checks stay in sync.
                int badStream = 0;
                uint64_t badStreamRaw = 0;
                FILE *closingStream = NULL;
                if (entry->kind == KGHostFileKind ||
                    entry->kind == KGHostFileResultKind) {
                    if (entry->fileArg >= 0 && entry->fileArg < 8) {
                        uint64_t rawStream = cpu->x[entry->fileArg];
                        void *hostStream = kg_file_host(rawStream);
                        if (!hostStream) { badStream = 1; badStreamRaw = rawStream; }
                        if (!strcmp(entry->name, "_fclose") && hostStream)
                            closingStream = (FILE *)hostStream;
                        cpu->x[entry->fileArg] = (uint64_t)(uintptr_t)hostStream;
                    }
                    // The host FILE is authoritative. Copying guest words back
                    // risks overwriting libc's own pointers after a guest
                    // buffer was reused, which crashes inside stdio.
                }
                if (badStream) {
                    if (getenv("KAGURA_BAD_STREAM"))
                        kg_proc_report("bad-stream %s pid=%d raw=%llx prog=%s\n",
                                       entry->name,
                                       kg_proc_current() ? kg_proc_current()->pid : -1,
                                       (unsigned long long)badStreamRaw,
                                       g_guest_progname ? g_guest_progname : "?");
                    if (!strcmp(entry->name, "_fflush")) {
                        // Only the known streams: fflush(NULL) walks libc's
                        // global list, which emulated processes share and may
                        // contain FILEs another process already closed.
                        fflush(stdout);
                        fflush(stderr);
                        fflush(stdin);
                        cpu->x[0] = 0;
                    } else {
                        kg_set_guest_errno(EBADF);
                        cpu->x[0] = (uint64_t)(int64_t)-1;
                    }
                    break;
                }
                if (kg_inprocess_mode() && !strcmp(entry->name, "_fclose") &&
                    entry->fileArg >= 0 && entry->fileArg < 8) {
                    FILE *hostFile = (FILE *)(uintptr_t)cpu->x[entry->fileArg];
                    if (hostFile == stdin || hostFile == stdout || hostFile == stderr) {
                        // A forked child shares the host FILE; a real fclose
                        // would take the descriptor from the parent too.
                        fflush(hostFile);
                        cpu->x[0] = 0;
                        break;
                    }
                }
                if (g_in_sequential_child && !strcmp(entry->name, "_fclose") &&
                    entry->fileArg >= 0) {
                    FILE *hostFile = (FILE *)(uintptr_t)cpu->x[entry->fileArg];
                    if (hostFile == stdout || hostFile == stderr || hostFile == stdin) {
                        // The child exits with these; closing them would break
                        // the parent, which shares libc's stream list.
                        cpu->x[0] = 0;
                        break;
                    }
                }
                if (entry->kind == KGHostGetoptKind) kg_getopt_sync(1);
                // Rewrite /var/jb paths into the container tree. The buffers
                // only need to live until the host call returns.
                static char pathBuffers[KG_MAX_PATH_ARG][KG_PATH_MAX];
                const KGPathArgs *pathArgs = kg_path_args_for(entry->name);
                // mkstemp() rewrites the XXXXXX in its template in place; the
                // guest must see the generated name, not the host path.
                int isMkstemp = !strcmp(entry->name, "_mkstemp") ||
                                !strcmp(entry->name, "_mkstemps") ||
                                !strcmp(entry->name, "_mkostemp") ||
                                !strcmp(entry->name, "_mkostemps") ||
                                !strcmp(entry->name, "_mkdtemp");
                uint64_t mkstempGuestBuffer = 0;
                const char *mkstempHostPath = NULL;
                int pathError = 0;
                if (pathArgs) {
                    for (int slot = 0; slot < KG_MAX_PATH_ARG; slot++) {
                        int argument = pathArgs->arg[slot];
                        if (argument < 0 || argument >= 8) continue;
                        const char *guestPath = (const char *)(uintptr_t)cpu->x[argument];
                        if (getenv("KG_TRACE") && guestPath)
                            fprintf(stderr, "arg %s[%d]=%.200s\n", entry->name, argument,
                                    guestPath);
                        if (!g_pathBuffers[slot])
                            g_pathBuffers[slot] = kg_guest_heap_alloc(KG_PATH_MAX);
                        char *translated = g_pathBuffers[slot] ? g_pathBuffers[slot]
                                                                  : pathBuffers[slot];
                        if (!strcmp(entry->name, "_openat") && argument == 1 && guestPath &&
                            guestPath[0] != '/' && (int)cpu->x[0] != AT_FDCWD && g_guest_root[0]) {
                            char dirPath[KG_PATH_MAX];
                            int dirfd = kg_fd_resolve(kg_proc_current(), (int)cpu->x[0]);
                            if (fcntl(dirfd, F_GETPATH, dirPath) < 0) {
                                pathError = errno;
                                break;
                            }
                            char canonicalRoot[KG_PATH_MAX];
                            if (!realpath(g_guest_root, canonicalRoot)) { pathError = errno; break; }
                            size_t rootLength = strlen(canonicalRoot);
                            if (strncmp(dirPath, canonicalRoot, rootLength) ||
                                (dirPath[rootLength] != '/' && dirPath[rootLength] != 0)) {
                                pathError = EACCES;
                                break;
                            }
                            int n = snprintf(translated, KG_PATH_MAX, "%s%s/%s", g_guest_root,
                                             dirPath + rootLength, guestPath);
                            if (n < 0 || n >= KG_PATH_MAX) { pathError = ENAMETOOLONG; break; }
                            cpu->x[argument] = (uint64_t)(uintptr_t)translated;
                            continue;
                        }
                        if (!strcmp(entry->name, "_symlink") && argument == 0 &&
                            guestPath && guestPath[0] != '/')
                            continue;
                        if (guestPath &&
                            kg_translate_guest_path(guestPath, translated,
                                                    KG_PATH_MAX)) {
                            if (getenv("KG_TRACE"))
                                fprintf(stderr, "path %s -> %s\n", guestPath, translated);
                            if (isMkstemp && !mkstempGuestBuffer) {
                                mkstempGuestBuffer = cpu->x[argument];
                                mkstempHostPath = translated;
                            }
                            if (getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                                !strcmp(g_guest_progname, "gpgv") && guestPath && !guestPath[0]) {
                                if (g_procMachine) g_procMachine->watch_va = 0;
                                KGProc *emptyProc = kg_proc_current();
                                uint64_t object = cpu->x[23];
                                uint64_t dataPointer = 0;
                                int objectMapped = kg_guest_mapped(object, 24);
                                if (objectMapped) dataPointer = ((const uint64_t *)(uintptr_t)object)[0];
                                int dataMapped = dataPointer && kg_guest_mapped(dataPointer, 96);
                                if (objectMapped && dataMapped) {
                                    const char *needle = "Release";
                                    size_t limit = emptyProc ? emptyProc->saved.heapUsed : 0;
                                    int found = 0;
                                    for (size_t at = 0; at + 7 < limit && found < 2; at++) {
                                        if (!memcmp(g_guest_heap + at, needle, 7)) {
                                            kg_proc_report("gpgv-heap pid=%d \"Release\" at=%zu\n",
                                                           emptyProc ? emptyProc->pid : -1, at);
                                            found++;
                                        }
                                    }
                                    const unsigned char *tail = (const unsigned char *)(uintptr_t)dataPointer;
                                    char tailText[100];
                                    int tailUsed = 0;
                                    for (int at = 0; at < 40 && tailUsed < (int)sizeof(tailText) - 4; at++) {
                                        unsigned char ch = tail[at];
                                        tailText[tailUsed++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
                                    }
                                    tailText[tailUsed] = 0;
                                    kg_proc_report("gpgv-tail pid=%d \"%s\"\n",
                                                   emptyProc ? emptyProc->pid : -1, tailText);
                                    kg_proc_report("gpgv-obj pid=%d [30..] %llx %llx %llx %llx %llx\n",
                                                   emptyProc ? emptyProc->pid : -1,
                                                   (unsigned long long)((const uint64_t *)(uintptr_t)object)[6],
                                                   (unsigned long long)((const uint64_t *)(uintptr_t)object)[7],
                                                   (unsigned long long)((const uint64_t *)(uintptr_t)object)[8],
                                                   (unsigned long long)((const uint64_t *)(uintptr_t)object)[9],
                                                   (unsigned long long)((const uint64_t *)(uintptr_t)object)[10]);
                                    if (dataPointer >= 16 && kg_guest_mapped(dataPointer - 16, 32))
                                        kg_proc_report("gpgv-block pid=%d hdr=[%llx %llx] at=[%llx %llx]\n",
                                                       emptyProc ? emptyProc->pid : -1,
                                                       (unsigned long long)((const uint64_t *)(uintptr_t)(dataPointer - 16))[0],
                                                       (unsigned long long)((const uint64_t *)(uintptr_t)(dataPointer - 16))[1],
                                                       (unsigned long long)((const uint64_t *)(uintptr_t)dataPointer)[0],
                                                       (unsigned long long)((const uint64_t *)(uintptr_t)dataPointer)[1]);
                                }
                                kg_proc_report("gpgv-empty pid=%d x23=%llx mapped=%d data=%llx mapped=%d heap=%llx off=%lld savedUsed=%zu saveUsed=%zu b17=%02x\n",
                                               emptyProc ? emptyProc->pid : -1,
                                               (unsigned long long)object, objectMapped,
                                               (unsigned long long)dataPointer, dataMapped,
                                               (unsigned long long)(uintptr_t)g_guest_heap,
                                               (long long)(dataPointer - (uint64_t)(uintptr_t)g_guest_heap),
                                               emptyProc ? emptyProc->saved.heapUsed : 0,
                                               emptyProc ? emptyProc->heapSaveUsed : 0,
                                               objectMapped ? ((const unsigned char *)(uintptr_t)object)[0x17] : 0);
                            }
                            if (getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                                !strcmp(g_guest_progname, "gpgv") &&
                                (!strcmp(entry->name, "_fopen") || !strcmp(entry->name, "_open")))
                                kg_proc_report("gpgv-open pid=%d %s \"%s\" -> \"%s\" lr=%llx\n",
                                               kg_proc_current() ? kg_proc_current()->pid : -1,
                                               entry->name, guestPath ? guestPath : "(null)",
                                               translated, (unsigned long long)cpu->x[30]);
                            if (getenv("KAGURA_CA_TRACE") && strstr(translated, "cacert"))
                                kg_proc_report("ca-trace pid=%d %s -> %s\n",
                                               kg_proc_current() ? kg_proc_current()->pid : -1,
                                               entry->name, translated);
                            cpu->x[argument] = (uint64_t)(uintptr_t)translated;
                        }
                    }
                }
                if (pathError) {
                    kg_set_guest_errno(pathError);
                    cpu->x[0] = (uint64_t)(int64_t)-1;
                    break;
                }
                // Root semantics for modes: keep the host copy writable so a
                // file the guest just made read-only can be reopened, and
                // remember the requested mode for stat().
                uint64_t modeArgIndex = 0;
                uint32_t guestMode = 0;
                int recordMode = 0;
                const char *modePath = NULL;
                int modeFd = -1;
                if (entry->kind == KGHostModeKind) {
                    int pathIndex = -1;
                    if (!strcmp(entry->name, "_chmod") || !strcmp(entry->name, "_mkdir")) {
                        modeArgIndex = 1; pathIndex = 0;
                    } else if (!strcmp(entry->name, "_fchmod")) {
                        modeArgIndex = 1; modeFd = (int)cpu->x[0];
                    } else {
                        modeArgIndex = 2; pathIndex = 1;
                    }
                    guestMode = (uint32_t)(cpu->x[modeArgIndex] & 07777);
                    cpu->x[modeArgIndex] = (uint64_t)kg_host_mode((mode_t)guestMode);
                    if (pathIndex >= 0) modePath = (const char *)(uintptr_t)cpu->x[pathIndex];
                    recordMode = 1;
                }
                // Keep signal registration in the guest. Handing a guest
                // function pointer to the host signal() makes libSystem call
                // guest code natively (apt installs a SIGTERM handler).
                if (!strcmp(entry->name, "_signal") || !strcmp(entry->name, "_sigaction")) {
                    int signum = (int)cpu->x[0];
                    KGProc *signalProc = kg_proc_current();
                    if (signum > 0 && signum < 32 && signalProc) {
                        uint64_t previous = signalProc->signalHandlers[signum];
                        if (entry->name[1] == 's' && !strcmp(entry->name + 1, "signal")) {
                            signalProc->signalHandlers[signum] = cpu->x[1];
                        } else {
                            uint64_t action = cpu->x[1];
                            uint64_t oldAction = cpu->x[2];
                            if (action) {
                                uint64_t handler = 0;
                                memcpy(&handler, (void *)(uintptr_t)action, sizeof(handler));
                                signalProc->signalHandlers[signum] = handler;
                            }
                            if (oldAction) {
                                uint64_t old[2] = {previous, 0};
                                memcpy((void *)(uintptr_t)oldAction, old, sizeof(old));
                            }
                        }
                        // signal() returns the previous handler; sigaction()
                        // returns zero on success and reports the old action
                        // through its third argument.
                        cpu->x[0] = !strcmp(entry->name, "_signal") ? previous : 0;
                    } else {
                        kg_set_guest_errno(EINVAL);
                        cpu->x[0] = (uint64_t)(int64_t)-1;
                    }
                    break;
                }
                // Copy the guest stack's outgoing-argument window onto the host
                // stack so varargs (and >8-arg calls) reach libSystem.
                g_kg_call_fn = entry->address;
                g_kg_call_x8 = cpu->x[8];
                g_kg_call_sp = cpu->sp;
                errno = 0;
                uint64_t result;
                int isOpen = !strcmp(entry->name, "_open");
                int isOpenAt = !strcmp(entry->name, "_openat");
                int isFopen = !strcmp(entry->name, "_fopen");
                const char *openPath = (const char *)(uintptr_t)cpu->x[isOpenAt ? 1 : 0];
                int openFlags = (int)cpu->x[isOpenAt ? 2 : 1];
                const char *fileMode = isFopen ? (const char *)(uintptr_t)cpu->x[1] : NULL;
                if (fileMode && (*fileMode == 'w' || *fileMode == 'a' ||
                                 (*fileMode == 'r' && strchr(fileMode, '+')))) {
                    openFlags = strchr(fileMode, '+') ? O_RDWR : O_WRONLY;
                    if (*fileMode == 'w') openFlags |= O_CREAT | O_TRUNC;
                    if (*fileMode == 'a') openFlags |= O_CREAT | O_APPEND;
                    if (strchr(fileMode, 'x')) openFlags |= O_EXCL;
                }
                size_t rootLength = strlen(g_guest_root);
                const char *renameTarget = !strcmp(entry->name, "_rename") ?
                    (const char *)(uintptr_t)cpu->x[1] : NULL;
                int targetInGuest = renameTarget && rootLength &&
                    !strncmp(renameTarget, g_guest_root, rootLength) && renameTarget[rootLength] == '/';
                int writingOpen = (isOpen || isOpenAt || (isFopen && fileMode &&
                    (*fileMode == 'w' || *fileMode == 'a' ||
                     (*fileMode == 'r' && strchr(fileMode, '+'))))) &&
                    (openFlags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND));
                int openInGuest = (isOpen || isOpenAt || isFopen) && openPath && rootLength &&
                    !strncmp(openPath, g_guest_root, rootLength) && openPath[rootLength] == '/';
                if (writingOpen && rootLength && !openInGuest &&
                    (!openPath || strcmp(openPath, "/dev/null"))) {
                    errno = EACCES;
                    result = isFopen ? 0 : (uint64_t)(int64_t)-1;
                } else if ((!strcmp(entry->name, "_unlink") || !strcmp(entry->name, "_rename") ||
                            !strcmp(entry->name, "_mkdir") || !strcmp(entry->name, "_rmdir")) &&
                    rootLength && ((openPath && !strncmp(openPath, g_guest_root, rootLength) &&
                                    openPath[rootLength] == '/') || targetInGuest)) {
                    char name[KG_PATH_MAX], targetName[KG_PATH_MAX];
                    int parent = kg_guest_parent(openPath, name, sizeof(name));
                    int target = -1;
                    if (parent >= 0 && !strcmp(entry->name, "_rename"))
                        target = kg_guest_parent((const char *)(uintptr_t)cpu->x[1], targetName,
                                                 sizeof(targetName));
                    int rc = -1;
                    if (parent >= 0) {
                        if (!strcmp(entry->name, "_unlink")) rc = unlinkat(parent, name, 0);
                        else if (!strcmp(entry->name, "_rmdir")) rc = unlinkat(parent, name, AT_REMOVEDIR);
                        else if (!strcmp(entry->name, "_mkdir")) rc = mkdirat(parent, name, (mode_t)cpu->x[1]);
                        else if (target >= 0) rc = renameat(parent, name, target, targetName);
                    }
                    int saved = errno;
                    if (target >= 0) close(target);
                    if (parent >= 0) close(parent);
                    errno = saved;
                    result = (uint64_t)(int64_t)rc;
                } else if (writingOpen && openInGuest) {
                    // open/openat are variadic: the mode is the first variadic
                    // argument and the guest ABI passes it on the stack, not in
                    // x2/x3. Reading a register here creates files with a stale
                    // mode (dpkg's 0640 lock used to come out as 0150).
                    mode_t mode = 0;
                    if (isFopen) mode = 0666;
                    else if (openFlags & O_CREAT)
                        mode = (mode_t)*(uint32_t *)(uintptr_t)cpu->sp;
                    int fd = kg_open_guest_nofollow(openPath, openFlags, mode);
                    if (isFopen) {
                        FILE *file = fd < 0 ? NULL : fdopen(fd, fileMode);
                        if (fd >= 0 && !file) { int saved = errno; close(fd); errno = saved; }
                        result = (uint64_t)(uintptr_t)file;
                    } else {
                        result = (uint64_t)(int64_t)fd;
                    }
                } else {
                    result = kg_host_call_stacked(cpu->x[0], cpu->x[1], cpu->x[2],
                                                  cpu->x[3], cpu->x[4], cpu->x[5],
                                                  cpu->x[6], cpu->x[7]);
                }
                int callErrno = errno;
                if (getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv") && cpu->x[2] >= 50 && cpu->x[2] <= 70 &&
                    (!strcmp(entry->name, "_memcpy") || !strcmp(entry->name, "_memmove"))) {
                    const char *source = (const char *)(uintptr_t)cpu->x[1];
                    if (strstr(source, "Release.gpg") || strstr(source, "InRelease")) {
                        g_watchDst = cpu->x[0];
                        g_watchSize = (size_t)cpu->x[2];
                        kg_proc_report("watch: dst=%llx size=%zu \"%.80s\"\n",
                                       (unsigned long long)g_watchDst, g_watchSize, source);
                        g_watchPending = 1;
                    }
                }
                if (g_watchSize && getenv("KAGURA_READ_DUMP") &&
                    (!strcmp(entry->name, "_memcpy") || !strcmp(entry->name, "_memmove") ||
                     !strcmp(entry->name, "_memset") || !strcmp(entry->name, "_bzero") ||
                     !strcmp(entry->name, "_strcpy") || !strcmp(entry->name, "_stpcpy") ||
                     !strcmp(entry->name, "_strlcpy") || !strcmp(entry->name, "_strncpy") ||
                     !strcmp(entry->name, "_strcat"))) {
                    uint64_t dst = cpu->x[0];
                    size_t n = (size_t)cpu->x[2];
                    if (!strcmp(entry->name, "_strcpy") || !strcmp(entry->name, "_stpcpy") ||
                        !strcmp(entry->name, "_strcat"))
                        n = 4096;
                    if (dst < g_watchDst + g_watchSize && g_watchDst < dst + n)
                        kg_proc_report("watch-hit pid=%d %s dst=%llx n=%zu val=%llu src=%.40s\n",
                                       kg_proc_current() ? kg_proc_current()->pid : -1,
                                       entry->name, (unsigned long long)dst, n,
                                       (unsigned long long)cpu->x[1],
                                       (const char *)(uintptr_t)cpu->x[1]);
                }
                if (g_watchPending) {
                    g_watchPending = 0;
                    const unsigned char *after = (const unsigned char *)(uintptr_t)g_watchDst;
                    char text[90];
                    int used = 0;
                    for (int at = 0; at < 60 && used < (int)sizeof(text) - 2; at++) {
                        unsigned char ch = after[at];
                        text[used++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
                    }
                    text[used] = 0;
                    kg_proc_report("watch-after pid=%d \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1, text);
                    if (g_watchDst >= 16) {
                        const uint64_t *hdr = (const uint64_t *)(uintptr_t)(g_watchDst - 16);
                        kg_proc_report("watch-hdr dst=%llx size=%llx magic=%llx first=%llx used=%zu\n",
                                       (unsigned long long)g_watchDst,
                                       (unsigned long long)hdr[0], (unsigned long long)hdr[1],
                                       (unsigned long long)((const uint64_t *)(uintptr_t)g_watchDst)[0],
                                       g_guest_heap_used);
                    }
                    if (getenv("KAGURA_TRACE_BUF")) {
                        g_traceBuf = g_watchDst;
                        g_traceZeroReported = 0;
                        g_prevBlockPc = 0;
                        kg_proc_report("trace-buf pid=%d addr=%llx first=%02x\n",
                                       kg_proc_current() ? kg_proc_current()->pid : -1,
                                       (unsigned long long)g_traceBuf,
                                       g_traceBuf ? *(const unsigned char *)(uintptr_t)g_traceBuf : 0);
                    }
                    if (getenv("KAGURA_WATCH_STORE")) {
                        int watchResult = KGDarwinJITSetStoreWatch(g_watchDst);
                        kg_proc_report("watchpoint: arm pid=%d result=%d\n",
                                       kg_proc_current() ? kg_proc_current()->pid : -1, watchResult);
                    }
                    if (g_procMachine && g_watchDst) {
                        g_procMachine->watch_va = g_watchDst;
                        for (int index = 0; index < g_procMachine->ncpus; index++)
                            if (g_procMachine->cpus[index])
                                hv_tlb_flush(g_procMachine->cpus[index]);
                    }
                }
                if (getenv("KAGURA_READ_DUMP") && g_guest_progname &&
                    !strcmp(g_guest_progname, "gpgv") && cpu->x[2] >= 40 && cpu->x[2] <= 100 &&
                    (!strcmp(entry->name, "_memcpy") || !strcmp(entry->name, "_memmove"))) {
                    const char *source = (const char *)(uintptr_t)cpu->x[1];
                    char text[90];
                    int used = 0;
                    for (int at = 0; at < 70; at++) {
                        unsigned char ch = (unsigned char)source[at];
                        if (ch < 0x20 || ch >= 0x7f) break;
                        text[used++] = (char)ch;
                    }
                    text[used] = 0;
                    kg_proc_report("copy pid=%d %s n=%llu src=%llx dst=%llx \"%s\"\n",
                                   kg_proc_current() ? kg_proc_current()->pid : -1,
                                   entry->name, (unsigned long long)cpu->x[2],
                                   (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[0], text);
                }
                if (getenv("KAGURA_CA_TRACE") && pathArgs) {
                    for (int slot = 0; slot < KG_MAX_PATH_ARG; slot++)
                        if (g_pathBuffers[slot] && strstr(g_pathBuffers[slot], "cacert"))
                            kg_proc_report("ca-result pid=%d %s -> %lld errno=%d\n",
                                           kg_proc_current() ? kg_proc_current()->pid : -1,
                                           entry->name, (long long)result, callErrno);
                }
                if (callErrno && g_errno_slot) *(int *)(uintptr_t)g_errno_slot = callErrno;
                if (entry->kind == KGHostFileKind ||
                    entry->kind == KGHostFileResultKind) {
                    if (entry->kind == KGHostFileResultKind && !result && trace)
                        { char line[256]; int n = snprintf(line, sizeof(line),
                              "kg: %s failed errno=%d path=%.120s\n", entry->name, errno,
                              (const char *)(uintptr_t)cpu->x[0]); if (n > 0) write(2, line, (size_t)n); }
                    if (entry->kind == KGHostFileResultKind && result) {
                        void *hostResult = (void *)(uintptr_t)result;
                        result = kg_file_proxy_add(hostResult, 1);
                        if (!result) {
                            fclose((FILE *)hostResult);
                            kg_set_guest_errno(ENFILE);
                        }
                        if (trace)
                            fprintf(stderr, "  file result host=%p proxy=%llx\n", hostResult,
                                    (unsigned long long)result);
                    }
                    kg_file_sync_from_host();
                }
                if (entry->kind == KGHostStatKind && result == 0 && entry->bufferArg >= 0) {
                    struct stat *status = (struct stat *)(uintptr_t)cpu->x[entry->bufferArg];
                    if (status) {
                        mode_t recorded = 0;
                        if (kg_mode_lookup(status->st_dev, status->st_ino, &recorded))
                            status->st_mode = (mode_t)((status->st_mode & ~(mode_t)07777) |
                                                       (recorded & 07777));
                        uint32_t uid = 0, gid = 0;
                        if (ownershipPath && kg_owner_get(ownershipPath, &uid, &gid)) {
                            status->st_uid = uid;
                            status->st_gid = gid;
                        }
                    }
                }
                if (recordMode && (int64_t)result == 0) {
                    struct stat status;
                    if (modePath ? stat(modePath, &status) == 0
                                 : (modeFd >= 0 && fstat(modeFd, &status) == 0))
                        kg_mode_record(status.st_dev, status.st_ino, (mode_t)guestMode);
                }
                if (getenv("KG_DUMP_READ") && !strcmp(entry->name, "_read") &&
                    (int)cpu->x[0] >= 3 && (long)result > 0) {
                    static int dumped[16];
                    char dumpPath[64];
                    int slot = (int)cpu->x[0] & 15;
                    snprintf(dumpPath, sizeof(dumpPath), "/tmp/kg-read-%d-%d.bin", (int)getpid(),
                             (int)cpu->x[0]);
                    int dumpFd = open(dumpPath, O_WRONLY | O_CREAT | (dumped[slot] ? O_APPEND : O_TRUNC), 0644);
                    dumped[slot] = 1;
                    if (dumpFd >= 0) {
                        ssize_t ignored = write(dumpFd, (const void *)(uintptr_t)cpu->x[1],
                                                (size_t)result);
                        (void)ignored;
                        close(dumpFd);
                    }
                }
                if (trace && !strcmp(entry->name, "_write"))
                    fprintf(stderr, "  write fd=%d len=%llu n=%lld\n", (int)cpu->x[0],
                            (unsigned long long)cpu->x[2], (long long)result);
                if (trace && !strcmp(entry->name, "_read") && (int)cpu->x[0] >= 3) {
                    const unsigned char *bytes = (const unsigned char *)(uintptr_t)cpu->x[1];
                    fprintf(stderr, "  read fd=%d len=%llu n=%lld first=%02x%02x%02x%02x\n",
                            (int)cpu->x[0], (unsigned long long)cpu->x[2], (long long)result,
                            (long)result > 0 ? bytes[0] : 0, (long)result > 0 ? bytes[1] : 0,
                            (long)result > 0 ? bytes[2] : 0, (long)result > 0 ? bytes[3] : 0);
                }
                if (getenv("KG_TRACE") &&
                    (!strcmp(entry->name, "_connect") || !strcmp(entry->name, "_socket") ||
                     !strcmp(entry->name, "_poll") || !strcmp(entry->name, "_getsockopt") ||
                     !strcmp(entry->name, "_select") || !strcmp(entry->name, "_close") ||
                     !strcmp(entry->name, "_recv") || !strcmp(entry->name, "_send") ||
                     !strcmp(entry->name, "_shutdown") || !strcmp(entry->name, "_recvfrom")))
                    fprintf(stderr, "  => %s pid=%d result=%lld errno=%d\n", entry->name,
                            kg_proc_current() ? kg_proc_current()->pid : -1,
                            (long long)result, callErrno);
                if (getenv("KAGURA_IO_TRACE") &&
                    (!strcmp(entry->name, "_fflush") || !strcmp(entry->name, "_fwrite") ||
                     !strcmp(entry->name, "_fputc") || !strcmp(entry->name, "_putc"))) {
                    int arg = entry->fileArg >= 0 ? entry->fileArg : 0;
                    FILE *stream = (FILE *)(uintptr_t)cpu->x[arg];
                    fprintf(stderr, "  stdio pid=%d %s stream=%p host=%d -> %lld errno=%d\n",
                            kg_proc_current() ? kg_proc_current()->pid : -1,
                            entry->name, (void *)stream,
                            stream ? fileno(stream) : -1, (long long)result, errno);
                }
                if (entry->kind == KGHostGetoptKind) kg_getopt_sync(0);
                if (traceThis && (!strcmp(entry->name, "_unlinkat") ||
                                  !strcmp(entry->name, "_unlink") ||
                                  !strcmp(entry->name, "_rmdir") ||
                                  !strcmp(entry->name, "_openat"))) {
                    const char *pathText = (const char *)(uintptr_t)cpu->x[
                        (!strcmp(entry->name, "_unlinkat") || !strcmp(entry->name, "_openat")) ? 1 : 0];
                    kg_proc_report("result[%s] path=\"%s\" len=%zu pc=%llx -> %lld errno=%d\n",
                                   entry->name, pathText ? pathText : "?",
                                   pathText ? strlen(pathText) : 0,
                                   (unsigned long long)cpu->pc, (long long)result, errno);
                }
                if (kg_inprocess_mode() && getenv("KAGURA_FD_DEBUG") &&
                    (int)result >= 0 && (int)result < KG_MAX_TRACKED_FDS &&
                    g_fdPipe[(int)result])
                    kg_proc_report("open-reused-pipe-fd[%d] fd=%d pipe=%d\n",
                                   g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                                   (int)result, g_fdPipe[(int)result]);
                if (kg_inprocess_mode() && (int64_t)result >= 0 &&
                    (!strcmp(entry->name, "_open") || !strcmp(entry->name, "_openat") ||
                     !strcmp(entry->name, "_creat") || !strcmp(entry->name, "_mkstemp") ||
                     !strcmp(entry->name, "_mkstemps") || !strcmp(entry->name, "_mkostemp") ||
                     !strcmp(entry->name, "_mkostemps") || !strcmp(entry->name, "_socket") ||
                     !strcmp(entry->name, "_accept")))
                {
                    kg_fd_mark_open(kg_proc_current(), (int)result);
                    if ((int)result >= 0 && (int)result < KG_MAX_TRACKED_FDS) {
                        g_fdPipe[(int)result] = 0;
                        g_fdPipeWrite[(int)result] = 0;
                    }
                }

                if (closingStream && (int64_t)result >= 0) {
                    // The host FILE is gone: retire the proxy so a reused
                    // guest address cannot map back to freed memory.
                    for (int index = 0; index < g_file_proxy_count; index++) {
                        if (!kg_file_proxy_visible(&g_file_proxies[index])) continue;
                        if ((FILE *)(uintptr_t)g_file_proxies[index].host != closingStream) continue;
                        g_file_proxies[index].host = 0;
                        g_file_proxies[index].noSync = 1;
                    }
                }
                if (isMkstemp && mkstempGuestBuffer && mkstempHostPath && (int64_t)result >= 0) {
                    char *guestBuffer = (char *)(uintptr_t)mkstempGuestBuffer;
                    const char *hostBase = strrchr(mkstempHostPath, '/');
                    char *guestBase = strrchr(guestBuffer, '/');
                    if (hostBase && guestBase)
                        snprintf(guestBase + 1, strlen(hostBase) + 1, "%s", hostBase + 1);
                }
                if (entry->kind == KGHostTextResultKind && result) {
                    const char *text = kg_guest_strdup((const char *)(uintptr_t)result);
                    result = (uint64_t)(uintptr_t)text;
                }
                cpu->x[0] = result;
                break;
            }
        }
        if (trace)
            fprintf(stderr, "  -> %llx\n", (unsigned long long)cpu->x[0]);
        g_currentHostCall = NULL;
        return 1;
    }
    uint64_t number = cpu->x[16];
    if (number == 4) { // write
        int fd = (int)cpu->x[0];
        const void *buffer = (const void *)(uintptr_t)cpu->x[1];
        size_t length = (size_t)cpu->x[2];
        ssize_t written = write(fd, buffer, length);
        cpu->x[0] = (uint64_t)written;
        return 1;
    }
    if (number == 1) { // exit
        if (getenv("KAGURA_PROC_TRACE"))
            kg_proc_report("exit-syscall: pid=%d code=%d\n",
                           g_currentProc >= 0 ? g_procs[g_currentProc].pid : -1,
                           (int)cpu->x[0]);
        g_guest_exit_status = (int)cpu->x[0];
        cpu->halted = 1;
        return 1;
    }
    if (number == 5) { // open
        const char *path = (const char *)(uintptr_t)cpu->x[0];
        int flags = (int)cpu->x[1];
        int mode = (int)cpu->x[2];
        // Raw syscalls bypass the libc path/FD machinery. Until they can use
        // the same confined resolver, never allow them to mutate host files.
        if (g_guest_root[0] && (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))) {
            kg_set_guest_errno(EACCES);
            cpu->x[0] = (uint64_t)(int64_t)-1;
            return 1;
        }
        char translated[KG_PATH_MAX * 2];
        const char *hostPath = path && kg_translate_guest_path(path, translated, sizeof(translated))
            ? translated : path;
        int fd = open(hostPath, flags, mode);
        if (fd < 0) kg_set_guest_errno(errno);
        cpu->x[0] = (uint64_t)fd;
        return 1;
    }
    if (number == 3) { // read
        int fd = (int)cpu->x[0];
        void *buffer = (void *)(uintptr_t)cpu->x[1];
        size_t length = (size_t)cpu->x[2];
        ssize_t got = read(fd, buffer, length);
        cpu->x[0] = (uint64_t)got;
        return 1;
    }
    if (number == 6) { // close
        cpu->x[0] = (uint64_t)close((int)cpu->x[0]);
        return 1;
    }
    if (number == 20) { // getpid
        cpu->x[0] = (uint64_t)getpid();
        return 1;
    }
    // Unknown syscall: fail with ENOSYS instead of halting, so one missing
    // entry point does not end the whole process.
    cpu->x[0] = (uint64_t)(int64_t)-ENOSYS;
    return 1;
}
