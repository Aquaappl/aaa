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

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/arm/thread_status.h>
#include <mach-o/dyld.h>
#include <mach/vm_prot.h>
#include <libkern/OSCacheControl.h>
#include <locale.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define KG_MAX_SEGMENTS 32

typedef struct {
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint64_t host;
    const char *name;
} KGSegment;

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
} KGImage;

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
    if (header->filetype != MH_EXECUTE) return kg_fail(error, errorSize, "not MH_EXECUTE");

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

static int kg_import_syscall(const char *name) {
    // libc entry points whose Darwin ABI is exactly the syscall argument order.
    static const struct { const char *name; int number; } map[] = {
        {"_write", 4}, {"_read", 3}, {"_open", 5}, {"_close", 6},
        {"_exit", 1}, {"__exit", 1}, {"_getpid", 20},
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
#define KG_MAX_HOST_IMPORTS 512
#define KG_IMPORT_PAGE 0x4000
#define KG_GUEST_HEAP_SIZE (64u << 20)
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
} KGHostKind;

typedef struct {
    char name[96];
    void *address;
    KGHostKind kind;
    int fileArg;    // FILE* argument index, -1 when none
    uint64_t guest; // proxy slot for KGHostDataKind
} KGHostImport;

static KGHostImport g_host_imports[KG_MAX_HOST_IMPORTS];
static int g_host_import_count;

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

static void *kg_guest_heap_alloc(size_t size) {
    if (!g_guest_heap) return NULL;
    size = (size + 15) & ~(size_t)15;
    if (size == 0) size = 16;
    if (g_guest_heap_used + sizeof(KGBlock) + size > KG_GUEST_HEAP_SIZE) return NULL;
    KGBlock *block = (KGBlock *)(g_guest_heap + g_guest_heap_used);
    g_guest_heap_used += sizeof(KGBlock) + size;
    block->size = size;
    block->magic = KG_BLOCK_MAGIC;
    return block + 1;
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
#define KG_MAX_FILE_PROXIES 64

typedef struct {
    uint64_t guest;
    uint64_t host;
} KGFileProxy;

static KGFileProxy g_file_proxies[KG_MAX_FILE_PROXIES];
static int g_file_proxy_count;

static uint64_t kg_file_proxy_add(void *hostFile) {
    if (!hostFile) return 0;
    for (int index = 0; index < g_file_proxy_count; index++)
        if (g_file_proxies[index].host == (uint64_t)(uintptr_t)hostFile)
            return g_file_proxies[index].guest;
    if (g_file_proxy_count >= KG_MAX_FILE_PROXIES) return 0;
    void *guest = kg_guest_heap_alloc(KG_FILE_PROXY_SIZE);
    if (!guest) return 0;
    // Guest code writes through FILE fields directly (gnulib's putc uses _p),
    // so the stdio buffer must be guest memory too.
    void *buffer = kg_guest_heap_alloc(KG_FILE_BUFFER_SIZE);
    int buffered = buffer ? setvbuf((FILE *)hostFile, (char *)buffer, _IOFBF,
                                    KG_FILE_BUFFER_SIZE) : -1;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "file %p setvbuf=%d buffer=%p\n", hostFile, buffered, buffer);
    memcpy(guest, hostFile, KG_FILE_PROXY_SIZE);
    g_file_proxies[g_file_proxy_count].guest = (uint64_t)(uintptr_t)guest;
    g_file_proxies[g_file_proxy_count].host = (uint64_t)(uintptr_t)hostFile;
    g_file_proxy_count++;
    return (uint64_t)(uintptr_t)guest;
}

static void *kg_file_host(uint64_t guestFile) {
    if (!guestFile) return NULL;
    for (int index = 0; index < g_file_proxy_count; index++)
        if (g_file_proxies[index].guest == guestFile)
            return (void *)(uintptr_t)g_file_proxies[index].host;
    return (void *)(uintptr_t)guestFile;
}

static void kg_file_sync_to_host(void) {
    for (int index = 0; index < g_file_proxy_count; index++)
        memcpy((void *)(uintptr_t)g_file_proxies[index].host,
               (void *)(uintptr_t)g_file_proxies[index].guest, KG_FILE_PROXY_SIZE);
}

static void kg_file_sync_from_host(void) {
    for (int index = 0; index < g_file_proxy_count; index++)
        memcpy((void *)(uintptr_t)g_file_proxies[index].guest,
               (void *)(uintptr_t)g_file_proxies[index].host, KG_FILE_PROXY_SIZE);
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
        {"_fgetpos", 0}, {"_fsetpos", 0}, {"_fwprintf", 0}, {"_wprintf", 0},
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
    const char *dollar = strchr(name, '$');
    if (dollar) length = (size_t)(dollar - name);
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
        {"___chkstk_darwin", (void *)kg_stub_zero},
        {"_atexit", (void *)kg_stub_zero},
        {"___cxa_atexit", (void *)kg_stub_zero},
        {NULL, NULL}
    };
    for (int index = 0; stubs[index].name; index++)
        if (!strcmp(name, stubs[index].name)) return stubs[index].function;
    return NULL;
}

static KGHostKind kg_host_kind(const char *name) {
    if (!strcmp(name, "_malloc") || !strcmp(name, "_valloc")) return KGHostMallocKind;
    if (!strcmp(name, "_calloc")) return KGHostCallocKind;
    if (!strcmp(name, "_realloc") || !strcmp(name, "_reallocf")) return KGHostReallocKind;
    if (!strcmp(name, "_free")) return KGHostFreeKind;
    if (!strcmp(name, "_strdup") || !strcmp(name, "_strndup")) return KGHostStrdupKind;
    if (!strcmp(name, "___error") || !strcmp(name, "__error")) return KGHostErrnoKind;
    // Functions that return a pointer to host-owned text. The guest may read it
    // directly, so the result is copied into the guest heap.
    if (!strcmp(name, "_getenv") || !strcmp(name, "_secure_getenv") ||
        !strcmp(name, "_strerror") || !strcmp(name, "_strsignal") ||
        !strcmp(name, "_setlocale") || !strcmp(name, "_nl_langinfo") ||
        !strcmp(name, "_locale_charset") || !strcmp(name, "_getlogin") ||
        !strcmp(name, "_ctermid") || !strcmp(name, "_basename") ||
        !strcmp(name, "_dirname") || !strcmp(name, "_libintl_setlocale"))
        return KGHostTextResultKind;
    // Never let guest code kill the host app.
    if (!strcmp(name, "_abort") || !strcmp(name, "___assert_rtn") ||
        !strcmp(name, "___stack_chk_fail"))
        return KGHostAbortKind;
    if (!strcmp(name, "_getprogname")) return KGHostPrognameKind;
    if (!strcmp(name, "_getopt") || !strcmp(name, "_getopt_long") ||
        !strcmp(name, "_getopt_long_only"))
        return KGHostGetoptKind;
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

static int kg_host_import(const char *name) {
    char normalized[96];
    const char *key = kg_normalized_name(name, normalized, sizeof(normalized));
    for (int index = 0; index < g_host_import_count; index++)
        if (!strcmp(g_host_imports[index].name, key)) return index;
    if (g_host_import_count >= KG_MAX_HOST_IMPORTS) return -1;
    // Stubs take precedence: atexit would register a guest pointer with host
    // libc, and abort would kill KAGURA instead of the guest.
    void *address = kg_host_stub(key);
    if (!address) address = dlsym(RTLD_DEFAULT, kg_host_query_name(key));
    if (!address) return -1;
    KGHostImport *entry = &g_host_imports[g_host_import_count];
    snprintf(entry->name, sizeof(entry->name), "%s", key);
    entry->address = address;
    entry->kind = kg_host_kind(key);
    entry->fileArg = kg_file_arg_index(key);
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

static uint64_t kg_data_proxy(int index, char *error, size_t errorSize) {
    KGHostImport *entry = &g_host_imports[index];
    if (entry->guest) return entry->guest;
    // Copy a window rather than one word: some data imports are tables the
    // guest indexes directly (__DefaultRuneLocale).
    int executable = 0;
    size_t extent = sizeof(uint64_t);
    kg_host_symbol_info(entry->address, &executable, &extent);
    size_t size = extent < KG_DATA_PROXY_SIZE ? extent : KG_DATA_PROXY_SIZE;
    uint64_t slot = (uint64_t)(uintptr_t)kg_guest_heap_alloc(size);
    if (!slot) {
        kg_fail(error, errorSize, "guest heap full for data %s", entry->name);
        return 0;
    }
    memcpy((void *)(uintptr_t)slot, entry->address, size);
    if (!strcmp(entry->name, "___stdoutp") || !strcmp(entry->name, "___stderrp") ||
        !strcmp(entry->name, "___stdinp")) {
        uint64_t hostFile = 0;
        memcpy(&hostFile, entry->address, sizeof(hostFile));
        uint64_t proxy = kg_file_proxy_add((void *)(uintptr_t)hostFile);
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
    }
    int executable = 0;
    size_t extent = sizeof(uint64_t);
    kg_host_symbol_info(entry->address, &executable, &extent);
    if (!executable)
        return kg_data_proxy(index, error, errorSize);
    return kg_make_trampoline((uint32_t)index, KG_SVC_HOST_CALL, error, errorSize);
}

// Bind one lazy/classic import slot to a guest trampoline.
static int kg_bind_slot(KGSegment *segment, uint64_t offset, const char *name, int64_t addend,
                        char *error, size_t errorSize) {
    if (!segment) return kg_fail(error, errorSize, "bind without segment");
    if (!name || !name[0]) return kg_fail(error, errorSize, "bind without symbol");
    // Classic lazy streams name the stub binder first. Binds are resolved
    // eagerly here, so that slot is never called and stays zero.
    if (!strcmp(name, "dyld_stub_binder")) return 0;
    if (addend) return kg_fail(error, errorSize, "bind addend %lld unsupported",
                               (long long)addend);
    if (offset + sizeof(uint64_t) > segment->vmsize)
        return kg_fail(error, errorSize, "bind outside %s", segment->name);
    uint64_t target = kg_import_target(name, error, errorSize);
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
                break;
            case 0x10: // SET_DYLIB_ORDINAL_IMM
                break;
            case 0x20: // SET_DYLIB_ORDINAL_ULEB
                (void)kg_uleb(&cursor, end);
                break;
            case 0x30: // SET_DYLIB_SPECIAL_IMM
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
                if (kg_bind_slot(segment, offset, name, addend, error, errorSize) != 0)
                    return -1;
                offset += sizeof(uint64_t);
                break;
            case 0xA0: // DO_BIND_ADD_ADDR_ULEB
                if (kg_bind_slot(segment, offset, name, addend, error, errorSize) != 0)
                    return -1;
                offset += kg_uleb(&cursor, end) + sizeof(uint64_t);
                break;
            case 0xB0: // DO_BIND_ADD_ADDR_IMM_SCALED
                if (kg_bind_slot(segment, offset, name, addend, error, errorSize) != 0)
                    return -1;
                offset += (uint64_t)immediate * sizeof(uint64_t) + sizeof(uint64_t);
                break;
            case 0xC0: { // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                uint64_t count = kg_uleb(&cursor, end);
                uint64_t skip = kg_uleb(&cursor, end);
                for (uint64_t index = 0; index < count; index++) {
                    if (kg_bind_slot(segment, offset, name, addend, error, errorSize) != 0)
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

static int kg_apply_classic_binds(KGImage *image, char *error, size_t errorSize) {
    if (!image->dyldInfo) return 0;
    if (kg_apply_bind_stream(image, image->dyldInfo->bind_off, image->dyldInfo->bind_size, 0,
                             error, errorSize) != 0)
        return -1;
    if (kg_apply_bind_stream(image, image->dyldInfo->lazy_bind_off,
                             image->dyldInfo->lazy_bind_size, 1, error, errorSize) != 0)
        return -1;
    return 0;
}

static const char *kg_chained_import_name(const struct dyld_chained_fixups_header *header,
                                          uint32_t ordinal) {
    const uint8_t *imports = (const uint8_t *)header + header->imports_offset;
    const char *symbols = (const char *)header + header->symbols_offset;
    if (header->symbols_format != 0) return NULL;
    if (header->imports_format == DYLD_CHAINED_IMPORT) {
        struct dyld_chained_import value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        return symbols + value.name_offset;
    }
    if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND) {
        struct dyld_chained_import_addend value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        if (value.addend) return NULL;
        return symbols + value.name_offset;
    }
    if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) {
        struct dyld_chained_import_addend64 value;
        memcpy(&value, imports + (size_t)ordinal * sizeof(value), sizeof(value));
        if (value.addend) return NULL;
        return symbols + value.name_offset;
    }
    return NULL;
}

static int kg_apply_chained(KGImage *image, uint64_t base, int64_t slide,
                            char *error, size_t errorSize) {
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
                    uint32_t addend = (uint32_t)((value >> 24) & 0xFF);
                    if (addend)
                        return kg_fail(error, errorSize, "bind addends are not supported");
                    const char *name = kg_chained_import_name(header, ordinal);
                    if (!name)
                        return kg_fail(error, errorSize, "unreadable import %u", ordinal);
                    uint64_t target = kg_import_target(name, error, errorSize);
                    if (!target) return -1;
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

int KGMachOLoad(const char *path, int argc, char *const argv[],
                HvMachine *machine, HvCpu *cpu,
                char *error, size_t errorSize) {
    if (error && errorSize) error[0] = 0;
    uint8_t *data = NULL;
    size_t size = 0;
    if (kg_read_file(path, &data, &size, error, errorSize) != 0) return -1;
    KGImage image = {0};
    image.data = data;
    image.size = size;
    if (kg_parse(&image, error, errorSize) != 0) { free(data); return -1; }

    uint64_t imageSize = image.maxVM - image.minVM;
    uint64_t mapSize = (imageSize + 0x3FFF) & ~0x3FFFull;
    void *base = mmap(NULL, (size_t)mapSize, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANON, -1, 0);
    if (base == MAP_FAILED) {
        free(data);
        return kg_fail(error, errorSize, "mmap image: %s", strerror(errno));
    }
    memset(base, 0, (size_t)mapSize);

    // Guest import trampolines (first 16 KB) and data proxies (second 16 KB).
    // Each import becomes `movz x16,#sel; svc #0x80|0x81; ret`, so the guest
    // never branches into host libc text (Henge would translate it as guest
    // code). Imported data symbols get a guest slot holding the host value.
    const uint64_t importSize = KG_IMPORT_PAGE * 2;
    void *importPages = mmap(NULL, (size_t)importSize, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
    if (importPages == MAP_FAILED) {
        munmap(base, (size_t)mapSize);
        free(data);
        return kg_fail(error, errorSize, "mmap import pages: %s", strerror(errno));
    }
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
        munmap(base, (size_t)mapSize);
        free(data);
        return kg_fail(error, errorSize, "mmap guest heap: %s", strerror(errno));
    }
    memset(heap, 0, KG_GUEST_HEAP_SIZE);
    g_guest_heap = heap;
    g_guest_heap_used = 0;
    const char *progname = strrchr(path, '/');
    g_guest_progname = kg_guest_strdup(progname ? progname + 1 : path);

    int64_t slide = (int64_t)((uint64_t)base - image.minVM);
    for (int index = 0; index < image.nsegments; index++) {
        KGSegment *segment = &image.segments[index];
        segment->host = (uint64_t)base + (segment->vmaddr - image.minVM);
        if (!segment->filesize || !strcmp(segment->name, "__PAGEZERO")) continue;
        if (segment->fileoff + segment->filesize > size) {
            munmap(heap, KG_GUEST_HEAP_SIZE);
            munmap(importPages, (size_t)importSize);
            munmap(base, (size_t)mapSize);
            free(data);
            return kg_fail(error, errorSize, "segment %s file range overflow", segment->name);
        }
        memcpy((void *)segment->host, data + segment->fileoff, (size_t)segment->filesize);
    }
    if (kg_apply_classic_rebases(&image, (uint64_t)base, slide, error, errorSize) != 0 ||
        kg_apply_classic_binds(&image, error, errorSize) != 0 ||
        kg_apply_chained(&image, (uint64_t)base, slide, error, errorSize) != 0) {
        munmap(heap, KG_GUEST_HEAP_SIZE);
        munmap(importPages, (size_t)importSize);
        munmap(base, (size_t)mapSize);
        free(data);
        return -1;
    }

    if (hv_machine_add_ram(machine, (uint64_t)base, mapSize, base, 0) != 0) {
        munmap(heap, KG_GUEST_HEAP_SIZE);
        munmap(importPages, (size_t)importSize);
        munmap(base, (size_t)mapSize);
        return kg_fail(error, errorSize, "hv_machine_add_ram image failed");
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

    // Returning from a bare `_main` entry has no caller: point LR at an exit
    // trampoline so `ret` becomes exit(x0) instead of jumping to garbage.
    uint64_t exitStub = kg_make_trampoline(1 /* exit */, KG_SVC_SYSCALL, error, errorSize);
    if (!exitStub) return -1;

    hv_cpu_reset(cpu, machine);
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
    cpu->x[0] = (uint64_t)guestArgc;
    cpu->x[1] = (uint64_t)(uintptr_t)guestArgv;
    cpu->x[2] = (uint64_t)(uintptr_t)guestEnv;
    cpu->x[3] = 0;
    cpu->sp = top;
    cpu->sp_el0 = top;
    cpu->x[30] = exitStub;

    uint64_t entry = 0;
    if (image.hasEntry) {
        entry = image.textVM + (image.entryoff - image.textFileoff);
    } else if (image.hasThread) {
        entry = image.threadPC;
    } else {
        entry = kg_symbol_entry(&image);
    }
    free((void *)image.data);
    if (!entry) return kg_fail(error, errorSize, "no entry point");
    cpu->pc = entry + (uint64_t)slide;
    if (getenv("KG_TRACE"))
        fprintf(stderr, "image base=%llx slide=%lld entry=%llx tramp=%llx heap=%llx stack=%llx\n",
                (unsigned long long)(uintptr_t)base, (long long)slide,
                (unsigned long long)cpu->pc, (unsigned long long)g_trampoline_page,
                (unsigned long long)(uintptr_t)heap, (unsigned long long)(uintptr_t)stack);
    return 0;
}

const char *KGHostImportName(uint64_t index) {
    if (index >= (uint64_t)g_host_import_count) return "?";
    return g_host_imports[index].name;
}

int KGSyscall(HvCpu *cpu, uint32_t immediate) {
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
        int trace = getenv("KG_TRACE") != NULL;
        if (trace)
            fprintf(stderr, "host %s(%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx) pc=%llx"
                    " sp=%llx lr=%llx [%llx %llx]\n",
                    entry->name, (unsigned long long)cpu->x[0],
                    (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[2],
                    (unsigned long long)cpu->x[3], (unsigned long long)cpu->x[4],
                    (unsigned long long)cpu->x[5], (unsigned long long)cpu->x[6],
                    (unsigned long long)cpu->x[7], (unsigned long long)cpu->pc,
                    (unsigned long long)cpu->sp, (unsigned long long)cpu->x[30],
                    (unsigned long long)*(uint64_t *)(uintptr_t)cpu->sp,
                    (unsigned long long)*(uint64_t *)(uintptr_t)(cpu->sp + 8));
        switch (entry->kind) {
            case KGHostMallocKind:
                cpu->x[0] = (uint64_t)(uintptr_t)kg_guest_heap_alloc((size_t)cpu->x[0]);
                break;
            case KGHostCallocKind: {
                size_t count = (size_t)cpu->x[0], itemSize = (size_t)cpu->x[1];
                if (itemSize && count > SIZE_MAX / itemSize) { cpu->x[0] = 0; break; }
                void *fresh = kg_guest_heap_alloc(count * itemSize);
                if (fresh) memset(fresh, 0, count * itemSize);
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
                if (entry->guest) *(int *)(uintptr_t)entry->guest = errno;
                cpu->x[0] = entry->guest;
                break;
            case KGHostPrognameKind:
                cpu->x[0] = (uint64_t)(uintptr_t)g_guest_progname;
                break;
            case KGHostAbortKind:
                cpu->x[0] = 134; // SIGABRT status
                cpu->halted = 1;
                break;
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
                // Translate guest FILE proxies to host FILE pointers, and mirror
                // the structure around the call so flag checks stay in sync.
                if (entry->kind == KGHostFileKind ||
                    entry->kind == KGHostFileResultKind) {
                    if (entry->fileArg >= 0 && entry->fileArg < 8)
                        cpu->x[entry->fileArg] =
                            (uint64_t)(uintptr_t)kg_file_host(cpu->x[entry->fileArg]);
                    kg_file_sync_to_host();
                }
                if (entry->kind == KGHostGetoptKind) kg_getopt_sync(1);
                // Copy the guest stack's outgoing-argument window onto the host
                // stack so varargs (and >8-arg calls) reach libSystem.
                g_kg_call_fn = entry->address;
                g_kg_call_x8 = cpu->x[8];
                g_kg_call_sp = cpu->sp;
                uint64_t result = kg_host_call_stacked(cpu->x[0], cpu->x[1], cpu->x[2],
                                                       cpu->x[3], cpu->x[4], cpu->x[5],
                                                       cpu->x[6], cpu->x[7]);
                if (entry->kind == KGHostFileKind ||
                    entry->kind == KGHostFileResultKind) {
                    if (entry->kind == KGHostFileResultKind && result)
                        result = kg_file_proxy_add((void *)(uintptr_t)result);
                    kg_file_sync_from_host();
                }
                if (entry->kind == KGHostGetoptKind) kg_getopt_sync(0);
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
        cpu->halted = 1;
        return 1;
    }
    if (number == 5) { // open
        const char *path = (const char *)(uintptr_t)cpu->x[0];
        int flags = (int)cpu->x[1];
        int mode = (int)cpu->x[2];
        int fd = open(path, flags, mode);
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
