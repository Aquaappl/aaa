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

#include <errno.h>
#include <fcntl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/arm/thread_status.h>
#include <libkern/OSCacheControl.h>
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

// Guest-side import trampolines. A direct branch to a host libc address would
// be translated as guest code, so each import gets a tiny `mov x16,#nr; svc;
// ret` in guest RAM; the host syscall hook services it.
static uint64_t kg_trampoline(uint64_t page, int *count, const char *name,
                              char *error, size_t errorSize) {
    int number = kg_import_syscall(name);
    if (number < 0) {
        kg_fail(error, errorSize, "unresolved import %s", name);
        return 0;
    }
    if (*count >= (int)(0x4000 / 12)) {
        kg_fail(error, errorSize, "trampoline page full");
        return 0;
    }
    uint64_t slot = page + (uint64_t)(*count)++ * 12;
    uint32_t code[3] = {
        0xD2800000u | ((uint32_t)number << 5) | 16, // movz x16, #number
        0xD4001001u,                                // svc #0x80
        0xD65F03C0u,                                // ret
    };
    memcpy((void *)(uintptr_t)slot, code, sizeof(code));
    sys_icache_invalidate((void *)(uintptr_t)slot, sizeof(code));
    return slot;
}

// Bind one lazy/classic import slot to a guest trampoline.
static int kg_bind_slot(KGSegment *segment, uint64_t offset, const char *name, int64_t addend,
                        uint64_t trampolinePage, int *trampolineCount,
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
    uint64_t trampoline = kg_trampoline(trampolinePage, trampolineCount, name,
                                        error, errorSize);
    if (!trampoline) return -1;
    memcpy((void *)(uintptr_t)(segment->host + offset), &trampoline, sizeof(trampoline));
    return 0;
}

// Walk a classic LC_DYLD_INFO bind or lazy-bind opcode stream. Lazy streams are
// resolved eagerly: every slot gets its trampoline now and DONE just resets the
// state for the next entry.
static int kg_apply_bind_stream(KGImage *image, uint64_t trampolinePage, int *trampolineCount,
                                uint32_t streamOff, uint32_t streamSize, int lazy,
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
                if (kg_bind_slot(segment, offset, name, addend, trampolinePage,
                                 trampolineCount, error, errorSize) != 0)
                    return -1;
                offset += sizeof(uint64_t);
                break;
            case 0xA0: // DO_BIND_ADD_ADDR_ULEB
                if (kg_bind_slot(segment, offset, name, addend, trampolinePage,
                                 trampolineCount, error, errorSize) != 0)
                    return -1;
                offset += kg_uleb(&cursor, end) + sizeof(uint64_t);
                break;
            case 0xB0: // DO_BIND_ADD_ADDR_IMM_SCALED
                if (kg_bind_slot(segment, offset, name, addend, trampolinePage,
                                 trampolineCount, error, errorSize) != 0)
                    return -1;
                offset += (uint64_t)immediate * sizeof(uint64_t) + sizeof(uint64_t);
                break;
            case 0xC0: { // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                uint64_t count = kg_uleb(&cursor, end);
                uint64_t skip = kg_uleb(&cursor, end);
                for (uint64_t index = 0; index < count; index++) {
                    if (kg_bind_slot(segment, offset, name, addend, trampolinePage,
                                     trampolineCount, error, errorSize) != 0)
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

static int kg_apply_classic_binds(KGImage *image, uint64_t trampolinePage, int *trampolineCount,
                                  char *error, size_t errorSize) {
    if (!image->dyldInfo) return 0;
    if (kg_apply_bind_stream(image, trampolinePage, trampolineCount,
                             image->dyldInfo->bind_off, image->dyldInfo->bind_size, 0,
                             error, errorSize) != 0)
        return -1;
    if (kg_apply_bind_stream(image, trampolinePage, trampolineCount,
                             image->dyldInfo->lazy_bind_off, image->dyldInfo->lazy_bind_size, 1,
                             error, errorSize) != 0)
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
                            uint64_t trampolinePage, int *trampolineCount,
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
                    uint64_t trampoline = kg_trampoline(trampolinePage, trampolineCount,
                                                        name, error, errorSize);
                    if (!trampoline) return -1;
                    *(uint64_t *)slot = trampoline;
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

int KGMachOLoad(const char *path, HvMachine *machine, HvCpu *cpu,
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

    // One page of guest import trampolines. Each import becomes `movz x16,#nr;
    // svc #0x80; ret`, so the guest never branches into host libc text (which
    // Henge would try to translate as guest code).
    const uint64_t trampolineSize = 0x4000;
    void *trampolinePage = mmap(NULL, (size_t)trampolineSize, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANON, -1, 0);
    if (trampolinePage == MAP_FAILED) {
        munmap(base, (size_t)mapSize);
        free(data);
        return kg_fail(error, errorSize, "mmap trampolines: %s", strerror(errno));
    }
    memset(trampolinePage, 0, (size_t)trampolineSize);
    int trampolineCount = 0;
    int64_t slide = (int64_t)((uint64_t)base - image.minVM);
    for (int index = 0; index < image.nsegments; index++) {
        KGSegment *segment = &image.segments[index];
        segment->host = (uint64_t)base + (segment->vmaddr - image.minVM);
        if (!segment->filesize || !strcmp(segment->name, "__PAGEZERO")) continue;
        if (segment->fileoff + segment->filesize > size) {
            munmap(trampolinePage, (size_t)trampolineSize);
            munmap(base, (size_t)mapSize);
            free(data);
            return kg_fail(error, errorSize, "segment %s file range overflow", segment->name);
        }
        memcpy((void *)segment->host, data + segment->fileoff, (size_t)segment->filesize);
    }
    if (kg_apply_classic_rebases(&image, (uint64_t)base, slide, error, errorSize) != 0 ||
        kg_apply_classic_binds(&image, (uint64_t)(uintptr_t)trampolinePage, &trampolineCount,
                               error, errorSize) != 0 ||
        kg_apply_chained(&image, (uint64_t)base, slide, (uint64_t)(uintptr_t)trampolinePage,
                         &trampolineCount, error, errorSize) != 0) {
        munmap(trampolinePage, (size_t)trampolineSize);
        munmap(base, (size_t)mapSize);
        free(data);
        return -1;
    }

    if (hv_machine_add_ram(machine, (uint64_t)base, mapSize, base, 0) != 0) {
        munmap(trampolinePage, (size_t)trampolineSize);
        munmap(base, (size_t)mapSize);
        return kg_fail(error, errorSize, "hv_machine_add_ram image failed");
    }
    if (trampolineCount > 0 &&
        hv_machine_add_ram(machine, (uint64_t)(uintptr_t)trampolinePage, trampolineSize,
                           trampolinePage, 0) != 0) {
        munmap(trampolinePage, (size_t)trampolineSize);
        return kg_fail(error, errorSize, "hv_machine_add_ram trampolines failed");
    }
    const size_t stackSize = 1u << 20;
    uint8_t *stack = mmap(NULL, stackSize, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stack == MAP_FAILED) return kg_fail(error, errorSize, "mmap stack failed");
    if (hv_machine_add_ram(machine, (uint64_t)(uintptr_t)stack, stackSize, stack, 0) != 0)
        return kg_fail(error, errorSize, "hv_machine_add_ram stack failed");

    hv_cpu_reset(cpu, machine);
    cpu->cpacr_el1 = 3u << 20;
    // User mode: Henge normally starts at EL1; a Darwin process runs at EL0 so
    // `svc #0x80` goes to the host syscall hook instead of an EL1 vector.
    cpu->el = 0;
    cpu->spsel = 0;
    uint64_t top = (uint64_t)(uintptr_t)stack + stackSize - 256;
    char *argument = (char *)(uintptr_t)(top - strlen(path) - 1);
    strcpy(argument, path);
    uint64_t *argv = (uint64_t *)(uintptr_t)(top - 64);
    argv[0] = (uint64_t)(uintptr_t)argument;
    argv[1] = 0;
    uint64_t *envp = argv + 2;
    envp[0] = 0;
    cpu->x[0] = 1;
    cpu->x[1] = (uint64_t)(uintptr_t)argv;
    cpu->x[2] = (uint64_t)(uintptr_t)envp;
    cpu->x[3] = 0;
    cpu->sp = top;
    cpu->sp_el0 = top;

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
    return 0;
}

int KGSyscall(HvCpu *cpu, uint32_t immediate) {
    (void)immediate;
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
