// Escapist — rootless programs converted by roothide Patcher.
//
// roothide Patcher rewrites a rootless package's load commands and leaves "/var/jb/..." paths in the
// code; next to each converted Mach-O it puts a link "<file>.roothidepatch" (to rootless-compat's
// AutoPatches.dylib). On a roothide jailbreak, PatchLoader (systemhook loads it into every process)
// dlopens that link for each such image, and AutoPatches redirects the image's /var/jb paths to the
// jbroot — by changing its code, which needs JIT (the CS_DEBUGGED that roothide gives every process).
// Escapist has no JIT, so it does the redirection itself, only with data:
//  - constant NSStrings (__cfstring) of a marked image that start with /var/jb get the jbroot instead
//    (data pages, so they can be written). These are most of an Objective-C program's paths.
//  - C calls the GOT rebinding sees (open, stat, dlopen…) map /var/jb to the jbroot (EKFiles).
//  - libroot: rootless code built with libroot's dyn API dlopens @rpath/libroot.dylib and, when it
//    is not there (roothide has none), falls back to the prefix "/var/jb", building paths at run time
//    that the steps above never see (Cylinder's settings list /var/jb/Library/Cylinder through
//    NSFileManager). Escapist answers that dlopen itself with a libroot whose jbroot is the real one.
// Not covered: C strings handed straight to code in the shared cache.
#include "EKGuest.h"
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#else
#define ptrauth_strip(p, k) (p)
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

extern const char *dyld_image_path_containing_address(const void *addr);

struct ek_cfstring {
    void *isa;
    uint32_t flags;
    uint32_t pad;
    const char *str;
    long length;
};

bool ek_rootless_program;

static bool ek_rootless_marked(const char *path)
{
    char mark[PATH_MAX];
    struct stat st;
    snprintf(mark, sizeof(mark), "%s.roothidepatch", path);
    return lstat(mark, &st) == 0;
}

static bool ek_writable(void *addr, size_t len, bool on)
{
    uintptr_t page = (uintptr_t)getpagesize();
    uintptr_t start = (uintptr_t)addr & ~(page - 1);
    uintptr_t end = ((uintptr_t)addr + len + page - 1) & ~(page - 1);
    return mprotect((void *)start, end - start, on ? (PROT_READ | PROT_WRITE) : PROT_READ) == 0;
}

static void ek_rootless_image(const struct mach_header *mh, intptr_t slide)
{
    if (ek_proc.jbrootLen == 0 || (mh->flags & MH_DYLIB_IN_CACHE)) return;
    const char *path = dyld_image_path_containing_address(mh);
    if (path == NULL || strstr(path, "/.jbroot-") == NULL || !ek_rootless_marked(path)) return;   // jbroot, /private or not

    if (ek_proc.path[0] && !ek_rootless_program) {
        char a[PATH_MAX], b[PATH_MAX];   // the program itself (it is loaded as a dylib, so compare paths)
        if (realpath(path, a) && realpath(ek_proc.path, b) && strcmp(a, b) == 0) ek_rootless_program = true;
    }
    int changed = 0, signedSkipped = 0, failed = 0;
    const struct load_command *lc = (const void *)((const struct mach_header_64 *)mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const void *)lc;
        const struct section_64 *sect = (const void *)(seg + 1);
        for (uint32_t s = 0; s < seg->nsects; s++, sect++) {
            if (strncmp(sect->sectname, "__cfstring", 16) != 0) continue;
            struct ek_cfstring *cf = (void *)(sect->addr + (uintptr_t)slide);
            size_t count = (size_t)sect->size / sizeof(*cf);
            bool wasConst = strncmp(seg->segname, "__DATA_CONST", 16) == 0 || strncmp(seg->segname, "__AUTH_CONST", 16) == 0;
            bool opened = false;
            for (size_t k = 0; k < count; k++) {
                if ((cf[k].flags & 0xff) != 0xc8) continue;   // 8-bit (not UTF-16) constant strings
                const char *raw = cf[k].str;
                const char *str = ptrauth_strip(raw, ptrauth_key_asda);
                if (str == NULL || strncmp(str, "/var/jb", 7) != 0 || (str[7] != '\0' && str[7] != '/')) continue;
                if (str != raw) { signedSkipped++; continue; }   // a signed pointer: its discriminator is unknown
                char *to = NULL;
                if (asprintf(&to, "%s%s", ek_proc.jbroot, str + 7) < 0 || to == NULL) { failed++; continue; }
                if (!opened) {
                    opened = ek_writable(cf, sect->size, true);
                    if (!opened) { failed++; free(to); goto next_section; }
                }
                cf[k].str = to;
                cf[k].length = (long)strlen(to);
                changed++;
            }
            if (opened && wasConst) ek_writable(cf, sect->size, false);
        next_section:;
        }
    }
    const char *slash = strrchr(path, '/');
    ek_log("rootless: %s: %d /var/jb string(s) moved to the jbroot%s%.0d%s%.0d", slash ? slash + 1 : path, changed,
           signedSkipped ? ", signed and left: " : "", signedSkipped, failed ? ", failed: " : "", failed);
}

void ek_rootless_install(void)
{
    if (ek_proc.jbrootLen == 0) return;
    _dyld_register_func_for_add_image(ek_rootless_image);
}

// ---- libroot (opa334's API), answered for rootless code that finds no libroot.dylib ----

static char gLibrootHandle;   // the handle dlopen returns; dlsym and dlclose know it

static const char *ek_libroot_get_root_prefix(void) { return ""; }
static const char *ek_libroot_get_jbroot_prefix(void) { return ek_proc.jbroot; }

static const char *ek_libroot_get_boot_uuid(void)
{
    static char uuid[64];
    if (uuid[0] == '\0') {
        size_t len = sizeof(uuid);
        if (sysctlbyname("kern.bootsessionuuid", uuid, &len, NULL, 0) != 0) strlcpy(uuid, "00000000-0000-0000-0000-000000000000", sizeof(uuid));
    }
    return uuid;
}

static char *ek_libroot_jbrootpath(const char *path, char *resolved)
{
    if (path == NULL) return NULL;
    if (resolved == NULL && (resolved = malloc(PATH_MAX)) == NULL) return NULL;
    if (path[0] == '/') {
        // already in the jbroot (a path this API gave out before): leave it
        if (strncmp(path, ek_proc.jbroot, ek_proc.jbrootLen) == 0 && (path[ek_proc.jbrootLen] == '\0' || path[ek_proc.jbrootLen] == '/'))
            strlcpy(resolved, path, PATH_MAX);
        else
            snprintf(resolved, PATH_MAX, "%s%s", ek_proc.jbroot, path);
    } else {
        strlcpy(resolved, path, PATH_MAX);
    }
    return resolved;
}

static char *ek_libroot_rootfspath(const char *path, char *resolved)
{
    if (path == NULL) return NULL;
    if (resolved == NULL && (resolved = malloc(PATH_MAX)) == NULL) return NULL;
    size_t n = ek_proc.jbrootLen;
    if (path[0] == '/' && n && strncmp(path, ek_proc.jbroot, n) == 0 && (path[n] == '\0' || path[n] == '/'))
        strlcpy(resolved, path[n] ? path + n : "/", PATH_MAX);
    else
        strlcpy(resolved, path, PATH_MAX);
    return resolved;
}

void *ek_libroot_open(const char *path)
{
    if (path == NULL || ek_proc.jbrootLen == 0) return NULL;
    const char *base = strrchr(path, '/');
    if (strcmp(base ? base + 1 : path, "libroot.dylib") != 0) return NULL;
    char real[PATH_MAX];
    struct stat st;
    snprintf(real, sizeof(real), "%s/usr/lib/libroot.dylib", ek_proc.jbroot);
    if (stat(real, &st) == 0) return NULL;   // a real one is installed: dyld loads it
    static bool logged;
    if (!logged) { logged = true; ek_log("rootless: %s asked for; Escapist's libroot answers (jbroot = the real one)", path); }
    return &gLibrootHandle;
}

bool ek_libroot_is_handle(void *handle) { return handle == &gLibrootHandle; }

void *ek_libroot_sym(const char *symbol)
{
    static const struct { const char *name; void *fn; } syms[] = {
        { "libroot_get_root_prefix", (void *)ek_libroot_get_root_prefix },
        { "libroot_get_jbroot_prefix", (void *)ek_libroot_get_jbroot_prefix },
        { "libroot_get_boot_uuid", (void *)ek_libroot_get_boot_uuid },
        { "libroot_jbrootpath", (void *)ek_libroot_jbrootpath },
        { "libroot_rootfspath", (void *)ek_libroot_rootfspath },
    };
    if (symbol == NULL) return NULL;
    if (symbol[0] == '_') symbol++;
    for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++)
        if (strcmp(symbol, syms[i].name) == 0) return syms[i].fn;
    return NULL;
}
