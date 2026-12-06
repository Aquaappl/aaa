// Escapist — redirecting guest calls to the runtime by rewriting the symbol pointers (GOTs) of
// guest images: the main program, the jbroot's libraries, an app's frameworks, tweaks.
//
// All rebinds are collected first and applied in one pass per image (a sorted table, so the cost
// does not grow with the number of hooks), and again to every image loaded later. Images of the
// dyld shared cache are left alone: calls between system libraries do not go through symbol
// pointers there, and the runtime's own image is left alone so that it reaches the originals.
#include "EKGuest.h"
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif
#include "../../third_party/livecontainer/litehook/src/litehook.h"

extern const void *_dyld_get_shared_cache_range(size_t *length);

typedef struct { uintptr_t from; void *to; } ek_pair_t;

static ek_pair_t *gPairs;
static size_t gCount, gCap;
static bool gCommitted;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static const struct mach_header_64 *gSelf;

// function hooks (MSHookFunction): like a rebind, but not in the image that installed it
typedef struct { uintptr_t from; void *to; const void *except; } ek_fhook_t;
static ek_fhook_t *gFHooks;
static size_t gFCount;

static uintptr_t ek_strip(const void *p)
{
#if __has_feature(ptrauth_calls)
    return (uintptr_t)ptrauth_strip(p, ptrauth_key_function_pointer);
#else
    return (uintptr_t)p;
#endif
}

bool ek_in_shared_cache(const void *address)
{
    static uintptr_t start, end;
    if (start == 0) {
        size_t len = 0;
        const void *base = _dyld_get_shared_cache_range(&len);
        start = (uintptr_t)base;
        end = start + len;
    }
    uintptr_t a = (uintptr_t)address;
    return a >= start && a < end;
}

static int ek_pair_cmp(const void *a, const void *b)
{
    uintptr_t x = ((const ek_pair_t *)a)->from, y = ((const ek_pair_t *)b)->from;
    return x < y ? -1 : x > y ? 1 : 0;
}

void ek_rebind(void *replacee, void *replacement)
{
    if (replacee == NULL || replacement == NULL) return;
    pthread_mutex_lock(&gLock);
    if (gCount == gCap) {
        gCap = gCap ? gCap * 2 : 256;
        gPairs = realloc(gPairs, gCap * sizeof(*gPairs));
    }
    gPairs[gCount].from = ek_strip(replacee);
    gPairs[gCount].to = replacement;
    gCount++;
    if (gCommitted) qsort(gPairs, gCount, sizeof(*gPairs), ek_pair_cmp);
    pthread_mutex_unlock(&gLock);
}

static void *ek_lookup(uintptr_t v)
{
    size_t lo = 0, hi = gCount;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (gPairs[mid].from == v) return gPairs[mid].to;
        if (gPairs[mid].from < v) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

void ek_rebind_named(const char *name, void *replacement)
{
    void *f = dlsym(RTLD_DEFAULT, name);
    if (f) ek_rebind(f, replacement);
}

void *ek_rebind_map(void *fn)
{
    if (fn == NULL) return NULL;
    uintptr_t v = ek_strip(fn);
    void *to = ek_lookup(v);
    if (to) return to;
    for (size_t i = 0; i < gFCount; i++) if (gFHooks[i].from == v) return gFHooks[i].to;
    return fn;
}

static void ek_write_slot(void **slot, void *value, bool auth)
{
    bool revert = false;
    if (os_tpro_is_supported()) {
        os_thread_self_restrict_tpro_to_rw();
        revert = true;
    }
    vm_address_t page = (vm_address_t)slot & ~(vm_address_t)(vm_page_size - 1);
    vm_protect(mach_task_self(), page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
#if __has_feature(ptrauth_calls)
    if (auth) *slot = ptrauth_auth_and_resign(value, ptrauth_key_function_pointer, 0, ptrauth_key_process_independent_code, slot);
    else *slot = ptrauth_strip(value, ptrauth_key_function_pointer);
#else
    (void)auth;
    *slot = value;
#endif
    if (revert) os_thread_self_restrict_tpro_to_ro();
}

// Calls `fn` for every symbol pointer section of `mh`.
static void ek_each_pointer_section(const struct mach_header_64 *mh, void (*fn)(const struct mach_header_64 *, const struct section_64 *, void *), void *ctx)
{
    const struct load_command *lc = (const void *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const void *)lc;
        if (strncmp(seg->segname, "__DATA", 6) != 0 && strncmp(seg->segname, "__AUTH", 6) != 0) continue;
        const struct section_64 *sec = (const void *)(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; j++) {
            uint32_t type = sec[j].flags & SECTION_TYPE;
            if (type == S_NON_LAZY_SYMBOL_POINTERS || type == S_LAZY_SYMBOL_POINTERS) fn(mh, &sec[j], ctx);
        }
    }
}

static void ek_apply_section(const struct mach_header_64 *mh, const struct section_64 *sec, void *ctx)
{
    (void)ctx;
    unsigned long size = 0;
    char segname[17] = { 0 }, sectname[17] = { 0 };
    memcpy(segname, sec->segname, 16);
    memcpy(sectname, sec->sectname, 16);
    void **slots = (void **)getsectiondata(mh, segname, sectname, &size);
    if (slots == NULL) return;
    bool auth = strcmp(sectname, "__auth_got") == 0;
    for (unsigned long i = 0; i < size / sizeof(void *); i++) {
        void *v = slots[i];
        if (v == NULL) continue;
        uintptr_t s = ek_strip(v);
        void *to = ek_lookup(s);
        if (to == NULL) {
            for (size_t k = 0; k < gFCount; k++) {
                if (gFHooks[k].from == s && (const void *)mh != gFHooks[k].except) { to = gFHooks[k].to; break; }
            }
        }
        if (to && ek_strip(to) != s) ek_write_slot(&slots[i], to, auth);
    }
}

static bool ek_should_patch(const struct mach_header *mh)
{
    if (mh == NULL || (const void *)mh == (const void *)gSelf) return false;
    if (ek_in_shared_cache(mh)) return false;
    return true;
}

static void ek_image_added(const struct mach_header *mh, intptr_t slide)
{
    (void)slide;
    if (!ek_should_patch(mh)) return;
    pthread_mutex_lock(&gLock);
    ek_each_pointer_section((const struct mach_header_64 *)mh, ek_apply_section, NULL);
    pthread_mutex_unlock(&gLock);
}

void ek_rebind_commit(void)
{
    Dl_info info;
    if (dladdr((const void *)ek_rebind_commit, &info)) gSelf = info.dli_fbase;
    pthread_mutex_lock(&gLock);
    qsort(gPairs, gCount, sizeof(*gPairs), ek_pair_cmp);
    bool first = !gCommitted;
    gCommitted = true;
    pthread_mutex_unlock(&gLock);
    if (first) {
        _dyld_register_func_for_add_image(ek_image_added);   // also runs for the images already loaded
    } else {
        for (uint32_t i = 0; i < _dyld_image_count(); i++) ek_image_added(_dyld_get_image_header(i), 0);
    }
}

void ek_rebind_function_hook(void *target, void *replacement, const void *exceptIn)
{
    pthread_mutex_lock(&gLock);
    gFHooks = realloc(gFHooks, (gFCount + 1) * sizeof(*gFHooks));
    gFHooks[gFCount].from = ek_strip(target);
    gFHooks[gFCount].to = replacement;
    gFHooks[gFCount].except = exceptIn;
    gFCount++;
    pthread_mutex_unlock(&gLock);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!ek_should_patch(mh) || (const void *)mh == exceptIn) continue;
        pthread_mutex_lock(&gLock);
        ek_each_pointer_section((const struct mach_header_64 *)mh, ek_apply_section, NULL);
        pthread_mutex_unlock(&gLock);
    }
}
