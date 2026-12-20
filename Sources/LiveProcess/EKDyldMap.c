// Escapist — mapping guest code that lives in Escapist's container.
//
// The extension can read and write Escapist's folders (sandbox extensions from the kernel), but
// iOS refuses to map a file there executable ("file system sandbox blocked mmap()"): only files
// in the extension's own container may be mapped with PROT_EXEC. So dyld's mmap is caught with a
// hardware breakpoint (LiveContainer's handler in Tweaks/Dyld.m redirects it to
// jitless_hook_mmap, which calls ek_map_from_clone when the plain mapping fails). The file is
// cloned (APFS copy-on-write, no data copied) into the extension's own tmp/ek-exec, its code
// signature is registered on the clone, and the segment is mapped from the clone. dyld keeps its
// own descriptor for the original file, so paths, @loader_path and the image list are unchanged.
//
// Clones are named by device, inode, size and modification time, so every guest process shares
// them and a rewritten file (dpkg, re-signing) gets a new one. They are created under a unique
// name and renamed into place, so concurrent guests never see a half-made clone.
#include "EKGuest.h"
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <pthread/introspection.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/file.h>
#include <libkern/OSByteOrder.h>

// LiveContainer (dyld_bypass_validation.m, Tweaks/Dyld.m)
extern int (*orig_dyld_mmap)(int, int, void *);
extern void searchDyldFunctions(void);
extern mach_port_t excPort;
extern void *exception_handler(void *unused);
extern void *(*LCJitlessMmapFallback)(void *addr, size_t len, int prot, int flags, int fd, off_t offset);
extern void *__mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);

static char gCache[PATH_MAX];
static uint64_t gStub;
static pthread_introspection_hook_t gPreviousHook;
static int gMapped, gFailed;

// The LC_CODE_SIGNATURE of the slice that contains `mapOffset`.
static bool ek_signature_for(int fd, off_t mapOffset, fsignatures_t *sig)
{
    uint8_t head[4096];
    ssize_t n = pread(fd, head, sizeof(head), 0);
    if (n < (ssize_t)sizeof(struct mach_header_64)) return false;
    off_t slice = 0;
    uint32_t magic = *(uint32_t *)head;
    if (magic == FAT_MAGIC || magic == FAT_CIGAM || magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        bool swap = magic == FAT_CIGAM || magic == FAT_CIGAM_64, wide = magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64;
        uint32_t count = ((struct fat_header *)head)->nfat_arch;
        if (swap) count = OSSwapInt32(count);
        size_t entry = wide ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
        bool found = false;
        for (uint32_t i = 0; i < count && sizeof(struct fat_header) + (i + 1) * entry <= (size_t)n; i++) {
            const uint8_t *p = head + sizeof(struct fat_header) + i * entry;
            uint64_t off, size;
            if (wide) {
                const struct fat_arch_64 *a = (const void *)p;
                off = swap ? OSSwapInt64(a->offset) : a->offset;
                size = swap ? OSSwapInt64(a->size) : a->size;
            } else {
                const struct fat_arch *a = (const void *)p;
                off = swap ? OSSwapInt32(a->offset) : a->offset;
                size = swap ? OSSwapInt32(a->size) : a->size;
            }
            if ((uint64_t)mapOffset >= off && (uint64_t)mapOffset < off + size) { slice = (off_t)off; found = true; break; }
        }
        if (!found) return false;
    }
    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof(mh), slice) != (ssize_t)sizeof(mh) || mh.magic != MH_MAGIC_64) return false;
    if (mh.sizeofcmds == 0 || mh.sizeofcmds > 1024 * 1024) return false;
    uint8_t *cmds = malloc(mh.sizeofcmds);
    if (cmds == NULL) return false;
    bool ok = false;
    if (pread(fd, cmds, mh.sizeofcmds, slice + (off_t)sizeof(mh)) == (ssize_t)mh.sizeofcmds) {
        uint32_t at = 0;
        for (uint32_t i = 0; i < mh.ncmds && at + sizeof(struct load_command) <= mh.sizeofcmds; i++) {
            const struct load_command *lc = (const void *)(cmds + at);
            if (lc->cmdsize < sizeof(struct load_command) || at + lc->cmdsize > mh.sizeofcmds) break;
            if (lc->cmd == LC_CODE_SIGNATURE) {
                const struct linkedit_data_command *cs = (const void *)lc;
                memset(sig, 0, sizeof(*sig));
                sig->fs_file_start = slice;
                sig->fs_blob_start = (void *)(uintptr_t)cs->dataoff;
                sig->fs_blob_size = cs->datasize;
                ok = true;
                break;
            }
            at += lc->cmdsize;
        }
    }
    free(cmds);
    return ok;
}

static bool ek_copy_data(int from, int to)
{
    char buf[65536];
    off_t at = 0;
    for (;;) {
        ssize_t n = pread(from, buf, sizeof(buf), at);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        if (n == 0) return true;
        for (ssize_t done = 0; done < n;) {
            ssize_t w = write(to, buf + done, (size_t)(n - done));
            if (w < 0) { if (errno == EINTR) continue; return false; }
            done += w;
        }
        at += n;
    }
}

// Clones of files that were rewritten since (each dpkg install and each re-signing makes new ones)
// were never removed, and each kept its old data. Once per kernel boot, the first guest removes the
// clones made before that boot; the ones in use stay mapped, and any program loads again from a new
// clone. Clones made during this boot are never touched, so guests starting at the same time are safe.
void ek_dyld_prune_clones(double bootTime)
{
    if (gCache[0] == 0 || bootTime <= 0) return;
    char marker[PATH_MAX], seen[64] = "";
    snprintf(marker, sizeof(marker), "%s/.boot", gCache);
    int fd = open(marker, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return; }   // another guest is at it
    ssize_t n = pread(fd, seen, sizeof(seen) - 1, 0);
    seen[n > 0 ? n : 0] = 0;
    char now[64];
    snprintf(now, sizeof(now), "%.0f", bootTime);
    if (strcmp(seen, now) == 0) { close(fd); return; }
    DIR *d = opendir(gCache);
    int removed = 0;
    unsigned long long bytes = 0;
    int failures = d ? 0 : 1;
    if (d) {
        struct dirent *e;
        for (;;) {
            errno = 0;
            e = readdir(d);
            if (!e) { if (errno) failures++; break; }
            if (e->d_name[0] == '.' && strncmp(e->d_name, ".new-", 5) != 0) continue;
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%s/%s", gCache, e->d_name);
            struct stat st;
            if (lstat(p, &st) != 0) { if (errno != ENOENT) failures++; continue; }
            if (!S_ISREG(st.st_mode)) continue;
            if (st.st_birthtimespec.tv_sec >= (time_t)bootTime) continue;
            if (unlink(p) == 0) { removed++; bytes += (unsigned long long)st.st_size; }
            else if (errno != ENOENT) failures++;
        }
        closedir(d);
    }
    if (!failures && (ftruncate(fd, 0) || pwrite(fd, now, strlen(now), 0) != (ssize_t)strlen(now))) failures++;
    if (failures) ek_log("dyld: cache cleanup incomplete (%d errors)", failures);
    close(fd);
    if (removed) ek_log("dyld: removed %d code clone(s) from earlier runs (%.1f MB of files)", removed, bytes / 1048576.0);
}

// An open descriptor for the clone of `fd`'s file in the extension's container.
static int ek_clone_of(int fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    char clone[PATH_MAX];
    snprintf(clone, sizeof(clone), "%s/%llx-%llx-%llx-%lx.%09ld.bin", gCache, (unsigned long long)st.st_dev,
             (unsigned long long)st.st_ino, (unsigned long long)st.st_size, (long)st.st_mtimespec.tv_sec, st.st_mtimespec.tv_nsec);
    int cfd = open(clone, O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) return cfd;
    char temp[PATH_MAX];
    snprintf(temp, sizeof(temp), "%s/.new-%d-%08x", gCache, getpid(), arc4random());
    if (fclonefileat(fd, AT_FDCWD, temp, CLONE_NOOWNERCOPY) != 0) {
        int out = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
        bool ok = out >= 0 && ek_copy_data(fd, out);
        if (out >= 0) close(out);
        if (!ok) { unlink(temp); return -1; }
    }
    chmod(temp, 0500);
    if (rename(temp, clone) != 0) unlink(temp);   // another guest made it first
    return open(clone, O_RDONLY | O_CLOEXEC);
}

static void *ek_map_from_clone(void *addr, size_t len, int prot, int flags, int fd, off_t offset)
{
    int failure = errno;
    char path[PATH_MAX] = "?";
    fcntl(fd, F_GETPATH, path);
    int cfd = gCache[0] ? ek_clone_of(fd) : -1;
    if (cfd < 0) {
        int e = errno;
        if (gFailed++ < 20) ek_log("dyld: cannot clone %s into the extension's container: %s", path, strerror(e));
        errno = failure;
        return MAP_FAILED;
    }
    fsignatures_t sig;
    if (ek_signature_for(cfd, offset, &sig) && fcntl(cfd, F_ADDFILESIGS_RETURN, &sig) != 0) {
        int e = errno;
        if (gFailed++ < 20) ek_log("dyld: the code signature of %s was not accepted: %s", path, strerror(e));
    }
    void *map = __mmap(addr, len, prot, flags, cfd, offset);
    int e = errno;
    close(cfd);
    if (map == MAP_FAILED) {
        if (gFailed++ < 20) ek_log("dyld: mapping %s from its clone failed: %s", path, strerror(e));
        errno = failure;
        return MAP_FAILED;
    }
    gMapped++;
    return map;
}

static void ek_arm_thread(thread_t thread)
{
    arm_debug_state64_t ds;
    mach_msg_type_number_t n = ARM_DEBUG_STATE64_COUNT;
    if (thread_get_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&ds, &n) != KERN_SUCCESS) memset(&ds, 0, sizeof(ds));
    ds.__bvr[0] = gStub;
    ds.__bcr[0] = 0x1e5;   // enabled, EL0, all byte lanes
    thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)&ds, ARM_DEBUG_STATE64_COUNT);
}

static void ek_thread_hook(unsigned int event, pthread_t thread, void *addr, size_t size)
{
    if (event == PTHREAD_INTROSPECTION_THREAD_START) ek_arm_thread(pthread_mach_thread_np(thread));
    if (gPreviousHook) gPreviousHook(event, thread, addr, size);
}

uint64_t ek_dyld_map_stub(void) { return gStub; }

int ek_dyld_map_stats(int *failed)
{
    if (failed) *failed = gFailed;
    return gMapped;
}

// `home` is the extension's own container (read before the guest's environment replaces HOME).
void ek_dyld_map_install(const char *home)
{
    char real[PATH_MAX];
    if (home && realpath(home, real)) {
        snprintf(gCache, sizeof(gCache), "%s/tmp", real);
        mkdir(gCache, 0700);
        strlcat(gCache, "/ek-exec", sizeof(gCache));
        mkdir(gCache, 0700);
    }
    searchDyldFunctions();
    if (orig_dyld_mmap == NULL) { ek_log("dyld: mmap not found in dyld; programs outside the extension cannot be mapped"); return; }
    gStub = (uint64_t)orig_dyld_mmap;
    LCJitlessMmapFallback = ek_map_from_clone;
    if (excPort == MACH_PORT_NULL) {
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &excPort);
        mach_port_insert_right(mach_task_self(), excPort, excPort, MACH_MSG_TYPE_MAKE_SEND);
        pthread_t t;
        pthread_create(&t, NULL, exception_handler, NULL);
    }
    // every thread, now and later, stops at dyld's mmap
    kern_return_t kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT, excPort,
                                                (exception_behavior_t)(EXCEPTION_STATE | MACH_EXCEPTION_CODES), ARM_THREAD_STATE64);
    if (kr != KERN_SUCCESS) ek_log("dyld: task_set_exception_ports: %d", kr);
    gPreviousHook = pthread_introspection_hook_install(ek_thread_hook);
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) == KERN_SUCCESS) {
        for (mach_msg_type_number_t i = 0; i < count; i++) {
            ek_arm_thread(threads[i]);
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_t));
    }
}
