#include "KGVirtualFD.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

// Independently implemented from POSIX descriptor semantics. LinuxRunner's
// task/FD/pipe separation informed the design; no upstream code is incorporated.
typedef struct {
    atomic_uint references;
    int native;
} KGOpenDescription;
typedef struct {
    KGOpenDescription *description;
    int flags;
} KGFDSlot;
struct KGVirtualFDTable {
    pthread_mutex_t lock;
    size_t limit;
    KGFDSlot *slots;
};

static void kgRetain(KGOpenDescription *description) {
    if (description) atomic_fetch_add_explicit(&description->references, 1, memory_order_relaxed);
}
static void kgRelease(KGOpenDescription *description) {
    if (description && atomic_fetch_sub_explicit(&description->references, 1, memory_order_acq_rel) == 1) {
        int saved = errno;
        close(description->native);
        free(description);
        errno = saved;
    }
}
// Consumes native even on failure.
static KGOpenDescription *kgDescription(int native) {
    KGOpenDescription *description = calloc(1, sizeof(*description));
    if (!description) { int saved = errno; close(native); errno = saved; return NULL; }
    atomic_init(&description->references, 1);
    description->native = native;
    return description;
}
static int kgValid(KGVirtualFDTable *table, int fd) {
    return table && fd >= 0 && (size_t)fd < table->limit;
}
static KGOpenDescription *kgAcquire(KGVirtualFDTable *table, int fd) {
    if (!kgValid(table, fd)) { errno = EBADF; return NULL; }
    pthread_mutex_lock(&table->lock);
    KGOpenDescription *description = table->slots[fd].description;
    kgRetain(description);
    pthread_mutex_unlock(&table->lock);
    if (!description) errno = EBADF;
    return description;
}
static int kgVacant(KGVirtualFDTable *table, int minimum) {
    for (size_t i = (size_t)minimum; i < table->limit; i++)
        if (!table->slots[i].description) return (int)i;
    errno = EMFILE;
    return -1;
}
// Consumes a description and installs one slot, or releases it on failure.
static int kgInstall(KGVirtualFDTable *table, KGOpenDescription *description, int flags) {
    if (!description) return -1;
    if (!table) { errno = EINVAL; kgRelease(description); return -1; }
    pthread_mutex_lock(&table->lock);
    int fd = kgVacant(table, 0);
    if (fd >= 0) table->slots[fd] = (KGFDSlot){description, flags};
    pthread_mutex_unlock(&table->lock);
    if (fd < 0) kgRelease(description);
    return fd;
}

KGVirtualFDTable *KGVFDCreate(size_t limit) {
    if (!limit || limit > INT_MAX || limit > SIZE_MAX / sizeof(KGFDSlot)) { errno = EINVAL; return NULL; }
    KGVirtualFDTable *table = calloc(1, sizeof(*table));
    if (!table) return NULL;
    table->slots = calloc(limit, sizeof(*table->slots));
    if (!table->slots) { free(table); return NULL; }
    int error = pthread_mutex_init(&table->lock, NULL);
    if (error) { free(table->slots); free(table); errno = error; return NULL; }
    table->limit = limit;
    return table;
}
KGVirtualFDTable *KGVFDClone(KGVirtualFDTable *parent) {
    if (!parent) { errno = EINVAL; return NULL; }
    KGVirtualFDTable *child = KGVFDCreate(parent->limit);
    if (!child) return NULL;
    pthread_mutex_lock(&parent->lock);
    for (size_t i = 0; i < parent->limit; i++) {
        child->slots[i] = parent->slots[i];
        kgRetain(child->slots[i].description);
    }
    pthread_mutex_unlock(&parent->lock);
    return child;
}
void KGVFDDestroy(KGVirtualFDTable *table) {
    if (!table) return;
    for (size_t i = 0; i < table->limit; i++) kgRelease(table->slots[i].description);
    pthread_mutex_destroy(&table->lock);
    free(table->slots);
    free(table);
}
int KGVFDImport(KGVirtualFDTable *table, int hostFD, int flags) {
    if (!table || (flags & ~FD_CLOEXEC)) { errno = EINVAL; return -1; }
    int native = fcntl(hostFD, F_DUPFD_CLOEXEC, 3);
    if (native < 0) return -1;
    return kgInstall(table, kgDescription(native), flags);
}
int KGVFDExport(KGVirtualFDTable *table, int fd) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    int result = fcntl(description->native, F_DUPFD_CLOEXEC, 3);
    kgRelease(description);
    return result;
}
int KGVFDOpen(KGVirtualFDTable *table, const char *path, int flags, mode_t mode) {
    if (!table || !path) { errno = EINVAL; return -1; }
    int native = open(path, flags | O_CLOEXEC, mode);
    if (native < 0) return -1;
    return kgInstall(table, kgDescription(native), (flags & O_CLOEXEC) ? FD_CLOEXEC : 0);
}
int KGVFDClose(KGVirtualFDTable *table, int fd) {
    if (!kgValid(table, fd)) { errno = EBADF; return -1; }
    pthread_mutex_lock(&table->lock);
    KGOpenDescription *description = table->slots[fd].description;
    table->slots[fd] = (KGFDSlot){0};
    pthread_mutex_unlock(&table->lock);
    if (!description) { errno = EBADF; return -1; }
    kgRelease(description);
    return 0;
}
int KGVFDDup(KGVirtualFDTable *table, int fd, int minimum, int flags) {
    if (!table || minimum < 0 || (size_t)minimum >= table->limit || (flags & ~FD_CLOEXEC)) { errno = EINVAL; return -1; }
    if (!kgValid(table, fd)) { errno = EBADF; return -1; }
    pthread_mutex_lock(&table->lock);
    KGOpenDescription *description = table->slots[fd].description;
    int result = -1;
    if (!description) errno = EBADF;
    else {
        result = kgVacant(table, minimum);
        if (result >= 0) { kgRetain(description); table->slots[result] = (KGFDSlot){description, flags}; }
    }
    pthread_mutex_unlock(&table->lock);
    return result;
}
int KGVFDDup2(KGVirtualFDTable *table, int source, int target) {
    if (!kgValid(table, source) || !kgValid(table, target)) { errno = EBADF; return -1; }
    pthread_mutex_lock(&table->lock);
    KGOpenDescription *description = table->slots[source].description, *previous = NULL;
    if (description && source != target) {
        kgRetain(description);
        previous = table->slots[target].description;
        table->slots[target] = (KGFDSlot){description, 0};
    }
    pthread_mutex_unlock(&table->lock);
    kgRelease(previous);
    if (!description) { errno = EBADF; return -1; }
    return target;
}
int KGVFDGetFDFlags(KGVirtualFDTable *table, int fd) {
    if (!kgValid(table, fd)) { errno = EBADF; return -1; }
    pthread_mutex_lock(&table->lock);
    int result = table->slots[fd].description ? table->slots[fd].flags : -1;
    pthread_mutex_unlock(&table->lock);
    if (result < 0) errno = EBADF;
    return result;
}
int KGVFDSetFDFlags(KGVirtualFDTable *table, int fd, int flags) {
    if (flags & ~FD_CLOEXEC) { errno = EINVAL; return -1; }
    if (!kgValid(table, fd)) { errno = EBADF; return -1; }
    pthread_mutex_lock(&table->lock);
    int result = table->slots[fd].description ? 0 : -1;
    if (!result) table->slots[fd].flags = flags;
    pthread_mutex_unlock(&table->lock);
    if (result < 0) errno = EBADF;
    return result;
}
int KGVFDGetStatusFlags(KGVirtualFDTable *table, int fd) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    int result = fcntl(description->native, F_GETFL);
    kgRelease(description);
    return result;
}
int KGVFDSetStatusFlags(KGVirtualFDTable *table, int fd, int flags) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    int result = fcntl(description->native, F_SETFL, flags);
    kgRelease(description);
    return result;
}
void KGVFDCloseOnExec(KGVirtualFDTable *table) {
    if (!table) return;
    pthread_mutex_lock(&table->lock);
    for (size_t i = 0; i < table->limit; i++) if (table->slots[i].flags & FD_CLOEXEC) {
        KGOpenDescription *description = table->slots[i].description;
        table->slots[i] = (KGFDSlot){0};
        kgRelease(description);
    }
    pthread_mutex_unlock(&table->lock);
}
int KGVFDPipe(KGVirtualFDTable *table, int endpoints[2], int flags) {
    if (!table || !endpoints || (flags & ~(O_CLOEXEC | O_NONBLOCK))) { errno = EINVAL; return -1; }
    int native[2];
    if (pipe(native) < 0) return -1;
    int error = 0;
    for (int i = 0; i < 2; i++) {
        if (fcntl(native[i], F_SETFD, FD_CLOEXEC) < 0 ||
            ((flags & O_NONBLOCK) && fcntl(native[i], F_SETFL, O_NONBLOCK) < 0)) { error = errno; break; }
    }
    if (!error && fcntl(native[1], F_SETNOSIGPIPE, 1) < 0) error = errno;
    if (error) { close(native[0]); close(native[1]); errno = error; return -1; }
    KGOpenDescription *readEnd = kgDescription(native[0]);
    if (!readEnd) { error = errno; close(native[1]); errno = error; return -1; }
    KGOpenDescription *writeEnd = kgDescription(native[1]);
    if (!writeEnd) { kgRelease(readEnd); return -1; }
    pthread_mutex_lock(&table->lock);
    int a = kgVacant(table, 0), b = a < 0 ? -1 : kgVacant(table, a + 1);
    if (b >= 0) {
        int slotFlags = (flags & O_CLOEXEC) ? FD_CLOEXEC : 0;
        table->slots[a] = (KGFDSlot){readEnd, slotFlags};
        table->slots[b] = (KGFDSlot){writeEnd, slotFlags};
        endpoints[0] = a; endpoints[1] = b;
    }
    pthread_mutex_unlock(&table->lock);
    if (b < 0) { kgRelease(readEnd); kgRelease(writeEnd); return -1; }
    return 0;
}
ssize_t KGVFDRead(KGVirtualFDTable *table, int fd, void *buffer, size_t length) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    ssize_t result = read(description->native, buffer, length);
    kgRelease(description); return result;
}
ssize_t KGVFDWrite(KGVirtualFDTable *table, int fd, const void *buffer, size_t length) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    ssize_t result = write(description->native, buffer, length);
    kgRelease(description); return result;
}
off_t KGVFDSeek(KGVirtualFDTable *table, int fd, off_t offset, int whence) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    off_t result = lseek(description->native, offset, whence);
    kgRelease(description); return result;
}
int KGVFDStat(KGVirtualFDTable *table, int fd, struct stat *result) {
    KGOpenDescription *description = kgAcquire(table, fd);
    if (!description) return -1;
    int status = fstat(description->native, result);
    kgRelease(description); return status;
}
int KGVFDPoll(KGVirtualFDTable *table, struct pollfd *fds, nfds_t count, int timeout) {
    if (!table || (count && !fds)) { errno = EINVAL; return -1; }
    if (!count) return poll(NULL, 0, timeout);
    struct pollfd *native = calloc(count, sizeof(*native));
    KGOpenDescription **held = calloc(count, sizeof(*held));
    if (!native || !held) { free(native); free(held); errno = ENOMEM; return -1; }
    int invalid = 0;
    pthread_mutex_lock(&table->lock);
    for (nfds_t i = 0; i < count; i++) {
        fds[i].revents = 0;
        native[i].fd = -1; native[i].events = fds[i].events;
        if (fds[i].fd < 0) continue;
        if (kgValid(table, fds[i].fd)) held[i] = table->slots[fds[i].fd].description;
        kgRetain(held[i]);
        if (held[i]) native[i].fd = held[i]->native;
        else { fds[i].revents = POLLNVAL; invalid++; }
    }
    pthread_mutex_unlock(&table->lock);
    int result = poll(native, count, invalid ? 0 : timeout);
    int saved = errno;
    if (result >= 0) {
        result = invalid;
        for (nfds_t i = 0; i < count; i++) if (held[i]) {
            fds[i].revents = native[i].revents;
            if (fds[i].revents) result++;
        }
    }
    for (nfds_t i = 0; i < count; i++) kgRelease(held[i]);
    free(native); free(held); errno = saved;
    return result;
}
