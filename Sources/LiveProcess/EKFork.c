// Escapist — fork() for guests.
//
// An app extension cannot fork. The child of fork() is therefore run inside the calling process
// itself: the kernel reserves a pid for it, everything the child could change is recorded, and
// fork() returns 0. What a fork() child almost always does next — exec*() or posix_spawn() and
// _exit() — goes through the runtime: exec starts the child for real in a new process (the kernel
// hands it the reserved pid), _exit reports its status. Then the process is put back exactly as it
// was at fork() and fork() returns the child's pid, as in the parent:
//
//   - memory: every private writable region is copied (copy-on-write) at fork() and the pages
//     that changed are copied back, on a separate stack;
//   - descriptors, the working directory, umask, signal handlers and mask are saved and restored;
//   - the other threads are suspended while the child runs (a real child has none) and threads
//     the child started are ended; libSystem's fork locks are held across the copy so that no
//     suspended thread holds the allocator's locks.
//
// Children nest (a child may fork again). A child that writes more into a pipe than the pipe
// holds, while the reading end is open in this same process, would wait for a reader that cannot
// run yet: its pipe writes are spooled and, once the child is over, fed to the pipe by the pump —
// one thread per process with its stack and queue in memory the snapshots leave alone, using only
// raw system calls, that is never suspended for a later child. (A later child is often the reader:
// dpkg-deb forks one child that writes the package into a pipe and a second that reads it.)
//
// A child that does not exec and would wait in read() on an empty pipe may be waiting for the
// parent (dpkg-deb -b: the compressing child reads what tar writes, and tar waits for the file
// names the parent writes after the fork). Such a child is parked: its memory image, descriptors,
// working directory and signal state are put aside and the parent runs on as if the child were
// running alongside. When the parent waits for a child (or reads an empty pipe itself, or exits),
// the parked child is resumed in its place — the parent's state is put aside as at a fork — and
// runs to its end; then the parent goes on. Only children of the real process (not nested ones)
// that have started no threads are parked, and a resumed child is not parked again.
#include "EKGuest.h"
#include <poll.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include "EKProcInfo.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/semaphore.h>

#define EK_TAG_META  VM_MAKE_TAG(250)
#define EK_TAG_SNAP  VM_MAKE_TAG(251)
#define EK_TAG_STACK VM_MAKE_TAG(252)
#define EK_TAG_SPOOL VM_MAKE_TAG(253)

#define EK_MAX_REGIONS 16384
#define EK_MAX_FDS     2048
#define EK_MAX_THREADS 512
#define EK_ALT_STACK   (512 * 1024)

typedef struct { uint64_t r[23]; } ek_ctx_t;
extern int ek_ctx_save(ek_ctx_t *ctx) __attribute__((returns_twice));
extern void ek_ctx_restore(ek_ctx_t *ctx, int value) __attribute__((noreturn));
extern void ek_call_on_stack(void *top, void (*fn)(void *), void *arg) __attribute__((noreturn));

typedef struct { vm_address_t addr; vm_size_t size; vm_address_t copy; } ek_region_t;
typedef struct { int fd; int backup; int flags; } ek_fdsave_t;

typedef struct ek_spool {
    int fd;                 // a dup of the pipe's write end
    size_t len, cap;
    uint8_t *data;          // EK_TAG_SPOOL memory
} ek_spool_t;

// ---- the pipe pump ----
#define EK_PUMP_JOBS  256
#define EK_PUMP_STACK (64 * 1024)
typedef struct {
    volatile int state;     // 0 free, 1 queued, 2 written
    int fd;
    dev_t dev;
    ino_t ino;
    uint8_t *data;
    size_t len, cap;
} ek_job_t;
typedef struct {
    semaphore_t sem;
    volatile uint32_t head, tail;
    ek_job_t jobs[EK_PUMP_JOBS];
} ek_pump_t;
static ek_pump_t *gPump;            // EK_TAG_SPOOL memory
static thread_act_t gPumpThread;
extern long ek_raw_write(int fd, const void *buf, size_t len);
extern long ek_raw_close(int fd);
extern long ek_raw_read(int fd, void *buf, size_t len);
extern kern_return_t ek_raw_semaphore_wait(semaphore_t sem);

struct ek_parked;

// ---- the pipe relay: a parked child's pipe keeps flowing ----
// A parked child does not read the pipe it waits on, so the program writing it (tar in dpkg-deb -b)
// stops when the pipe is full, and the parent, which feeds that program, stops too: the parent
// never gets to wait, and the child never runs (Felicity Pro's conversion hung, build e12f17bbb74d).
// While the child is parked the relay thread reads that pipe into memory; when the child is
// resumed it reads a new pipe that the relay fills with what it kept, then with the rest.
#define EK_RELAY_CAP   (768ULL * 1024 * 1024)   // reserved, touched only as data comes
#define EK_RELAY_STACK (64 * 1024)
typedef struct {
    semaphore_t sem;
    volatile int state;     // 0 idle, 1 relaying, 2 done
    int in;                 // the parked child's copy of the pipe's read end
    volatile int out;       // the resumed child's new pipe (write end), -1 until then
    volatile int eof;
    volatile size_t len, sent;
    volatile size_t total;
    uint8_t *buf;
    size_t cap;
} ek_relay_t;
static ek_relay_t *gRelay;          // EK_TAG_SPOOL memory
static thread_act_t gRelayThread;
static bool ek_helper_thread(thread_act_t t) { return t == gPumpThread || t == gRelayThread; }

typedef struct ek_level {
    struct ek_level *prev;
    pid_t child;
    bool resumed;               // the child is a parked one, resumed
    struct ek_parked *parked;   // that child
    ek_ctx_t ctx;
    vm_size_t metaSize;
    void *altstack;
    // memory
    size_t nregions;
    ek_region_t regions[EK_MAX_REGIONS];
    mach_port_name_t receivers[256];
    int receiverCount, endCount;
    mach_port_name_t endReceivers[256];
    // threads
    mach_msg_type_number_t nthreads;
    thread_act_t threads[EK_MAX_THREADS];
    // descriptors
    int nfds;
    ek_fdsave_t fds[EK_MAX_FDS];
    int nkeep;
    int keep[EK_MAX_FDS];   // open at fork, not restorable (guarded, kqueues…): left alone
    int cwdfd;
    mode_t umask;
    sigset_t mask;
    struct sigaction sa[NSIG];
    // pipe spooling
    int nspools;
    ek_spool_t spools[16];
    // scratch for the memory restore (must not live in memory being restored)
    char vecA[16384], vecB[16384];
} ek_level_t;

static ek_level_t *gTop;
static void (*pPrepare)(void), (*pParent)(void);

// A parked child. In EK_TAG_META memory, which the snapshots leave alone.
typedef struct ek_parked {
    struct ek_parked *next;
    pid_t pid;
    vm_size_t size;
    ek_ctx_t ctx;
    int nfds;
    ek_fdsave_t fds[EK_MAX_FDS];   // fd, its duplicate (held while parked), descriptor flags
    int relayed;                   // index in fds[] of the pipe the relay keeps flowing, or -1
    int cwdfd;
    mode_t umask;
    sigset_t mask;
    struct sigaction sa[NSIG];
    size_t nregions;
    ek_region_t regions[];         // the child's memory: addr, size, copy
} ek_parked_t;

// Set up before any fork, so the pointer is the same in every memory image.
typedef struct { ek_parked_t *head; } ek_registry_t;
static ek_registry_t *gReg;

static bool ek_parked_owns(int fd)
{
    if (gReg == NULL) return false;
    for (ek_parked_t *P = gReg->head; P; P = P->next) {
        if (P->cwdfd == fd) return true;
        for (int i = 0; i < P->nfds; i++) if (P->fds[i].backup == fd) return true;
    }
    return false;
}

bool ek_forking(void) { return gTop != NULL; }

/// The program's main returned: in an emulated child that is the child's exit.
void ek_main_returned(int status) __attribute__((noreturn));
void ek_main_returned(int status)
{
    if (gTop) {
        fflush(NULL);
        ek_fork_child_done(false, W_EXITCODE(status & 0xff, 0));
    }
    ek_exit_process(status);
}

// ---- descriptors ----

static bool ek_fd_restorable(int pid, int fd, uint32_t type)
{
    int flavor;
    switch (type) {
        case EK_PROX_FDTYPE_VNODE:  flavor = EK_PROC_PIDFDVNODEINFO; break;
        case EK_PROX_FDTYPE_SOCKET: flavor = EK_PROC_PIDFDSOCKETINFO; break;
        case EK_PROX_FDTYPE_PIPE:   flavor = EK_PROC_PIDFDPIPEINFO; break;
        case EK_PROX_FDTYPE_PSHM:   flavor = EK_PROC_PIDFDPSHMINFO; break;
        default: return false;   // kqueues, semaphores, others: not ours to juggle
    }
    // every flavor's structure starts with a proc_fileinfo
    uint64_t buf[1024];
    int n = proc_pidfdinfo(pid, fd, flavor, buf, (int)sizeof(buf));
    if (n <= 0) return false;
    struct proc_fileinfo *fi = (struct proc_fileinfo *)buf;
    return (fi->fi_status & EK_PROC_FP_GUARDED) == 0;
}

static int ek_list_fds(struct proc_fdinfo *buf, int max)
{
    int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, buf, max * (int)sizeof(struct proc_fdinfo));
    return n > 0 ? n / (int)sizeof(struct proc_fdinfo) : 0;
}

static int gBackupBase = 1024;

static bool ek_pump_holds(int fd);

static void ek_save_fds(ek_level_t *L)
{
    static struct proc_fdinfo list[EK_MAX_FDS];
    int n = ek_list_fds(list, EK_MAX_FDS);
    int pid = getpid();
    L->nfds = 0;
    L->nkeep = 0;
    for (int i = 0; i < n; i++) {
        int fd = list[i].proc_fd;
        // the pump's descriptors are not the child's to change, and must stay open throughout
        if (ek_pump_holds(fd) || ek_parked_owns(fd) || !ek_fd_restorable(pid, fd, list[i].proc_fdtype)) {
            if (L->nkeep < EK_MAX_FDS) L->keep[L->nkeep++] = fd;
            continue;
        }
        int b = fcntl(fd, F_DUPFD_CLOEXEC, gBackupBase);
        if (b < 0) {
            if (L->nkeep < EK_MAX_FDS) L->keep[L->nkeep++] = fd;
            continue;
        }
        if (L->nfds < EK_MAX_FDS) {
            L->fds[L->nfds].fd = fd;
            L->fds[L->nfds].backup = b;
            L->fds[L->nfds].flags = fcntl(fd, F_GETFD);
            L->nfds++;
        } else {
            close(b);
        }
    }
}

static bool ek_level_owns(ek_level_t *L, int fd)
{
    for (int i = 0; i < L->nfds; i++) if (L->fds[i].backup == fd) return true;
    for (int i = 0; i < L->nkeep; i++) if (L->keep[i] == fd) return true;
    for (int i = 0; i < L->nspools; i++) if (L->spools[i].fd == fd) return true;
    if (fd == L->cwdfd) return true;
    if (ek_parked_owns(fd)) return true;
    return false;
}

static void ek_restore_fds(ek_level_t *L)
{
    static struct proc_fdinfo list[EK_MAX_FDS];
    int n = ek_list_fds(list, EK_MAX_FDS);
    int pid = getpid();
    for (int i = 0; i < n; i++) {
        int fd = list[i].proc_fd;
        if (ek_level_owns(L, fd)) continue;
        // an outer level's backups stay (they were open at this fork too, so they are in fds[])
        if (!ek_fd_restorable(pid, fd, list[i].proc_fdtype)) {
            // created by the child and not safe to close (guarded or a kqueue): leave it
            bool known = false;
            for (int k = 0; k < L->nfds; k++) if (L->fds[k].fd == fd) { known = true; break; }
            if (!known) continue;
        }
        close(fd);
    }
    for (int i = 0; i < L->nfds; i++) {
        dup2(L->fds[i].backup, L->fds[i].fd);
        fcntl(L->fds[i].fd, F_SETFD, L->fds[i].flags);
        close(L->fds[i].backup);
    }
}

// ---- threads ----

static void ek_suspend_threads(ek_level_t *L)
{
    thread_act_array_t list = NULL;
    mach_msg_type_number_t count = 0;
    L->nthreads = 0;
    if (task_threads(mach_task_self(), &list, &count) != KERN_SUCCESS) return;
    thread_act_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (list[i] == self || ek_helper_thread(list[i]) || L->nthreads >= EK_MAX_THREADS) {
            mach_port_deallocate(mach_task_self(), list[i]);
            continue;
        }
        if (thread_suspend(list[i]) == KERN_SUCCESS) L->threads[L->nthreads++] = list[i];
        else mach_port_deallocate(mach_task_self(), list[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_act_t));
}

static void ek_resume_threads(ek_level_t *L)
{
    // threads the child started do not exist in the parent
    thread_act_array_t list = NULL;
    mach_msg_type_number_t count = 0;
    thread_act_t self = mach_thread_self();
    if (task_threads(mach_task_self(), &list, &count) == KERN_SUCCESS) {
        for (mach_msg_type_number_t i = 0; i < count; i++) {
            bool known = list[i] == self || ek_helper_thread(list[i]);
            for (mach_msg_type_number_t k = 0; !known && k < L->nthreads; k++) known = L->threads[k] == list[i];
            if (!known) thread_terminate(list[i]);
            mach_port_deallocate(mach_task_self(), list[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_act_t));
    }
    mach_port_deallocate(mach_task_self(), self);
    for (mach_msg_type_number_t k = 0; k < L->nthreads; k++) {
        thread_resume(L->threads[k]);
        mach_port_deallocate(mach_task_self(), L->threads[k]);
    }
    L->nthreads = 0;
}

// Only inspect rights. A new receiver may belong to libdispatch itself and must never
// be destroyed just because its name appeared while the simulated child was running.
static int ek_receivers(mach_port_name_t *out, size_t limit)
{
    mach_port_name_array_t names;
    mach_port_type_array_t types;
    mach_msg_type_number_t n, m;
    kern_return_t kr = mach_port_names(mach_task_self(), &names, &n, &types, &m);
    if (kr != KERN_SUCCESS) return -(int)kr;
    size_t count = 0;
    for (unsigned i = 0; i < MIN(n, m); i++) {
        if (types[i] & (MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_PORT_SET)) {
            if (count < limit) out[count] = names[i];
            count++;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)names, n * sizeof(*names));
    vm_deallocate(mach_task_self(), (vm_address_t)types, m * sizeof(*types));
    return count > limit ? -KERN_RESOURCE_SHORTAGE : (int)count;
}

static int ek_missing(const mach_port_name_t *a, int n, const mach_port_name_t *b, int m, char *buf, size_t len)
{
    int count = 0;
    for (int i = 0; i < n; i++) {
        int j = 0;
        while (j < m && b[j] != a[i]) j++;
        if (j < m) continue;
        if (count++ < 8) snprintf(buf + strlen(buf), len - strlen(buf), " %x", a[i]);
    }
    return count;
}

static void ek_check_receivers(ek_level_t *L)
{
    static unsigned reported;
    mach_port_name_t *now = L->endReceivers;
    int n = L->receiverCount, m = L->endCount;
    char lost[96] = "", added[96] = "";
    int gone = 0, made = 0;
    if (n >= 0 && m >= 0) {
        gone = ek_missing(L->receivers, n, now, m, lost, sizeof(lost));
        made = ek_missing(now, m, L->receivers, n, added, sizeof(added));
    }
    unsigned kind = n < 0 || m < 0 ? 1 : gone ? 2 : made ? 4 : 8;
    if (reported & kind) return;
    reported |= kind;
    ek_log("fork: child %d receive/set %d -> %d (negative = -kr), lost %d[%s] new %d[%s]",
           L->child, n, m, gone, lost, made, added);
}

// ---- memory ----

static bool ek_tag_ours(unsigned tag)
{
    return tag >= 250 && tag <= 253;
}

static void ek_snapshot(ek_level_t *L)
{
    L->nregions = 0;
    vm_address_t addr = 0;
    natural_t depth = 0;
    for (;;) {
        vm_size_t size = 0;
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (vm_region_recurse_64(mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &cnt) != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        bool take = (info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)
                 && !ek_tag_ours(info.user_tag) && info.user_tag != VM_MEMORY_IOKIT
                 && (info.share_mode == SM_PRIVATE || info.share_mode == SM_COW || info.share_mode == SM_PRIVATE_ALIASED);
        if (take && L->nregions < EK_MAX_REGIONS) {
            vm_address_t copy = 0;
            if (vm_allocate(mach_task_self(), &copy, size, VM_FLAGS_ANYWHERE | EK_TAG_SNAP) == KERN_SUCCESS) {
                if (vm_copy(mach_task_self(), addr, size, copy) == KERN_SUCCESS) {
                    L->regions[L->nregions].addr = addr;
                    L->regions[L->nregions].size = size;
                    L->regions[L->nregions].copy = copy;
                    L->nregions++;
                } else {
                    vm_deallocate(mach_task_self(), copy, size);
                }
            }
        }
        addr += size;
    }
}

static void ek_restore_memory(ek_level_t *L)
{
    char *vecA = L->vecA, *vecB = L->vecB;
    vm_size_t page = vm_page_size;
    for (size_t i = 0; i < L->nregions; i++) {
        ek_region_t *r = &L->regions[i];
        for (vm_size_t off = 0; off < r->size;) {
            vm_size_t chunk = MIN(r->size - off, (vm_size_t)sizeof(L->vecA) * page);
            size_t pages = chunk / page;
            bool haveVec = mincore((void *)(r->addr + off), chunk, vecA) == 0 && mincore((void *)(r->copy + off), chunk, vecB) == 0;
            for (size_t p = 0; p < pages; p++) {
                if (haveVec && vecA[p] == 0 && vecB[p] == 0) continue;
                void *dst = (void *)(r->addr + off + p * page);
                const void *src = (const void *)(r->copy + off + p * page);
                if (memcmp(dst, src, page) != 0) memcpy(dst, src, page);
            }
            off += chunk;
        }
    }
}

static void ek_free_snapshot(ek_level_t *L)
{
    for (size_t i = 0; i < L->nregions; i++) vm_deallocate(mach_task_self(), L->regions[i].copy, L->regions[i].size);
    L->nregions = 0;
}

// ---- the child ends ----

static void ek_restore_and_jump(void *arg)
{
    ek_level_t *L = arg;
    ek_restore_memory(L);
    ek_ctx_restore(&L->ctx, 1);
}

static void ek_back_to_parent(ek_level_t *L) __attribute__((noreturn));

void ek_fork_child_done(bool exec, int status)
{
    ek_level_t *L = gTop;
    if (L == NULL) _exit(WEXITSTATUS(status));
    if (!exec) {
        CFMutableDictionaryRef d = ek_dict_new();
        ek_dict_set_int(d, "pid", L->child);
        ek_dict_set_int(d, "status", status);
        ek_call0(EK_OP_CHILD_EXIT, d, NULL);
        CFRelease(d);
    }
    ek_back_to_parent(L);
}

static void ek_back_to_parent(ek_level_t *L)
{
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, NULL);
    // threads the child started must not run while memory is put back
    thread_act_array_t list = NULL;
    mach_msg_type_number_t count = 0;
    thread_act_t self = mach_thread_self();
    if (task_threads(mach_task_self(), &list, &count) == KERN_SUCCESS) {
        for (mach_msg_type_number_t i = 0; i < count; i++) {
            bool known = list[i] == self || ek_helper_thread(list[i]);
            for (mach_msg_type_number_t k = 0; !known && k < L->nthreads; k++) known = L->threads[k] == list[i];
            if (!known) thread_suspend(list[i]);
            mach_port_deallocate(mach_task_self(), list[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_act_t));
    }
    mach_port_deallocate(mach_task_self(), self);
    L->endCount = ek_receivers(L->endReceivers, 256);
    ek_call_on_stack((uint8_t *)L->altstack + EK_ALT_STACK - 64, ek_restore_and_jump, L);
}

static void ek_pump_main(ek_pump_t *P)
{
    // no libc here: no thread-local storage on this thread
    for (;;) {
        while (P->head == __atomic_load_n(&P->tail, __ATOMIC_ACQUIRE)) ek_raw_semaphore_wait(P->sem);
        ek_job_t *j = &P->jobs[P->head % EK_PUMP_JOBS];
        size_t off = 0;
        while (off < j->len) {
            long n = ek_raw_write(j->fd, j->data + off, j->len - off);
            if (n == -EINTR) continue;
            if (n <= 0) break;   // the reader went away
            off += (size_t)n;
        }
        ek_raw_close(j->fd);
        __atomic_store_n(&j->state, 2, __ATOMIC_RELEASE);
        __atomic_store_n(&P->head, P->head + 1, __ATOMIC_RELEASE);
    }
}

static bool ek_pump_start(void)
{
    if (gPump) return true;
    vm_address_t mem = 0;
    vm_size_t size = round_page(sizeof(ek_pump_t)) + EK_PUMP_STACK;
    if (vm_allocate(mach_task_self(), &mem, size, VM_FLAGS_ANYWHERE | EK_TAG_SPOOL) != KERN_SUCCESS) return false;
    ek_pump_t *P = (ek_pump_t *)mem;
    if (semaphore_create(mach_task_self(), &P->sem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), mem, size);
        return false;
    }
    arm_thread_state64_t ts;
    memset(&ts, 0, sizeof(ts));
    uint64_t top = (mem + size - 64) & ~15ULL;
    __darwin_arm_thread_state64_set_sp(ts, top);
    __darwin_arm_thread_state64_set_pc_fptr(ts, (void *)ek_pump_main);
    ts.__x[0] = (uint64_t)P;
    // a pipe whose reader is gone must not kill the process: the new thread starts with SIGPIPE
    // blocked (a thread takes the creating thread's signal mask), so the write just fails
    sigset_t pipe, old;
    sigemptyset(&pipe);
    sigaddset(&pipe, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe, &old);
    thread_act_t t = MACH_PORT_NULL;
    kern_return_t kr = thread_create_running(mach_task_self(), ARM_THREAD_STATE64, (thread_state_t)&ts, ARM_THREAD_STATE64_COUNT, &t);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (kr != KERN_SUCCESS) {
        semaphore_destroy(mach_task_self(), P->sem);
        vm_deallocate(mach_task_self(), mem, size);
        ek_log("fork: the pipe pump could not start: %d", kr);
        return false;
    }
    gPumpThread = t;
    gPump = P;
    return true;
}

static void ek_relay_main(ek_relay_t *R)
{
    // no libc here (see the pump)
    for (;;) {
        while (__atomic_load_n(&R->state, __ATOMIC_ACQUIRE) != 1) ek_raw_semaphore_wait(R->sem);
        for (;;) {
            int out = __atomic_load_n(&R->out, __ATOMIC_ACQUIRE);
            if (out >= 0 && R->sent < R->len) {
                long n = ek_raw_write(out, R->buf + R->sent, R->len - R->sent);
                if (n == -EINTR) continue;
                if (n <= 0) break;   // the child went away
                R->sent += (size_t)n;
                continue;
            }
            if (out >= 0 && R->sent == R->len) { R->len = 0; R->sent = 0; }
            if (R->eof) {
                if (out >= 0) break;
                ek_raw_semaphore_wait(R->sem);
                continue;
            }
            if (R->len >= R->cap) { ek_raw_semaphore_wait(R->sem); continue; }   // full: the writer waits
            size_t room = R->cap - R->len;
            if (room > 65536) room = 65536;
            long n = ek_raw_read(R->in, R->buf + R->len, room);
            if (n == -EINTR) continue;
            if (n <= 0) { R->eof = 1; continue; }
            R->len += (size_t)n;
            R->total += (size_t)n;
        }
        int out = __atomic_load_n(&R->out, __ATOMIC_ACQUIRE);
        if (out >= 0) ek_raw_close(out);
        ek_raw_close(R->in);
        __atomic_store_n(&R->state, 2, __ATOMIC_RELEASE);
    }
}

static bool ek_relay_start(void)
{
    if (gRelay) return true;
    vm_address_t mem = 0, buf = 0;
    vm_size_t size = round_page(sizeof(ek_relay_t)) + EK_RELAY_STACK;
    if (vm_allocate(mach_task_self(), &mem, size, VM_FLAGS_ANYWHERE | EK_TAG_SPOOL) != KERN_SUCCESS) return false;
    if (vm_allocate(mach_task_self(), &buf, EK_RELAY_CAP, VM_FLAGS_ANYWHERE | EK_TAG_SPOOL) != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), mem, size);
        return false;
    }
    ek_relay_t *R = (ek_relay_t *)mem;
    R->buf = (uint8_t *)buf;
    R->cap = EK_RELAY_CAP;
    R->in = R->out = -1;
    if (semaphore_create(mach_task_self(), &R->sem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS) {
        vm_deallocate(mach_task_self(), buf, EK_RELAY_CAP);
        vm_deallocate(mach_task_self(), mem, size);
        return false;
    }
    arm_thread_state64_t ts;
    memset(&ts, 0, sizeof(ts));
    uint64_t top = (mem + size - 64) & ~15ULL;
    __darwin_arm_thread_state64_set_sp(ts, top);
    __darwin_arm_thread_state64_set_pc_fptr(ts, (void *)ek_relay_main);
    ts.__x[0] = (uint64_t)R;
    sigset_t pipe, old;
    sigemptyset(&pipe);
    sigaddset(&pipe, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe, &old);
    thread_act_t t = MACH_PORT_NULL;
    kern_return_t kr = thread_create_running(mach_task_self(), ARM_THREAD_STATE64, (thread_state_t)&ts, ARM_THREAD_STATE64_COUNT, &t);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (kr != KERN_SUCCESS) {
        semaphore_destroy(mach_task_self(), R->sem);
        vm_deallocate(mach_task_self(), buf, EK_RELAY_CAP);
        vm_deallocate(mach_task_self(), mem, size);
        ek_log("fork: the pipe relay could not start: %d", kr);
        return false;
    }
    gRelayThread = t;
    gRelay = R;
    return true;
}

// Frees the buffers of jobs the pump has finished.
static void ek_pump_reclaim(void)
{
    if (gPump == NULL) return;
    for (int i = 0; i < EK_PUMP_JOBS; i++) {
        ek_job_t *j = &gPump->jobs[i];
        if (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) == 2) {
            vm_deallocate(mach_task_self(), (vm_address_t)j->data, j->cap);
            j->data = NULL;
            __atomic_store_n(&j->state, 0, __ATOMIC_RELEASE);
        }
    }
}

static bool ek_pump_holds(int fd)
{
    if (gRelay && __atomic_load_n(&gRelay->state, __ATOMIC_ACQUIRE) == 1 && fd >= 0 && (fd == gRelay->in || fd == gRelay->out)) return true;
    if (gPump == NULL) return false;
    for (int i = 0; i < EK_PUMP_JOBS; i++) {
        ek_job_t *j = &gPump->jobs[i];
        if (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) == 1 && j->fd == fd) return true;
    }
    return false;
}

// Is the pump still to write into this pipe? (Later writes must wait behind it.)
static bool ek_pump_busy(dev_t dev, ino_t ino)
{
    if (gPump == NULL) return false;
    for (int i = 0; i < EK_PUMP_JOBS; i++) {
        ek_job_t *j = &gPump->jobs[i];
        if (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) == 1 && j->dev == dev && j->ino == ino) return true;
    }
    return false;
}

static void ek_pump_enqueue(ek_spool_t *s)
{
    struct stat st;
    if (fstat(s->fd, &st) != 0) memset(&st, 0, sizeof(st));
    ek_pump_reclaim();
    if (!ek_pump_start()) {
        // no pump: write it here (the reader may be a later child, but this is the best left)
        size_t off = 0;
        while (off < s->len) {
            ssize_t n = write(s->fd, s->data + off, s->len - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            off += (size_t)n;
        }
        close(s->fd);
        vm_deallocate(mach_task_self(), (vm_address_t)s->data, s->cap);
        return;
    }
    ek_pump_t *P = gPump;
    ek_job_t *j = &P->jobs[P->tail % EK_PUMP_JOBS];
    while (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) == 1) { usleep(1000); ek_pump_reclaim(); }
    if (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) == 2) ek_pump_reclaim();
    j->fd = s->fd;
    j->dev = st.st_dev;
    j->ino = st.st_ino;
    j->data = s->data;
    j->len = s->len;
    j->cap = s->cap;
    __atomic_store_n(&j->state, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&P->tail, P->tail + 1, __ATOMIC_RELEASE);
    semaphore_signal(P->sem);
}

static void ek_parent_resume(ek_level_t *L)
{
    ek_restore_fds(L);
    if (L->cwdfd >= 0) { fchdir(L->cwdfd); close(L->cwdfd); }
    umask(L->umask);
    for (int sig = 1; sig < NSIG; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        sigaction(sig, &L->sa[sig], NULL);
    }
    ek_resume_threads(L);
    if (pParent) pParent();
    pthread_sigmask(SIG_SETMASK, &L->mask, NULL);
    ek_check_receivers(L);
    ek_free_snapshot(L);
    // what the child wrote into pipes beyond their capacity
    for (int i = 0; i < L->nspools; i++) ek_pump_enqueue(&L->spools[i]);
    L->nspools = 0;
}

static pid_t ek_fork(void)
{
    CFDictionaryRef r = NULL;
    int err = ek_call0(EK_OP_FORK_RESERVE, NULL, &r);
    pid_t child = r ? (pid_t)ek_dict_int(r, "pid", 0) : 0;
    if (r) CFRelease(r);
    if (err || child <= 0) { errno = EAGAIN; return -1; }

    vm_address_t meta = 0, stack = 0;
    vm_size_t metaSize = round_page(sizeof(ek_level_t));
    if (vm_allocate(mach_task_self(), &meta, metaSize, VM_FLAGS_ANYWHERE | EK_TAG_META) != KERN_SUCCESS ||
        vm_allocate(mach_task_self(), &stack, EK_ALT_STACK, VM_FLAGS_ANYWHERE | EK_TAG_STACK) != KERN_SUCCESS) {
        if (meta) vm_deallocate(mach_task_self(), meta, metaSize);
        CFMutableDictionaryRef d = ek_dict_new();
        ek_dict_set_int(d, "pid", child);
        ek_dict_set_int(d, "status", W_EXITCODE(127, 0));
        ek_call0(EK_OP_CHILD_EXIT, d, NULL);
        CFRelease(d);
        errno = ENOMEM;
        return -1;
    }
    ek_level_t *L = (ek_level_t *)meta;
    L->prev = gTop;
    L->child = child;
    L->metaSize = metaSize;
    L->altstack = (void *)stack;
    L->cwdfd = open(".", O_RDONLY | O_CLOEXEC);
    if (L->cwdfd >= 0) {
        int high = fcntl(L->cwdfd, F_DUPFD_CLOEXEC, gBackupBase);
        if (high >= 0) { close(L->cwdfd); L->cwdfd = high; }
    }
    L->umask = umask(022);
    umask(L->umask);
    pthread_sigmask(SIG_SETMASK, NULL, &L->mask);
    for (int sig = 1; sig < NSIG; sig++) sigaction(sig, NULL, &L->sa[sig]);

    if (pPrepare) pPrepare();
    ek_suspend_threads(L);
    ek_save_fds(L);
    L->receiverCount = ek_receivers(L->receivers, 256);

    ek_level_t *volatile saved = L;
    if (ek_ctx_save(&L->ctx) != 0) {
        // the parent again: the child exec'd or exited and everything is as it was at fork()
        L = saved;
        ek_parent_resume(L);
        pid_t c = L->child;
        vm_deallocate(mach_task_self(), (vm_address_t)L->altstack, EK_ALT_STACK);
        vm_deallocate(mach_task_self(), (vm_address_t)L, L->metaSize);
        return c;
    }
    ek_snapshot(L);
    if (pParent) pParent();
    gTop = L;
    ek_id.ppid = ek_id.pid;
    ek_id.pid = child;
    // the parent's own SIGCHLDs wait for the parent
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    pthread_sigmask(SIG_BLOCK, &chld, NULL);
    return 0;
}

static pid_t ek_vfork(void)
{
    return ek_fork();
}

// ---- pipe spooling: a child must not block on a pipe nobody can read yet ----

// Is the reading end of this pipe open in this process? Then only a later step of this process
// (the parent, or a later child) can drain it, and a blocking write would never return. When
// only other processes hold it, they read on their own and a normal write is right.
static bool ek_reader_here(int fd)
{
    struct ek_pipe_fdinfo me;
    if (proc_pidfdinfo(getpid(), fd, EK_PROC_PIDFDPIPEINFO, &me, (int)sizeof(me)) != (int)sizeof(me)) return true;
    static struct proc_fdinfo list[EK_MAX_FDS];
    int n = ek_list_fds(list, EK_MAX_FDS);
    for (int i = 0; i < n; i++) {
        if (list[i].proc_fdtype != EK_PROX_FDTYPE_PIPE) continue;
        struct ek_pipe_fdinfo other;
        if (proc_pidfdinfo(getpid(), list[i].proc_fd, EK_PROC_PIDFDPIPEINFO, &other, (int)sizeof(other)) != (int)sizeof(other)) continue;
        if (other.pipe_handle == me.pipe_peerhandle) return true;
    }
    return false;
}

static ssize_t ek_spool_append(ek_spool_t *s, const void *buf, size_t len)
{
    if (s->len + len > s->cap) {
        size_t need = round_page(MAX((s->len + len) * 2, (size_t)65536));
        vm_address_t a = 0;
        if (vm_allocate(mach_task_self(), &a, need, VM_FLAGS_ANYWHERE | EK_TAG_SPOOL) != KERN_SUCCESS) { errno = ENOSPC; return -1; }
        if (s->data) {
            memcpy((void *)a, s->data, s->len);
            vm_deallocate(mach_task_self(), (vm_address_t)s->data, s->cap);
        }
        s->data = (uint8_t *)a;
        s->cap = need;
    }
    memcpy(s->data + s->len, buf, len);
    s->len += len;
    return (ssize_t)len;
}

static ssize_t ek_write(int fd, const void *buf, size_t len)
{
    ek_level_t *L = gTop;
    if (len == 0) return write(fd, buf, len);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISFIFO(st.st_mode)) return write(fd, buf, len);
    if (L == NULL) {
        // the pump still owes this pipe data from a child: keep the order
        while (ek_pump_busy(st.st_dev, st.st_ino)) usleep(1000);
        return write(fd, buf, len);
    }
    // already spooling this pipe at this level: keep the order
    for (int i = 0; i < L->nspools; i++) {
        struct stat st2;
        if (fstat(L->spools[i].fd, &st2) == 0 && st2.st_ino == st.st_ino && st2.st_dev == st.st_dev) return ek_spool_append(&L->spools[i], buf, len);
    }
    size_t done = 0;
    if (!ek_pump_busy(st.st_dev, st.st_ino)) {
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0 || (fl & O_NONBLOCK)) return write(fd, buf, len);
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        ssize_t n = write(fd, buf, len);
        int e = errno;
        fcntl(fd, F_SETFL, fl);
        if (n == (ssize_t)len || (n < 0 && e != EAGAIN)) { errno = e; return n; }
        done = n > 0 ? (size_t)n : 0;
        if (!ek_reader_here(fd)) {
            // another process reads it: wait for it like a real child would
            ssize_t m = write(fd, (const uint8_t *)buf + done, len - done);
            if (m < 0) return done > 0 ? (ssize_t)done : -1;
            return (ssize_t)(done + (size_t)m);
        }
    }
    if (L->nspools >= 16) return done > 0 ? (ssize_t)done : write(fd, buf, len);
    ek_spool_t *s = &L->spools[L->nspools++];
    s->fd = fcntl(fd, F_DUPFD_CLOEXEC, gBackupBase);
    s->len = 0;
    s->cap = 0;
    s->data = NULL;
    ssize_t r = ek_spool_append(s, (const uint8_t *)buf + done, len - done);
    if (r < 0) return done > 0 ? (ssize_t)done : -1;
    return (ssize_t)(done + (size_t)r);
}

// ---- parked children ----

static int ek_thread_count(void)
{
    thread_act_array_t list = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &list, &count) != KERN_SUCCESS) return -1;
    for (mach_msg_type_number_t i = 0; i < count; i++) mach_port_deallocate(mach_task_self(), list[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)list, count * sizeof(thread_act_t));
    return (int)count;
}

static void ek_parked_free(ek_parked_t *P)
{
    for (size_t i = 0; i < P->nregions; i++)
        if (P->regions[i].copy) vm_deallocate(mach_task_self(), P->regions[i].copy, P->regions[i].size);
    for (int i = 0; i < P->nfds; i++) if (P->fds[i].backup >= 0) close(P->fds[i].backup);
    if (P->cwdfd >= 0) close(P->cwdfd);
    vm_deallocate(mach_task_self(), (vm_address_t)P, P->size);
}

static void ek_parked_unlink(ek_parked_t *P)
{
    for (ek_parked_t **pp = &gReg->head; *pp; pp = &(*pp)->next)
        if (*pp == P) { *pp = P->next; return; }
}

// The child is about to wait for an empty pipe: put it aside and let the parent go on. Returns
// when the child is resumed (or at once, when it cannot be parked).
static void ek_park(int fd)
{
    ek_level_t *L = gTop;
    if (L == NULL || L->prev || L->resumed || gReg == NULL) return;
    int expected = 1 + (gPumpThread != MACH_PORT_NULL ? 1 : 0) + (gRelayThread != MACH_PORT_NULL ? 1 : 0) + (int)L->nthreads;
    if (ek_thread_count() != expected) return;   // the child started threads: it just waits

    vm_address_t mem = 0;
    vm_size_t size = round_page(sizeof(ek_parked_t) + L->nregions * sizeof(ek_region_t));
    if (vm_allocate(mach_task_self(), &mem, size, VM_FLAGS_ANYWHERE | EK_TAG_META) != KERN_SUCCESS) return;
    ek_parked_t *P = (ek_parked_t *)mem;
    P->size = size;
    P->pid = L->child;
    P->cwdfd = -1;
    P->relayed = -1;
    ek_log("fork: child %d waits for an empty pipe (fd %d); the parent goes on and the child runs when the parent waits", (int)L->child, fd);

    ek_parked_t *volatile saved = P;
    if (ek_ctx_save(&P->ctx) != 0) return;   // resumed: the parent is waiting for this child now
    P = saved;

    // the memory the parent will put back: the child's image of it
    P->nregions = 0;
    for (size_t i = 0; i < L->nregions; i++) {
        ek_region_t *r = &L->regions[i];
        vm_address_t copy = 0;
        if (vm_allocate(mach_task_self(), &copy, r->size, VM_FLAGS_ANYWHERE | EK_TAG_SNAP) != KERN_SUCCESS ||
            vm_copy(mach_task_self(), r->addr, r->size, copy) != KERN_SUCCESS) {
            if (copy) vm_deallocate(mach_task_self(), copy, r->size);
            ek_parked_free(P);
            return;   // cannot keep the child aside: it waits instead
        }
        P->regions[P->nregions].addr = r->addr;
        P->regions[P->nregions].size = r->size;
        P->regions[P->nregions].copy = copy;
        P->nregions++;
    }
    // descriptors, working directory, signal state
    static struct proc_fdinfo list[EK_MAX_FDS];
    int n = ek_list_fds(list, EK_MAX_FDS);
    int pid = getpid();
    P->nfds = 0;
    for (int i = 0; i < n && P->nfds < EK_MAX_FDS; i++) {
        int f = list[i].proc_fd;
        if (ek_level_owns(L, f) || ek_pump_holds(f) || !ek_fd_restorable(pid, f, list[i].proc_fdtype)) continue;
        int b = fcntl(f, F_DUPFD_CLOEXEC, gBackupBase);
        if (b < 0) continue;
        P->fds[P->nfds].fd = f;
        P->fds[P->nfds].backup = b;
        P->fds[P->nfds].flags = fcntl(f, F_GETFD);
        P->nfds++;
    }
    P->cwdfd = open(".", O_RDONLY | O_CLOEXEC);
    if (P->cwdfd >= 0) {
        int high = fcntl(P->cwdfd, F_DUPFD_CLOEXEC, gBackupBase);
        if (high >= 0) { close(P->cwdfd); P->cwdfd = high; }
    }
    P->umask = umask(022);
    umask(P->umask);
    pthread_sigmask(SIG_SETMASK, NULL, &P->mask);
    for (int sig = 1; sig < NSIG; sig++) sigaction(sig, NULL, &P->sa[sig]);
    // the pipe it waits on keeps flowing while it is parked
    ek_relay_t *R = gRelay;
    int rs = R ? __atomic_load_n(&R->state, __ATOMIC_ACQUIRE) : -1;
    if (rs == 0 || rs == 2) {
        for (int i = 0; i < P->nfds; i++) {
            if (P->fds[i].fd != fd) continue;
            if (rs == 2) {   // give back the memory the last one used
                vm_address_t b = (vm_address_t)R->buf;
                vm_deallocate(mach_task_self(), b, R->cap);
                if (vm_allocate(mach_task_self(), &b, R->cap, VM_FLAGS_FIXED | EK_TAG_SPOOL) != KERN_SUCCESS) break;
            }
            R->in = P->fds[i].backup;
            R->out = -1;
            R->eof = 0;
            R->len = R->sent = R->total = 0;
            P->relayed = i;
            __atomic_store_n(&R->state, 1, __ATOMIC_RELEASE);
            semaphore_signal(R->sem);
            break;
        }
    }
    P->next = gReg->head;
    gReg->head = P;
    // the parent goes on from fork(), as when the child is over (the child is not reported)
    ek_back_to_parent(L);
}

// Runs on the alternate stack: the child's memory goes back where it was, then the child goes on
// from where it was parked.
static void ek_load_child_and_jump(void *arg)
{
    ek_level_t *L = arg;
    ek_parked_t *P = L->parked;
    for (size_t i = 0; i < P->nregions; i++) {
        ek_region_t *r = &P->regions[i];
        if (vm_copy(mach_task_self(), r->copy, r->size, r->addr) != KERN_SUCCESS) {
            vm_address_t a = r->addr;   // the parent let go of it meanwhile
            if (vm_allocate(mach_task_self(), &a, r->size, VM_FLAGS_FIXED) == KERN_SUCCESS)
                vm_copy(mach_task_self(), r->copy, r->size, r->addr);
        }
    }
    gTop = L;   // the image has the level the child was forked with
    pthread_sigmask(SIG_SETMASK, &P->mask, NULL);
    ek_ctx_restore(&P->ctx, 1);
}

// The parent waits (or would wait): the parked child runs to its end in the parent's place.
static void ek_run_parked(ek_parked_t *P)
{
    vm_address_t meta = 0, stack = 0;
    vm_size_t metaSize = round_page(sizeof(ek_level_t));
    if (vm_allocate(mach_task_self(), &meta, metaSize, VM_FLAGS_ANYWHERE | EK_TAG_META) != KERN_SUCCESS ||
        vm_allocate(mach_task_self(), &stack, EK_ALT_STACK, VM_FLAGS_ANYWHERE | EK_TAG_STACK) != KERN_SUCCESS) {
        if (meta) vm_deallocate(mach_task_self(), meta, metaSize);
        ek_log("fork: the parked child %d cannot be resumed (no memory)", (int)P->pid);
        if (P->relayed >= 0 && gRelay) {   // the relay drops the rest and lets go of the pipe
            int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
            P->fds[P->relayed].backup = -1;
            __atomic_store_n(&gRelay->out, dn, __ATOMIC_RELEASE);
            semaphore_signal(gRelay->sem);
        }
        ek_parked_unlink(P);
        ek_parked_free(P);
        return;
    }
    if (P->relayed >= 0 && gRelay)
        ek_log("fork: resuming the parked child %d (%zu KB of its pipe kept meanwhile%s)", (int)P->pid,
               (size_t)(gRelay->total / 1024), gRelay->eof ? ", all of it" : "");
    else
        ek_log("fork: resuming the parked child %d", (int)P->pid);
    ek_level_t *L = (ek_level_t *)meta;
    L->prev = NULL;
    L->child = P->pid;
    L->resumed = true;
    L->parked = P;
    L->metaSize = metaSize;
    L->altstack = (void *)stack;
    L->cwdfd = open(".", O_RDONLY | O_CLOEXEC);
    if (L->cwdfd >= 0) {
        int high = fcntl(L->cwdfd, F_DUPFD_CLOEXEC, gBackupBase);
        if (high >= 0) { close(L->cwdfd); L->cwdfd = high; }
    }
    L->umask = umask(022);
    umask(L->umask);
    pthread_sigmask(SIG_SETMASK, NULL, &L->mask);
    for (int sig = 1; sig < NSIG; sig++) sigaction(sig, NULL, &L->sa[sig]);

    if (pPrepare) pPrepare();
    ek_suspend_threads(L);
    ek_save_fds(L);
    L->receiverCount = ek_receivers(L->receivers, 256);

    ek_level_t *volatile saved = L;
    if (ek_ctx_save(&L->ctx) != 0) {
        // the child is over; the parent is as it was
        L = saved;
        ek_parent_resume(L);
        P = L->parked;
        pid_t pid = P->pid;
        ek_parked_unlink(P);
        ek_parked_free(P);
        vm_deallocate(mach_task_self(), (vm_address_t)L->altstack, EK_ALT_STACK);
        vm_deallocate(mach_task_self(), (vm_address_t)L, L->metaSize);
        ek_log("fork: the parked child %d is over; the parent goes on", (int)pid);
        return;
    }
    ek_snapshot(L);
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, NULL);
    // the child's descriptors (no allocation from here on: the allocator's locks are held)
    static struct proc_fdinfo list[EK_MAX_FDS];
    int n = ek_list_fds(list, EK_MAX_FDS);
    for (int i = 0; i < n; i++) {
        int f = list[i].proc_fd;
        if (ek_level_owns(L, f) || ek_pump_holds(f)) continue;
        if (!ek_fd_restorable(getpid(), f, list[i].proc_fdtype)) continue;
        close(f);
    }
    for (int i = 0; i < P->nfds; i++) {
        if (i == P->relayed && gRelay) {
            // the relay has the pipe: the child reads a new one that the relay fills
            int p[2];
            if (pipe(p) == 0) {
                int w = fcntl(p[1], F_DUPFD_CLOEXEC, gBackupBase);
                if (w >= 0) { close(p[1]); p[1] = w; }
                dup2(p[0], P->fds[i].fd);
                if (p[0] != P->fds[i].fd) close(p[0]);
                fcntl(P->fds[i].fd, F_SETFD, P->fds[i].flags);
                __atomic_store_n(&gRelay->out, p[1], __ATOMIC_RELEASE);
                semaphore_signal(gRelay->sem);
                P->fds[i].backup = -1;   // the relay closes it
                continue;
            }
        }
        dup2(P->fds[i].backup, P->fds[i].fd);
        fcntl(P->fds[i].fd, F_SETFD, P->fds[i].flags);
        close(P->fds[i].backup);
        P->fds[i].backup = -1;
    }
    if (P->cwdfd >= 0) { fchdir(P->cwdfd); close(P->cwdfd); P->cwdfd = -1; }
    umask(P->umask);
    for (int sig = 1; sig < NSIG; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        sigaction(sig, &P->sa[sig], NULL);
    }
    ek_call_on_stack((uint8_t *)L->altstack + EK_ALT_STACK - 64, ek_load_child_and_jump, L);
}

void ek_fork_run_parked(void)
{
    if (gReg == NULL || gTop != NULL) return;
    while (gReg->head) {
        // the oldest first, as they were forked
        ek_parked_t *P = gReg->head;
        while (P->next) P = P->next;
        ek_run_parked(P);
    }
}

// read(): a child about to wait for an empty pipe is parked; the parent about to wait for one
// lets its parked children run first (one of them may be the writer).
// Is the pump still to write into the pipe this descriptor reads? Then the data comes without
// the parent, and the child just waits for it as before parking existed. (dpkg-deb unpacking:
// the first child copies the archive member into a pipe, more than it holds, so it goes to the
// pump; the second child decompresses what the pump feeds. Parking that second child hung the
// unpack of Cylinder, build 19da834fb32e.)
static bool ek_pump_feeds(int fd)
{
    if (gPump == NULL) return false;
    struct ek_pipe_fdinfo me;
    if (proc_pidfdinfo(getpid(), fd, EK_PROC_PIDFDPIPEINFO, &me, (int)sizeof(me)) != (int)sizeof(me)) return false;
    for (int i = 0; i < EK_PUMP_JOBS; i++) {
        ek_job_t *j = &gPump->jobs[i];
        if (__atomic_load_n(&j->state, __ATOMIC_ACQUIRE) != 1) continue;
        struct ek_pipe_fdinfo w;
        if (proc_pidfdinfo(getpid(), j->fd, EK_PROC_PIDFDPIPEINFO, &w, (int)sizeof(w)) != (int)sizeof(w)) continue;
        if (w.pipe_handle == me.pipe_peerhandle || w.pipe_peerhandle == me.pipe_handle) return true;
    }
    return false;
}

static ssize_t ek_read(int fd, void *buf, size_t len)
{
    if (len > 0 && (gTop != NULL || (gReg && gReg->head))) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 0) == 0) {
            struct stat st;
            int fl = fcntl(fd, F_GETFL);
            if (fl >= 0 && !(fl & O_NONBLOCK) && fstat(fd, &st) == 0 && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) {
                if (gTop) { if (!ek_pump_feeds(fd)) ek_park(fd); }
                else if (!ek_pump_feeds(fd)) ek_fork_run_parked();
            }
        }
    }
    return read(fd, buf, len);
}

void ek_fork_install(void)
{
    pPrepare = (void (*)(void))dlsym(RTLD_DEFAULT, "_libSystem_atfork_prepare");
    pParent = (void (*)(void))dlsym(RTLD_DEFAULT, "_libSystem_atfork_parent");
    if (pPrepare == NULL || pParent == NULL) { pPrepare = NULL; pParent = NULL; }
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rlim_t want = rl.rlim_max == RLIM_INFINITY ? 10240 : MIN(rl.rlim_max, (rlim_t)10240);
        if (rl.rlim_cur < want) { rl.rlim_cur = want; setrlimit(RLIMIT_NOFILE, &rl); getrlimit(RLIMIT_NOFILE, &rl); }
        gBackupBase = rl.rlim_cur > 4096 ? 3072 : (int)(rl.rlim_cur * 3 / 4);
    }
    ek_pump_start();   // before any fork, so the pump and its globals are the same in every child
    ek_relay_start();
    if (gReg == NULL) {
        vm_address_t r = 0;
        if (vm_allocate(mach_task_self(), &r, vm_page_size, VM_FLAGS_ANYWHERE | EK_TAG_META) == KERN_SUCCESS) gReg = (ek_registry_t *)r;
    }
    ek_rebind((void *)fork, (void *)ek_fork);
    ek_rebind((void *)vfork, (void *)ek_vfork);
    ek_rebind((void *)write, (void *)ek_write);
    ek_rebind((void *)read, (void *)ek_read);
}
