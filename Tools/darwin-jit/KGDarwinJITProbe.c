// KGDarwinJITProbe — P1 iOS bring-up.
//
// This is the iOS sibling of Tools/darwin-jit/harness.c. It asks StikJIT for a
// dual-mapped JIT region (RX from the debugger, RW alias via vm_remap), gives
// the RX/RW pair to Henge's CPU core, and runs a tiny Darwin arm64 guest that
// writes "hello\n" and exits. The result is written to
// $TMPDIR/kagura-darwin-jit.txt so it can be pulled with devicectl.
//
// Nothing here is on the normal Sileo/APT path. It only runs when the process
// is already CS_DEBUGGED (a debugger/JIT helper attached) or when
// KAGURA_DARWIN_JIT_PROBE=1 is set.
//
// Henge is GPL-2.0-or-later; see ThirdParty/Henge/LICENSE (fetched by
// Tools/darwin-jit/fetch-henge.sh) and docs/darwin-jit-p0.md.

#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach/error.h>
#include <libkern/OSCacheControl.h>
#include <limits.h>
#include <ptrauth.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dispatch.h"
#include "machine.h"
#include "KGMachO.h"

extern const char kg_entry[], kg_svc_write[], kg_svc_exit[], kg_message[];

extern void *kg_brk_prepare(void *addr, size_t len);
extern void kg_brk_detach(void);

static void kg_report(const char *format, ...);

// No progress marker for this many seconds means the guest is stuck inside a
// host call or spinning in translated code; the trace tail shows which.
volatile uint64_t KGDarwinJITSvcCount;
// Set around every host dispatch so a watchdog can tell "blocked inside a host
// call" from "spinning in translated guest code".
volatile uint64_t KGDarwinJITInHostCall;
volatile uint64_t KGDarwinJITHostCallPc;
char KGDarwinJITHostCallName[96];
static atomic_flag gJITCommandUsed = ATOMIC_FLAG_INIT;

static int kg_trace_cap(void) {
    static int cap = -1;
    if (cap < 0) {
        const char *requested = getenv("KAGURA_JIT_TRACE_IMPORTS");
        cap = requested && requested[0] ? atoi(requested) : 32;
        if (cap < 0) cap = 0;
    }
    return cap;
}

// Henge calls this (weak hook in core/exception.c) for `svc` from EL0.
int hv_user_svc_hook(HvCpu *cpu, uint32_t immediate) {
    // Trace the first few calls so a device log shows which imports resolved.
    static int traced;
    KGDarwinJITSvcCount++;
    const char *name = immediate == 0x81 ? KGHostImportName(cpu->x[16]) : "syscall";
    snprintf(KGDarwinJITHostCallName, sizeof(KGDarwinJITHostCallName), "%s", name);
    KGDarwinJITHostCallPc = cpu->pc;
    KGDarwinJITInHostCall = 1;
    if (traced < kg_trace_cap()) {
        traced++;
        if (immediate == 0x81)
            kg_report("host %s x0=%llu x1=%llx x2=%llu pc=%llx pid=%d\n",
                      KGHostImportName(cpu->x[16]),
                      (unsigned long long)cpu->x[0], (unsigned long long)cpu->x[1],
                      (unsigned long long)cpu->x[2], (unsigned long long)cpu->pc, getpid());
        else
            kg_report("svc #%u nr=%llu x0=%llu x1=%llx x2=%llu pid=%d\n", immediate,
                      (unsigned long long)cpu->x[16], (unsigned long long)cpu->x[0],
                      (unsigned long long)cpu->x[1], (unsigned long long)cpu->x[2], getpid());
    }
    int result = KGSyscall(cpu, immediate);
    KGDarwinJITInHostCall = 0;
    return result;
}

enum { DARWIN_SYS_EXIT = 1, DARWIN_SYS_WRITE = 4 };

static char g_report_path[PATH_MAX];
static char g_report_path2[PATH_MAX];
static _Thread_local int g_expecting_trap;
static struct sigaction g_prev_trap, g_prev_bus;
static int g_trap_installed;

static void kg_report(const char *format, ...) {
    if (!g_report_path[0]) {
        const char *requested = getenv("KAGURA_JIT_REPORT");
        if (requested && requested[0]) {
            snprintf(g_report_path, sizeof(g_report_path), "%s", requested);
        } else {
            const char *tmp = getenv("TMPDIR");
            if (!tmp || !tmp[0]) tmp = "/tmp";
            snprintf(g_report_path, sizeof(g_report_path), "%s/kagura-darwin-jit.txt", tmp);
        }
        const char *mirror = getenv("KAGURA_JIT_REPORT2");
        if (mirror && mirror[0]) {
            snprintf(g_report_path2, sizeof(g_report_path2), "%s", mirror);
        }
    }
    char line[512];
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t length = (size_t)n < sizeof(line) - 1 ? (size_t)n : sizeof(line) - 1;
    const char *paths[2] = {g_report_path, g_report_path2};
    for (int i = 0; i < 2; i++) {
        if (!paths[i][0]) continue;
        int fd = open(paths[i], O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd < 0) continue;
        ssize_t ignored = write(fd, line, length);
        (void)ignored;
        close(fd);
    }
}

// Used by KGMachO.c to record host-side milestones (fork, exec) in the same
// report as the loader, so a hang can be located without KG_TRACE stderr.
void KGDarwinJITReportLine(const char *format, ...) {
    char line[512];
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (n > 0) kg_report("%s", line);
}

static uint32_t kg_cs_status(void) {
    uint32_t status = 0;
    syscall(169 /* csops */, getpid(), 0 /* CS_OPS_STATUS */, &status, sizeof(status));
    return status;
}

static void kg_trap_handler(int signal, siginfo_t *info, void *context) {
    (void)info;
    if (g_expecting_trap && context) {
        ucontext_t *uc = (ucontext_t *)context;
        uc->uc_mcontext->__ss.__pc += 4;
        uc->uc_mcontext->__ss.__x[0] = 0;
        return;
    }
    struct sigaction *previous = signal == SIGTRAP ? &g_prev_trap : &g_prev_bus;
    sigaction(signal, previous, NULL);
    raise(signal);
}

static void kg_install_trap_guard(void) {
    if (g_trap_installed) return;
    g_trap_installed = 1;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    action.sa_sigaction = kg_trap_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, &g_prev_trap) != 0)
        kg_report("trap_guard SIGTRAP failed errno=%d\n", errno);
    if (sigaction(SIGBUS, &action, &g_prev_bus) != 0)
        kg_report("trap_guard SIGBUS failed errno=%d\n", errno);
}

typedef struct {
    void *rx;
    void *rw;
    size_t size;
} KGDualMapping;

static KGDualMapping kg_allocate_jit(size_t bytes) {
    KGDualMapping mapping = {NULL, NULL, 0};
    kg_install_trap_guard();
    g_expecting_trap = 1;
    void *rx = kg_brk_prepare(NULL, bytes);
    g_expecting_trap = 0;
    kg_report("prepare request=%zu rx=%p\n", bytes, rx);
    if (!rx) return mapping;

    vm_address_t rw = 0;
    vm_prot_t current = VM_PROT_NONE, maximum = VM_PROT_NONE;
    kern_return_t kr = vm_remap(mach_task_self(), &rw, (vm_size_t)bytes, 0,
                                VM_FLAGS_ANYWHERE, mach_task_self(),
                                (vm_address_t)rx, /*copy=*/FALSE, &current, &maximum,
                                VM_INHERIT_NONE);
    if (kr != KERN_SUCCESS) {
        kg_report("vm_remap failed kr=%d (%s)\n", kr, mach_error_string(kr));
        return mapping;
    }
    kr = vm_protect(mach_task_self(), rw, (vm_size_t)bytes, FALSE,
                    VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        kg_report("vm_protect RW failed kr=%d (%s)\n", kr, mach_error_string(kr));
        vm_deallocate(mach_task_self(), rw, (vm_size_t)bytes);
        return mapping;
    }
    mapping.rx = rx;
    mapping.rw = (void *)rw;
    mapping.size = bytes;
    kg_report("dual mapping rx=%p rw=%p size=%zu diff=%+lld\n", rx, (void *)rw, bytes,
              (long long)((uint8_t *)rx - (uint8_t *)rw));
    return mapping;
}

static int kg_jit_selftest(KGDualMapping mapping) {
    uint32_t code[] = {0x52800540u, 0xD65F03C0u}; // mov w0,#42 ; ret
    memcpy(mapping.rw, code, sizeof(code));
    sys_icache_invalidate(mapping.rx, sizeof(code));
    void *function = ptrauth_sign_unauthenticated(mapping.rx,
                                                  ptrauth_key_function_pointer, 0);
    int result = ((int (*)(void))function)();
    kg_report("selftest result=%d (expect 42)\n", result);
    return result == 42 ? 0 : -1;
}

static int kg_handle_syscall(HvCpu *cpu, uint64_t pc) {
    uint64_t number = cpu->x[16];
    if (number == DARWIN_SYS_WRITE) {
        int fd = (int)cpu->x[0];
        const void *buffer = (const void *)(uintptr_t)cpu->x[1];
        size_t length = (size_t)cpu->x[2];
        ssize_t written = write(fd, buffer, length);
        kg_report("write fd=%d len=%zu -> %zd\n", fd, length, written);
        cpu->x[0] = (uint64_t)written;
        return 0;
    }
    if (number == DARWIN_SYS_EXIT) {
        kg_report("exit status=%llu\n", (unsigned long long)cpu->x[0]);
        return 1;
    }
    kg_report("unsupported Darwin syscall %llu at %llx\n",
              (unsigned long long)number, (unsigned long long)pc);
    return -1;
}

static int kg_run_guest(void *rx, void *rw, size_t size) {
    static HvMachine machine;
    if (hv_machine_init_jit(&machine, rx, rw, size) != 0) {
        kg_report("hv_machine_init_jit failed\n");
        return -1;
    }
    size_t textSize = (size_t)((uintptr_t)kg_message + 6 - (uintptr_t)kg_entry);
    if (hv_machine_add_ram(&machine, (uint64_t)(uintptr_t)kg_entry, textSize,
                           (void *)kg_entry, 1) != 0) {
        kg_report("guest text mapping failed\n");
        return -1;
    }
    uint8_t *stack = aligned_alloc(16384, 65536);
    if (!stack || hv_machine_add_ram(&machine, (uint64_t)(uintptr_t)stack, 65536,
                                     stack, 0) != 0) {
        kg_report("guest stack mapping failed\n");
        return -1;
    }
    static HvCpu cpu;
    hv_cpu_reset(&cpu, &machine);
    cpu.cpacr_el1 = 3u << 20;
    cpu.pc = (uint64_t)(uintptr_t)kg_entry;
    cpu.sp = (uint64_t)(uintptr_t)stack + 32768;

    uint64_t writePC = (uint64_t)(uintptr_t)kg_svc_write;
    uint64_t exitPC = (uint64_t)(uintptr_t)kg_svc_exit;
    uint64_t nextStop = writePC;
    for (int step = 0; step < 16; step++) {
        machine.stop_pc = nextStop;
        int reason = hv_run(&cpu);
        kg_report("run step=%d reason=%d pc=%llx x16=%llu x0=%llu\n", step, reason,
                  (unsigned long long)cpu.pc, (unsigned long long)cpu.x[16],
                  (unsigned long long)cpu.x[0]);
        if (cpu.pc != writePC && cpu.pc != exitPC) {
            kg_report("unexpected stop at %llx\n", (unsigned long long)cpu.pc);
            return -1;
        }
        int handled = kg_handle_syscall(&cpu, cpu.pc);
        if (handled < 0) return -1;
        if (handled > 0) return 0;
        uint64_t stopped = cpu.pc;
        cpu.pc += 4;
        nextStop = (stopped == writePC) ? exitPC : writePC;
    }
    kg_report("guest did not exit\n");
    return -1;
}

static int kg_run_macho(const char *path, void *rx, void *rw, size_t size,
                        int argc, char *const argv[], int *waitStatus) {
    static HvMachine machine;
    if (hv_machine_init_jit(&machine, rx, rw, size) != 0) {
        kg_report("macho: hv_machine_init_jit failed\n");
        return -1;
    }
    static HvCpu cpu;
    char error[512] = {0};
    // Optional extra arguments (space separated). "$HOME" expands to the app
    // container so a device run can name a writable path.
    static char argumentStorage[63][PATH_MAX];
    char *guestArgv[64];
    int guestArgc = 1;
    guestArgv[0] = (char *)path;
    const char *extra = getenv("KAGURA_JIT_ARGS");
    if (!argv && extra && extra[0]) {
        const char *cursor = extra;
        while (*cursor) {
            while (*cursor == ' ') cursor++;
            if (!*cursor) break;
            if (guestArgc >= 64) {
                kg_report("macho: too many diagnostic arguments\n");
                return -1;
            }
            const char *end = cursor;
            while (*end && *end != ' ') end++;
            char *out = argumentStorage[guestArgc - 1];
            size_t used = 0;
            if (!strncmp(cursor, "$HOME", 5) && (size_t)(end - cursor) >= 5) {
                const char *home = getenv("HOME");
                if (home) {
                    snprintf(out, PATH_MAX, "%s%s", home, cursor + 5);
                    used = strlen(out);
                }
                cursor = end;
            }
            while (cursor < end && used + 1 < PATH_MAX) {
                out[used++] = *cursor++;
            }
            if (cursor < end) {
                kg_report("macho: diagnostic argument too long\n");
                return -1;
            }
            out[used] = 0;
            guestArgv[guestArgc] = out;
            kg_report("arg[%d]=%s\n", guestArgc, out);
            guestArgc++;
            while (*cursor == ' ') cursor++;
        }
    }
    if (argv) {
        guestArgc = argc;
    }
    if (KGMachOLoad(path, guestArgc, argv ? argv : guestArgv, &machine, &cpu, error, sizeof(error)) != 0) {
        kg_report("macho: load failed: %s\n", error);
        return -1;
    }
    int runStatus = KGMachORunMachine(&machine, &cpu);
    if (runStatus < 0) {
        kg_report("macho: run failed\n");
        return -1;
    }
    if (waitStatus) *waitStatus = runStatus;
    if (KGForkedChild()) {
        // A host-fork child runs its program in a nested call. Report a fault
        // instead of a silent success so the parent sees a failed child.
        int childStatus = cpu.halted ? KGGuestExitStatus() : 128 + 11;
        kg_report("fork: child exiting status=%d\n", childStatus);
        if (getenv("KG_TRACE")) {
            char line[96];
            int n = snprintf(line, sizeof(line), "child exit status=%d\n", childStatus);
            if (n > 0) write(2, line, (size_t)n);
        }
        fflush(NULL);
        _exit(childStatus & 0xff);
    }
    kg_report("macho: run status=%d halted=%d pc=%llx x0=%llu path=%s\n", runStatus,
              cpu.halted, (unsigned long long)cpu.pc,
              (unsigned long long)cpu.x[0], path);
    return 0;
}

int KGDarwinJITProbeRun(void) {
    if (atomic_flag_test_and_set_explicit(&gJITCommandUsed, memory_order_acq_rel)) {
        errno = EBUSY;
        return -1;
    }
    unlink(g_report_path[0] ? g_report_path : "");
    kg_report("start pid=%d cs=%08x debugged=%d\n", getpid(), kg_cs_status(),
              (kg_cs_status() >> 28) & 1);
    KGDualMapping mapping = kg_allocate_jit(128u << 20);
    if (!mapping.rx || !mapping.rw) {
        kg_report("result=no-jit\n");
        return -1;
    }
    int selfTest = kg_jit_selftest(mapping);
    if (selfTest != 0) {
        kg_report("result=selftest-failed\n");
        return -1;
    }
    char machoPath[PATH_MAX] = {0};
    const char *requested = getenv("KAGURA_JIT_MACHO");
    if (requested && requested[0]) {
        snprintf(machoPath, sizeof(machoPath), "%s", requested);
    } else {
        const char *home = getenv("HOME");
        if (home && home[0])
            snprintf(machoPath, sizeof(machoPath), "%s/Documents/StikJIT/probe.macho", home);
    }
    int guest = -1;
    int waitStatus = 0;
    if (machoPath[0] && access(machoPath, R_OK) == 0) {
        kg_report("macho=%s\n", machoPath);
        guest = kg_run_macho(machoPath, mapping.rx, mapping.rw, mapping.size, 0, NULL, &waitStatus);
        if (guest == 0) {
            if (WIFEXITED(waitStatus)) guest = WEXITSTATUS(waitStatus);
            else if (WIFSIGNALED(waitStatus)) guest = 128 + WTERMSIG(waitStatus);
            else guest = -1;
        }
    } else {
        kg_report("macho=none, using raw guest\n");
        guest = kg_run_guest(mapping.rx, mapping.rw, mapping.size);
    }
    kg_report("result=%s\n", guest == 0 ? "ok" : "guest-failed");
    return guest;
}

int KGDarwinJITRunCommandWithFDs(const char *path, int argc, char *const argv[],
                                 const int *fds, size_t fdCount, int *waitStatus) {
    if (!path || !path[0] || argc < 1 || !argv || !waitStatus) {
        errno = EINVAL;
        return -1;
    }
    for (int index = 0; index < argc; index++) {
        if (!argv[index]) {
            errno = EINVAL;
            return -1;
        }
    }
    if (argv[argc]) {
        errno = EINVAL;
        return -1;
    }
    // The machine and loader have process-global state and no teardown yet.
    // Fail closed rather than corrupt a previous guest on reuse or overlap.
    if (atomic_flag_test_and_set_explicit(&gJITCommandUsed, memory_order_acq_rel)) {
        errno = EBUSY;
        return -1;
    }
    if (KGMachOSetInheritedFDs(fds, fdCount) != 0) return -1;
    KGDualMapping mapping = kg_allocate_jit(128u << 20);
    int result = -1;
    if (mapping.rx && mapping.rw && kg_jit_selftest(mapping) == 0)
        result = kg_run_macho(path, mapping.rx, mapping.rw, mapping.size, argc, argv, waitStatus);
    // Release the StikJIT debugger even on load failure. Each command uses a
    // new worker; leaving the debugger attached leaks an extension per request.
    g_expecting_trap = 1;
    kg_brk_detach();
    g_expecting_trap = 0;
    return result;
}

int KGDarwinJITRunCommand(const char *path, int argc, char *const argv[], int *waitStatus) {
    return KGDarwinJITRunCommandWithFDs(path, argc, argv, NULL, 0, waitStatus);
}
