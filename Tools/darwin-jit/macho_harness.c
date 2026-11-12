#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE 1
// Host-side test for KGMachOLoad: map a Darwin arm64 Mach-O into Henge, start
// at EL0 and service its SVCs. The iOS probe uses the same loader.
#include "KGMachO.h"
#include "dispatch.h"
extern const char *KGCurrentHostCall(void);
extern void KGDarwinJITDumpRecentCalls(void);

#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <ucontext.h>
#include <execinfo.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <unistd.h>

// The iOS probe exports these for the heartbeat; the Mac harness only needs
// the symbols to exist when the optional watchdog references them.
unsigned long long KGDarwinJITSvcCount;
unsigned long long KGDarwinJITInHostCall;

int hv_user_svc_hook(HvCpu *cpu, uint32_t immediate) {
    return KGSyscall(cpu, immediate);
}

// Host code is called for every import, so report where a host-side crash hit
// instead of just dying with SIGSEGV.
static void kg_on_signal(int signal, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    char line[160];
    int length = snprintf(line, sizeof(line),
                          "signal=%d addr=%p pc=%p lr=%p x0=%p x1=%p x2=%llx call=%s\n",
                          signal, info->si_addr, (void *)uc->uc_mcontext->__ss.__pc,
                          (void *)uc->uc_mcontext->__ss.__lr,
                          (void *)uc->uc_mcontext->__ss.__x[0],
                          (void *)uc->uc_mcontext->__ss.__x[1],
                          (unsigned long long)uc->uc_mcontext->__ss.__x[2],
                          KGCurrentHostCall());
    if (length > 0) write(2, line, (size_t)length);
    {
        vm_address_t region = (vm_address_t)uc->uc_mcontext->__ss.__pc;
        vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t info;
        mach_port_t object = MACH_PORT_NULL;
        mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
        if (vm_region_64(mach_task_self(), &region, &regionSize, VM_REGION_BASIC_INFO_64,
                         (vm_region_info_t)&info, &infoCount, &object) == KERN_SUCCESS) {
            char mapLine[200];
            int mapLength = snprintf(mapLine, sizeof(mapLine),
                                     "crash-map: start=%p size=%llu prot=%x maxprot=%x\n",
                                     (void *)region, (unsigned long long)regionSize,
                                     info.protection, info.max_protection);
            if (mapLength > 0) write(2, mapLine, (size_t)mapLength);
        }
        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
    }
    Dl_info symbol;
    if (dladdr((void *)uc->uc_mcontext->__ss.__pc, &symbol) && symbol.dli_sname) {
        char symbolLine[256];
        int symbolLength = snprintf(symbolLine, sizeof(symbolLine), "crash-symbol: %s+%ld (%s)\n",
                                    symbol.dli_sname,
                                    (long)((uintptr_t)uc->uc_mcontext->__ss.__pc -
                                           (uintptr_t)symbol.dli_saddr),
                                    symbol.dli_fname ? symbol.dli_fname : "?");
        if (symbolLength > 0) write(2, symbolLine, (size_t)symbolLength);
    }
    if (dladdr((void *)uc->uc_mcontext->__ss.__lr, &symbol) && symbol.dli_sname) {
        char lrLine[256];
        int lrLength = snprintf(lrLine, sizeof(lrLine), "crash-lr: %s+%ld (%s)\n",
                                symbol.dli_sname,
                                (long)((uintptr_t)uc->uc_mcontext->__ss.__lr -
                                       (uintptr_t)symbol.dli_saddr),
                                symbol.dli_fname ? symbol.dli_fname : "?");
        if (lrLength > 0) write(2, lrLine, (size_t)lrLength);
    }
    KGDarwinJITDumpRecentCalls();
    {
        void *frames[40];
        int count = backtrace(frames, 40);
        backtrace_symbols_fd(frames, count, 2);
    }
    _exit(128 + signal);
}

// The iOS probe owns the runtime report file; the Mac harness has none.
void KGDarwinJITReportLine(const char *format, ...) {
    char line[512];
    va_list ap;
    va_start(ap, format);
    int length = vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (length <= 0) return;
    if ((size_t)length > sizeof(line) - 1) length = (int)sizeof(line) - 1;
    // The guest can redirect its own fds; keep the harness report independent.
    int fd = open("/tmp/kg-harness-report.txt", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        ssize_t ignored = write(fd, line, (size_t)length);
        (void)ignored;
        close(fd);
    }
    ssize_t ignored = write(2, line, (size_t)length);
    (void)ignored;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <macho>\n", argv[0]);
        return 2;
    }
    static HvMachine machine;
    size_t jitMB = getenv("HV_JIT_MB") ? (size_t)atoi(getenv("HV_JIT_MB")) : 256;
    if (hv_machine_init(&machine, jitMB << 20) != 0) {
        fprintf(stderr, "hv_machine_init failed\n");
        return 1;
    }
    machine.trace = getenv("KG_TRACE") != NULL;
    // Install after Henge: it replaces SIGSEGV for its own use.
    struct sigaction action;
    action.sa_flags = SA_SIGINFO;
    action.sa_sigaction = kg_on_signal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGSEGV, &action, NULL);
    sigaction(SIGBUS, &action, NULL);
    sigaction(SIGILL, &action, NULL);
    static HvCpu cpu;
    char error[512] = {0};
    if (KGMachOLoad(argv[1], argc - 1, argv + 1, &machine, &cpu, error,
                    sizeof(error)) != 0) {
        fprintf(stderr, "load: %s\n", error);
        return 1;
    }
    int runStatus = KGMachORunMachine(&machine, &cpu);
    if (runStatus < 0) {
        fprintf(stderr, "run failed\n");
        return 1;
    }
    if (KGForkedChild()) {
        if (getenv("KG_TRACE")) {
            char line[96];
            int n = snprintf(line, sizeof(line), "child exit status=%d\n", KGGuestExitStatus());
            if (n > 0) write(2, line, (size_t)n);
        }
        fflush(NULL);
        _exit(KGGuestExitStatus() & 0xff);
    }
    // Keep guest stdout clean for redirected runs.
    fprintf(stderr, "run status=%d halted=%d pc=%llx x0=%llu\n", runStatus, cpu.halted,
            (unsigned long long)cpu.pc, (unsigned long long)cpu.x[0]);
    if (!cpu.halted) {
        printf("fault elr=%llx far=%llx esr=%llx\n", (unsigned long long)cpu.elr_el1,
               (unsigned long long)cpu.far_el1, (unsigned long long)cpu.esr_el1);
        printf("regs x0=%llx x1=%llx x19=%llx x20=%llx x21=%llx x22=%llx x25=%llx sp=%llx\n",
               (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[1],
               (unsigned long long)cpu.x[19], (unsigned long long)cpu.x[20],
               (unsigned long long)cpu.x[21], (unsigned long long)cpu.x[22],
               (unsigned long long)cpu.x[25], (unsigned long long)cpu.sp);
    }
    return cpu.halted ? 0 : 1;
}
