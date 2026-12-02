#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE 1
// Host-side test for KGMachOLoad: map a Darwin arm64 Mach-O into Henge, start
// at EL0 and service its SVCs. The iOS probe uses the same loader.
#include "KGMachO.h"
#include "dispatch.h"
extern const char *KGCurrentHostCall(void);
extern void KGDarwinJITDumpRecentCalls(void);
extern volatile int KGDarwinJITWatchActive;
extern uint64_t KGDarwinJITLastGuestPc;
extern uint64_t KGDarwinJITWatchAddress(void);
extern void KGDarwinJITClearStoreWatch(void);
extern int KGDarwinJITGetGuestState(uint64_t *out);
extern int KGDarwinJITSetStoreWatch(uint64_t address);
extern int KGDarwinJITStepPending(void);
extern void KGDarwinJITArmSingleStep(void);
extern void KGDarwinJITFinishSingleStep(void);
extern uint64_t KGDarwinJITSingleStepWatch(void);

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

// The guest dup2()s its own stdio onto host fds 0/1/2 while a redirected
// process runs, so the harness's diagnostics must go to a private descriptor.
static int kg_diag_fd(void) {
    static int fd = -2;
    if (fd == -2) {
        fd = fcntl(2, F_DUPFD, 900);
        if (fd < 0) fd = 2;
    }
    return fd;
}

// Host code is called for every import, so report where a host-side crash hit
// instead of just dying with SIGSEGV.
static void kg_watch_trap(int signum, siginfo_t *info, void *context) {
    if (KGDarwinJITStepPending()) {
        static uint64_t lastWatch;
        static int valueHits;
        uint64_t watch = KGDarwinJITSingleStepWatch();
        uint64_t after = watch ? *(const uint64_t *)(uintptr_t)watch : 0;
        char stepLine[240];
        int stepLength = snprintf(stepLine, sizeof(stepLine),
                                  "WATCHPOINT VALUE watch=%llx after=%llx hits=%d\n",
                                  (unsigned long long)watch, (unsigned long long)after,
                                  valueHits);
        if (stepLength > 0) write(kg_diag_fd(), stepLine, (size_t)stepLength);
        KGDarwinJITFinishSingleStep();
        (void)lastWatch;
        (void)valueHits;
        return;
    }
    if (!KGDarwinJITWatchActive) {
        signal(SIGTRAP, SIG_DFL);
        raise(SIGTRAP);
        return;
    }
    ucontext_t *uc = (ucontext_t *)context;
    uint64_t watch = KGDarwinJITWatchAddress();
    uint64_t hostDst = uc->uc_mcontext->__ss.__x[0];
    uint64_t hostSrc = uc->uc_mcontext->__ss.__x[1];
    uint64_t hostLen = uc->uc_mcontext->__ss.__x[2];
    char source[80];
    int used = 0;
    if (hostSrc >= 0x100000000ull && hostSrc < 0x800000000000ull) {
        for (int at = 0; at < 40 && used < (int)sizeof(source) - 2; at++) {
            unsigned char ch = ((const unsigned char *)(uintptr_t)hostSrc)[at];
            source[used++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
        }
    }
    source[used] = 0;
    char line[512];
    int length = snprintf(line, sizeof(line),
                          "WATCHPOINT HIT sig=%d addr=%p hostpc=%p guestpc=%llx watch=%llx first=%llx dst=%llx src=%llx len=%llu srctext=\"%s\"\n",
                          signum, info->si_addr,
                          (void *)uc->uc_mcontext->__ss.__pc,
                          (unsigned long long)KGDarwinJITLastGuestPc,
                          (unsigned long long)watch,
                          (unsigned long long)(watch ? *(const uint64_t *)(uintptr_t)watch : 0),
                          (unsigned long long)hostDst, (unsigned long long)hostSrc,
                          (unsigned long long)hostLen, source);
    if (length > 0) write(kg_diag_fd(), line, (size_t)length);
    uint64_t guest[8] = {0};
    if (KGDarwinJITGetGuestState(guest)) {
        char state[320];
        int stateLength = snprintf(state, sizeof(state),
                                   "WATCHPOINT GUEST pc=%llx lr=%llx x0=%llx x1=%llx x2=%llx x3=%llx x19=%llx x23=%llx\n",
                                   (unsigned long long)guest[0], (unsigned long long)guest[1],
                                   (unsigned long long)guest[2], (unsigned long long)guest[3],
                                   (unsigned long long)guest[4], (unsigned long long)guest[5],
                                   (unsigned long long)guest[6], (unsigned long long)guest[7]);
        if (stateLength > 0) write(kg_diag_fd(), state, (size_t)stateLength);
    }
    KGDarwinJITArmSingleStep();
}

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
    if (length > 0) write(kg_diag_fd(), line, (size_t)length);
    {
        // A crash whose pc/lr sit inside a guest image means host code called a
        // guest address natively (a callback the runtime does not intercept).
        const char *pcImage = KGGuestImageAt(uc->uc_mcontext->__ss.__pc);
        const char *lrImage = KGGuestImageAt(uc->uc_mcontext->__ss.__lr);
        if (pcImage || lrImage) {
            char imageLine[512];
            int imageLength = snprintf(imageLine, sizeof(imageLine),
                                       "crash-guest-image: pc=%s lr=%s\n",
                                       pcImage ? pcImage : "-", lrImage ? lrImage : "-");
            if (imageLength > 0) write(kg_diag_fd(), imageLine, (size_t)imageLength);
        }
    }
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
            if (mapLength > 0) write(kg_diag_fd(), mapLine, (size_t)mapLength);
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
        if (symbolLength > 0) write(kg_diag_fd(), symbolLine, (size_t)symbolLength);
    }
    if (dladdr((void *)uc->uc_mcontext->__ss.__lr, &symbol) && symbol.dli_sname) {
        char lrLine[256];
        int lrLength = snprintf(lrLine, sizeof(lrLine), "crash-lr: %s+%ld (%s)\n",
                                symbol.dli_sname,
                                (long)((uintptr_t)uc->uc_mcontext->__ss.__lr -
                                       (uintptr_t)symbol.dli_saddr),
                                symbol.dli_fname ? symbol.dli_fname : "?");
        if (lrLength > 0) write(kg_diag_fd(), lrLine, (size_t)lrLength);
    }
    KGDarwinJITDumpRecentCalls();
    {
        void *frames[40];
        int count = backtrace(frames, 40);
        backtrace_symbols_fd(frames, count, kg_diag_fd());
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
    ssize_t ignored = write(kg_diag_fd(), line, (size_t)length);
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
    const char *watchMode = getenv("KAGURA_WATCH_STORE");
    if (!watchMode || strcmp(watchMode, "lldb") != 0) {
        struct sigaction trap;
        memset(&trap, 0, sizeof(trap));
        trap.sa_flags = SA_SIGINFO;
        trap.sa_sigaction = kg_watch_trap;
        sigemptyset(&trap.sa_mask);
        sigaction(SIGTRAP, &trap, NULL);
    }
    static HvCpu cpu;
    char error[512] = {0};
    const char *inherited = getenv("KAGURA_HARNESS_INHERIT_FD");
    if (inherited && inherited[0]) {
        char *end = NULL;
        long fd = strtol(inherited, &end, 10);
        if (!end || *end || fd < 0 || fd > 511) return 2;
        int descriptor = (int)fd;
        if (KGMachOSetInheritedFDs(&descriptor, 1) != 0) return 2;
    }
    if (KGMachOLoad(argv[1], argc - 1, argv + 1, &machine, &cpu, error,
                    sizeof(error)) != 0) {
        fprintf(stderr, "load: %s\n", error);
        return 1;
    }
    // A host-fork child runs its guest program in a nested call, so the
    // outermost KGMachORunMachine return in that process is the child's exit.
    int runStatus = KGMachORunMachine(&machine, &cpu);
    if (runStatus < 0) {
        fprintf(stderr, "run failed\n");
        return 1;
    }
    if (KGForkedChild()) {
        int childStatus = cpu.halted ? KGGuestExitStatus() : 128 + 11;
        if (getenv("KG_TRACE")) {
            char line[96];
            int n = snprintf(line, sizeof(line), "child exit status=%d\n", childStatus);
            if (n > 0) write(kg_diag_fd(), line, (size_t)n);
        }
        fflush(NULL);
        _exit(childStatus & 0xff);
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
