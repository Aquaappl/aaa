#define _XOPEN_SOURCE 700
// Host-side test for KGMachOLoad: map a Darwin arm64 Mach-O into Henge, start
// at EL0 and service its SVCs. The iOS probe uses the same loader.
#include "KGMachO.h"
#include "dispatch.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>

int hv_user_svc_hook(HvCpu *cpu, uint32_t immediate) {
    return KGSyscall(cpu, immediate);
}

// Host code is called for every import, so report where a host-side crash hit
// instead of just dying with SIGSEGV.
static void kg_on_signal(int signal, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    char line[160];
    int length = snprintf(line, sizeof(line),
                          "signal=%d addr=%p pc=%p lr=%p x0=%p x1=%p x2=%llx\n",
                          signal, info->si_addr, (void *)uc->uc_mcontext->__ss.__pc,
                          (void *)uc->uc_mcontext->__ss.__lr,
                          (void *)uc->uc_mcontext->__ss.__x[0],
                          (void *)uc->uc_mcontext->__ss.__x[1],
                          (unsigned long long)uc->uc_mcontext->__ss.__x[2]);
    if (length > 0) write(2, line, (size_t)length);
    _exit(128 + signal);
}

// The iOS probe owns the runtime report file; the Mac harness has none.
void KGDarwinJITReportLine(const char *format, ...) {
    (void)format;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <macho>\n", argv[0]);
        return 2;
    }
    static HvMachine machine;
    if (hv_machine_init(&machine, 8 << 20) != 0) {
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
    int reason = 0;
    for (;;) {
        reason = hv_run(&cpu);
        if (!KGExecRequested()) break;
        const char *next = KGExecPath();
        fprintf(stderr, "exec -> %s\n", next);
        char execError[512] = {0};
        if (KGMachOLoad(next, KGExecArgc(), KGExecArgv(), &machine, &cpu,
                        execError, sizeof(execError)) != 0) {
            fprintf(stderr, "exec load: %s\n", execError);
            return 1;
        }
        KGExecClear();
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
    fprintf(stderr, "run reason=%d halted=%d pc=%llx x0=%llu\n", reason, cpu.halted,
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
