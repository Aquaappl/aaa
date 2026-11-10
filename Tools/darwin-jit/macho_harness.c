// Host-side test for KGMachOLoad: map a Darwin arm64 Mach-O into Henge, start
// at EL0 and service its SVCs. The iOS probe uses the same loader.
#include "KGMachO.h"
#include "dispatch.h"

#include <stdio.h>
#include <stdlib.h>

int hv_user_svc_hook(HvCpu *cpu, uint32_t immediate) {
    return KGSyscall(cpu, immediate);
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
    static HvCpu cpu;
    char error[512] = {0};
    if (KGMachOLoad(argv[1], &machine, &cpu, error, sizeof(error)) != 0) {
        fprintf(stderr, "load: %s\n", error);
        return 1;
    }
    int reason = hv_run(&cpu);
    printf("run reason=%d halted=%d pc=%llx x0=%llu\n", reason, cpu.halted,
           (unsigned long long)cpu.pc, (unsigned long long)cpu.x[0]);
    return cpu.halted ? 0 : 1;
}
