// P1 Darwin user-mode bring-up harness.
//
// Runs a small arm64 guest program through Henge's CPU/JIT core, stops at
// `svc #0x80`, and implements the Darwin syscall boundary on the host. This
// proves three things independently of KAGURA:
//
//   1. the Henge core builds and executes arm64 code,
//   2. a guest PC/SVC stop is observable by the host,
//   3. a host syscall shim can service write/exit and resume the guest.
//
// It is deliberately not a process VM yet: no fork, no fd table, no Mach-O
// loader. Those are the next milestones in docs/darwin-jit-p0.md.
//
// Henge is GPL-2.0-or-later, so this combined harness is a GPL work.

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dispatch.h"
#include "machine.h"

extern const char kg_entry[], kg_svc_write[], kg_svc_exit[], kg_message[];

enum { DARWIN_SYS_EXIT = 1, DARWIN_SYS_WRITE = 4 };

static int handle_syscall(HvCpu *cpu, uint64_t pc) {
    uint64_t number = cpu->x[16];
    if (number == DARWIN_SYS_WRITE) {
        int fd = (int)cpu->x[0];
        const void *buffer = (const void *)(uintptr_t)cpu->x[1];
        size_t length = (size_t)cpu->x[2];
        ssize_t written = write(fd, buffer, length);
        printf("[sys] write(fd=%d, len=%zu) -> %zd\n", fd, length, written);
        cpu->x[0] = (uint64_t)written;
        return 0;
    }
    if (number == DARWIN_SYS_EXIT) {
        printf("[sys] exit(%llu)\n", (unsigned long long)cpu->x[0]);
        return 1;
    }
    printf("[sys] unsupported Darwin syscall %llu at %llx\n",
           (unsigned long long)number, (unsigned long long)pc);
    return -1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    static HvMachine machine;
    if (hv_machine_init(&machine, 4 << 20) != 0) {
        fprintf(stderr, "hv_machine_init failed\n");
        return 1;
    }
    size_t textSize = (size_t)((uintptr_t)kg_message + 6 - (uintptr_t)kg_entry);
    if (hv_machine_add_ram(&machine, (uint64_t)(uintptr_t)kg_entry, textSize,
                           (void *)kg_entry, 1) != 0) {
        fprintf(stderr, "guest text mapping failed\n");
        return 1;
    }
    uint8_t *stack = aligned_alloc(16384, 65536);
    if (!stack || hv_machine_add_ram(&machine, (uint64_t)(uintptr_t)stack, 65536,
                                     stack, 0) != 0) {
        fprintf(stderr, "guest stack mapping failed\n");
        return 1;
    }

    static HvCpu cpu;
    hv_cpu_reset(&cpu, &machine);
    cpu.cpacr_el1 = 3u << 20;       // FP/SIMD enabled
    cpu.pc = (uint64_t)(uintptr_t)kg_entry;
    cpu.sp = (uint64_t)(uintptr_t)stack + 32768;

    machine.trace = getenv("HV_TRACE") != NULL;
    uint64_t writePC = (uint64_t)(uintptr_t)kg_svc_write;
    uint64_t exitPC = (uint64_t)(uintptr_t)kg_svc_exit;
    uint64_t nextStop = writePC;

    for (int step = 0; step < 16; step++) {
        machine.stop_pc = nextStop;
        int reason = hv_run(&cpu);
        printf("[jit] step=%d reason=%d pc=%llx x16=%llu x0=%llu\n", step, reason,
               (unsigned long long)cpu.pc, (unsigned long long)cpu.x[16],
               (unsigned long long)cpu.x[0]);
        if (cpu.pc != writePC && cpu.pc != exitPC) {
            fprintf(stderr, "unexpected stop at %llx\n", (unsigned long long)cpu.pc);
            return 1;
        }
        int result = handle_syscall(&cpu, cpu.pc);
        if (result < 0) return 1;
        if (result > 0) return 0;
        uint64_t stoppedAt = cpu.pc;
        cpu.pc += 4;                 // resume after svc
        nextStop = (stoppedAt == writePC) ? exitPC : writePC;
    }
    fprintf(stderr, "guest did not exit\n");
    return 1;
}
