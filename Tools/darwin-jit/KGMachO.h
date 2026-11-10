#ifndef KGMachO_h
#define KGMachO_h

#include <stddef.h>
#include <stdint.h>

#include "cpu.h"
#include "machine.h"

// Load a Darwin arm64 Mach-O executable into Henge's guest RAM and point the
// CPU at its entry. The image is mapped at a host address (identity guest
// PA=VA) and internal rebases are slid to it. Imports are resolved to guest
// trampolines for a small set of libc calls (write/read/open/close/exit/_exit/
// getpid); any other import fails the load.
int KGMachOLoad(const char *path, int argc, char *const argv[],
                HvMachine *machine, HvCpu *cpu, char *error, size_t errorSize);

// Name of a host import slot, for diagnostics.
const char *KGHostImportName(uint64_t index);

// EL0 Darwin syscall boundary. Henge calls this for `svc` from EL0 through the
// weak hv_user_svc_hook in core/exception.c. Returns 1 when handled.
int KGSyscall(HvCpu *cpu, uint32_t immediate);

#endif /* KGMachO_h */
