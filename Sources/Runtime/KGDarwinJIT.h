#ifndef KGDarwinJIT_h
#define KGDarwinJIT_h
#include <stddef.h>

// P1 iOS bring-up probe. Returns 0 when the StikJIT dual mapping was created
// and the guest write/exit program completed; -1 otherwise. Writes details to
// $TMPDIR/kagura-darwin-jit.txt.
int KGDarwinJITProbeRun(void);

// Execute one Mach-O using the exact argument vector provided by the caller.
// Returns 0 if the runtime ran, or -1 on setup/load failure. On success,
// *waitStatus is the guest's wait(2)-encoded status, not a process exit code.
// The caller must arrange JIT entitlement, guest root, and file descriptors.
// The runtime uses process-global state: do not call concurrently or reuse the
// same process for another command until lifecycle teardown is implemented.
int KGDarwinJITRunCommand(const char *path, int argc, char *const argv[], int *waitStatus);
int KGDarwinJITRunCommandWithFDs(const char *path, int argc, char *const argv[],
                                const int *fds, size_t fdCount, int *waitStatus);

#endif /* KGDarwinJIT_h */
