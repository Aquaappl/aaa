#ifndef KGVirtualFD_h
#define KGVirtualFD_h

#include <stddef.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <poll.h>

// Explicit I/O boundary for ported tools. No GOT hooks, libc FILE* substitution,
// process-global stdio mutation, or implicit host-FD fallback. errno is native.
// Tables have one owning context; callers must join users before destroying one.
// Clone copies descriptor slots/FD_CLOEXEC, but retains shared open descriptions.
typedef struct KGVirtualFDTable KGVirtualFDTable;
KGVirtualFDTable *KGVFDCreate(size_t limit);
KGVirtualFDTable *KGVFDClone(KGVirtualFDTable *parent);
void KGVFDDestroy(KGVirtualFDTable *table);

// Import borrows a host FD and duplicates it; export returns an owned host dup.
// flags is zero or FD_CLOEXEC. Import never assumes ownership of the caller's FD.
// Native dup semantics apply: imported/exported offsets and status flags are shared.
int KGVFDImport(KGVirtualFDTable *table, int hostFD, int flags);
int KGVFDExport(KGVirtualFDTable *table, int fd);
int KGVFDOpen(KGVirtualFDTable *table, const char *physicalPath, int flags, mode_t mode);
int KGVFDClose(KGVirtualFDTable *table, int fd);
int KGVFDDup(KGVirtualFDTable *table, int fd, int minimum, int flags);
int KGVFDDup2(KGVirtualFDTable *table, int source, int target);
int KGVFDGetFDFlags(KGVirtualFDTable *table, int fd);
int KGVFDSetFDFlags(KGVirtualFDTable *table, int fd, int flags);
int KGVFDGetStatusFlags(KGVirtualFDTable *table, int fd);
int KGVFDSetStatusFlags(KGVirtualFDTable *table, int fd, int flags);
void KGVFDCloseOnExec(KGVirtualFDTable *table);
// flags: O_CLOEXEC | O_NONBLOCK. Both endpoints publish atomically or neither does.
// Pipes suppress host SIGPIPE per descriptor; a broken writer returns EPIPE.
int KGVFDPipe(KGVirtualFDTable *table, int endpoints[2], int flags);
ssize_t KGVFDRead(KGVirtualFDTable *table, int fd, void *buffer, size_t length);
ssize_t KGVFDWrite(KGVirtualFDTable *table, int fd, const void *buffer, size_t length);
off_t KGVFDSeek(KGVirtualFDTable *table, int fd, off_t offset, int whence);
int KGVFDStat(KGVirtualFDTable *table, int fd, struct stat *result);
// Poll retains a snapshot of descriptions while blocked, not mutable slot numbers.
int KGVFDPoll(KGVirtualFDTable *table, struct pollfd *fds, nfds_t count, int timeout);

#endif
