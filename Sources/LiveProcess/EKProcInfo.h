// Escapist — the parts of <sys/proc_info.h> / <libproc.h> the guest runtime uses. The iOS SDK
// has neither header (the functions are in libSystem); LiveContainer's copy (Tweaks/libproc.h)
// declares the functions and a few structures, the rest is here, as in XNU.
#pragma once
#include "Tweaks/libproc.h"
#include <stdint.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/types.h>

#ifndef PROC_ALL_PIDS
#define PROC_ALL_PIDS 1
#endif
#define EK_PROC_PIDTBSDINFO        3
#define EK_PROC_PIDT_SHORTBSDINFO  13
#define EK_PROX_FDTYPE_VNODE       1
#define EK_PROX_FDTYPE_SOCKET      2
#define EK_PROX_FDTYPE_PSHM        3
#define EK_PROX_FDTYPE_PIPE        6
#define EK_PROC_PIDFDVNODEINFO     1
#define EK_PROC_PIDFDSOCKETINFO    3
#define EK_PROC_PIDFDPSHMINFO      5
#define EK_PROC_PIDFDPIPEINFO      6
#define EK_PROC_FP_GUARDED         4

struct ek_proc_bsdinfo {
    uint32_t pbi_flags;
    uint32_t pbi_status;
    uint32_t pbi_xstatus;
    uint32_t pbi_pid;
    uint32_t pbi_ppid;
    uid_t pbi_uid;
    gid_t pbi_gid;
    uid_t pbi_ruid;
    gid_t pbi_rgid;
    uid_t pbi_svuid;
    gid_t pbi_svgid;
    uint32_t rfu_1;
    char pbi_comm[MAXCOMLEN];
    char pbi_name[2 * MAXCOMLEN];
    uint32_t pbi_nfiles;
    uint32_t pbi_pgid;
    uint32_t pbi_pjobc;
    uint32_t e_tdev;
    uint32_t e_tpgid;
    int32_t pbi_nice;
    uint64_t pbi_start_tvsec;
    uint64_t pbi_start_tvusec;
};

struct ek_proc_bsdshortinfo {
    uint32_t pbsi_pid;
    uint32_t pbsi_ppid;
    uint32_t pbsi_pgid;
    uint32_t pbsi_status;
    char pbsi_comm[MAXCOMLEN];
    uint32_t pbsi_flags;
    uid_t pbsi_uid;
    gid_t pbsi_gid;
    uid_t pbsi_ruid;
    gid_t pbsi_rgid;
    uid_t pbsi_svuid;
    gid_t pbsi_svgid;
    uint32_t pbsi_rfu;
};

int proc_listallpids(void *buffer, int buffersize);

// <sys/proc_info.h>: PROC_PIDFDPIPEINFO answers a proc_fileinfo followed by a pipe_info
struct ek_vinfo_stat {
    uint32_t vst_dev;
    uint16_t vst_mode;
    uint16_t vst_nlink;
    uint64_t vst_ino;
    uid_t vst_uid;
    gid_t vst_gid;
    int64_t vst_times[8];
    int64_t vst_size;
    int64_t vst_blocks;
    int32_t vst_blksize;
    uint32_t vst_flags;
    uint32_t vst_gen;
    uint32_t vst_rdev;
    int64_t vst_qspare[2];
};
struct ek_pipe_fdinfo {
    uint32_t fi_openflags;
    uint32_t fi_status;
    int64_t fi_offset;
    int32_t fi_type;
    uint32_t fi_guardflags;
    struct ek_vinfo_stat pipe_stat;
    uint64_t pipe_handle;
    uint64_t pipe_peerhandle;
    int pipe_status;
    int rfu_1;
};
_Static_assert(sizeof(struct ek_vinfo_stat) == 136, "vinfo_stat");
_Static_assert(__builtin_offsetof(struct ek_pipe_fdinfo, pipe_handle) == 160, "pipe_fdinfo");
