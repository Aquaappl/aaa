// Escapist — guest side of the RPC: every call carries the actor (EK_REQ_AS) when a fork()
// child is being emulated.
#include "EKGuest.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>

ek_ident_t ek_id;
ek_proc_t ek_proc;
int ek_log_fd = -1;

CFMutableDictionaryRef ek_req(void)
{
    return ek_dict_new();
}

int ek_call(uint32_t op, CFMutableDictionaryRef req, CFDictionaryRef *reply,
            const mach_port_t *ports, uint32_t nports, mach_msg_type_name_t disposition,
            mach_port_t **rports, uint32_t *nrports)
{
    if (reply) *reply = NULL;
    if (rports) { *rports = NULL; *nrports = 0; }
    if (!MACH_PORT_VALID(ek_proc.kport)) return ENOSYS;
    CFMutableDictionaryRef d = req;
    bool own = false;
    if (d == NULL) { d = ek_dict_new(); own = true; }
    if (ek_id.pid != ek_proc.basePid) ek_dict_set_int(d, EK_REQ_AS, ek_id.pid);
    int saved = errno;
    CFDictionaryRef r = NULL;
    mach_port_t *rp = NULL;
    uint32_t nrp = 0;
    kern_return_t kr = ek_rpc(ek_proc.kport, op, d, ports, nports, disposition ?: MACH_MSG_TYPE_COPY_SEND, &r, &rp, &nrp);
    if (own) CFRelease(d);
    errno = saved;
    if (kr != KERN_SUCCESS) return EIO;
    int err = (int)ek_dict_int(r, "errno", 0);
    if (rports) { *rports = rp; *nrports = nrp; }
    else if (rp) ek_free_ports(rp, nrp, true);
    if (reply) *reply = r;
    else if (r) CFRelease(r);
    return err;
}

int ek_call0(uint32_t op, CFMutableDictionaryRef req, CFDictionaryRef *reply)
{
    return ek_call(op, req, reply, NULL, 0, 0, NULL, NULL);
}

bool ek_log_quiet(void)
{
    static int quiet = -1;
    if (quiet < 0) {
        const char *q = getenv("EK_LOG_QUIET");
        quiet = q && q[0] == '1';
    }
    return quiet;
}

void ek_log_message(const char *kind, const char *msg)
{
    enum { kMax = 480 };
    char one[kMax + 48];
    size_t o = 0, len = msg ? strlen(msg) : 0, i = 0;
    for (; i < len && o < kMax; i++) {
        char c = msg[i];
        if (c == '\n' || c == '\r') {
            // a multi-line message stays on its line; runs of indentation are squeezed
            if (o && one[o - 1] != ' ') { one[o++] = ' '; }
            if (o + 2 < kMax) { one[o++] = '|'; one[o++] = ' '; }
            while (i + 1 < len && (msg[i + 1] == ' ' || msg[i + 1] == '\t' || msg[i + 1] == '\n')) i++;
            continue;
        }
        one[o++] = c == '\t' ? ' ' : c;
    }
    one[o] = '\0';
    if (i < len) snprintf(one + o, sizeof(one) - o, " …(+%zu bytes)", len - i);
    ek_log("%s %s", kind, one);
}

void ek_log(const char *fmt, ...)
{
    if (ek_log_fd < 0) return;
    int saved = errno;
    char line[2048];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);
    const char *name = strrchr(ek_proc.path, '/');
    int n = snprintf(line, sizeof(line), "%02d:%02d:%02d.%03d [%d %s] ", tm.tm_hour, tm.tm_min, tm.tm_sec,
                     (int)(tv.tv_usec / 1000), ek_id.pid, name ? name + 1 : ek_proc.path);
    va_list ap;
    va_start(ap, fmt);
    if (n > 0 && n < (int)sizeof(line)) n += vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(line) - 2) n = (int)sizeof(line) - 2;
    if (n > 0 && line[n - 1] != '\n') line[n++] = '\n';
    write(ek_log_fd, line, (size_t)n);
    errno = saved;
}
