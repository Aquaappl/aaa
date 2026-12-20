// Escapist — what a guest says and how it ends, into Escapist's logs.
//
// A guest's os_log / NSLog / syslog messages normally go to iOS's unified log, which Escapist
// cannot read; copies go to Logs/guest.log. A crash (fatal signal or uncaught Objective-C
// exception) is written there too, with a backtrace, before the process dies as it would have.
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/getsect.h>
#include <sys/ucontext.h>
#import <Foundation/Foundation.h>
#include "EKGuest.h"
#include <dlfcn.h>
#include <execinfo.h>
#include <os/log.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

extern int ek_log_fd;

// ---- os_log ----
// _os_log_impl(dso, log, type, format, buf, size): buf = [summary][count] then per argument
// [descriptor][size][data]. Enough of it is decoded to print the message: numbers, C strings and
// objects (a pointer, valid in this process).

static void ek_oslog_render(const char *fmt, const uint8_t *buf, uint32_t size, char *out, size_t outsz)
{
    size_t o = 0;
    uint32_t pos = 2;
    uint8_t count = size >= 2 ? buf[1] : 0;
    uint8_t used = 0;
    for (const char *f = fmt; *f && o + 1 < outsz; f++) {
        if (*f != '%') { out[o++] = *f; continue; }
        if (f[1] == '%') { out[o++] = '%'; f++; continue; }
        // skip flags / privacy annotations / length modifiers to the conversion
        const char *c = f + 1;
        if (*c == '{') { while (*c && *c != '}') c++; if (*c) c++; }
        while (*c && strchr("0123456789.-+ #*lhqjztL", *c)) c++;
        char conv = *c;
        f = c;
        if (used >= count || pos + 2 > size) { out[o++] = '?'; continue; }
        uint8_t isize = buf[pos + 1];
        const uint8_t *data = buf + pos + 2;
        pos += 2 + isize;
        used++;
        if (pos > size) break;
        char tmp[512];
        tmp[0] = '\0';
        if (conv == 's' && isize == 8) {
            const char *s = *(const char *const *)data;
            snprintf(tmp, sizeof(tmp), "%s", s ? s : "(null)");
        } else if (conv == '@' && isize == 8) {
            void *raw = NULL;
            memcpy(&raw, data, sizeof(raw));
            id obj = (__bridge id)raw;
            NSString *d = nil;
            @try { d = [obj description]; } @catch (__unused NSException *e) {}
            snprintf(tmp, sizeof(tmp), "%s", d ? d.UTF8String : "(null)");
        } else if (strchr("diouxXc", conv) && (isize == 4 || isize == 8 || isize == 2 || isize == 1)) {
            int64_t v = 0;
            if (isize == 8) memcpy(&v, data, 8);
            else if (isize == 4) { int32_t x; memcpy(&x, data, 4); v = x; }
            else if (isize == 2) { int16_t x; memcpy(&x, data, 2); v = x; }
            else v = (int8_t)data[0];
            if (conv == 'x') snprintf(tmp, sizeof(tmp), "%llx", (unsigned long long)v);
            else if (conv == 'X') snprintf(tmp, sizeof(tmp), "%llX", (unsigned long long)v);
            else if (conv == 'u') snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
            else if (conv == 'c') snprintf(tmp, sizeof(tmp), "%c", (char)v);
            else snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
        } else if ((conv == 'f' || conv == 'g' || conv == 'e') && isize == 8) {
            double d;
            memcpy(&d, data, 8);
            snprintf(tmp, sizeof(tmp), "%g", d);
        } else if (conv == 'p' && isize == 8) {
            void *p;
            memcpy(&p, data, 8);
            snprintf(tmp, sizeof(tmp), "%p", p);
        } else {
            snprintf(tmp, sizeof(tmp), "<%c>", conv ? conv : '?');
        }
        for (const char *t = tmp; *t && o + 1 < outsz; t++) out[o++] = *t;
    }
    out[o] = '\0';
}

static void ek_os_log_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size)
{
    if (format) {
        char msg[2048];
        ek_oslog_render(format, buf, size, msg, sizeof(msg));
        const char *t = type == OS_LOG_TYPE_ERROR ? "error" : type == OS_LOG_TYPE_FAULT ? "fault" : type == OS_LOG_TYPE_DEBUG ? "debug" : "log";
        char kind[16];
        snprintf(kind, sizeof(kind), "os_log[%s]", t);
        ek_log_message(kind, msg);
    }
    _os_log_impl(dso, log, type, format, buf, size);
}

static void ek_os_log_error_impl(void *dso, os_log_t log, os_log_type_t type, const char *format, uint8_t *buf, uint32_t size)
{
    ek_os_log_impl(dso, log, type, format, buf, size);
}

// ---- syslog / NSLog ----

static void ek_vsyslog(int pri, const char *fmt, va_list ap)
{
    char msg[2048];
    va_list cp;
    va_copy(cp, ap);
    vsnprintf(msg, sizeof(msg), fmt, cp);
    va_end(cp);
    char kind[16];
    snprintf(kind, sizeof(kind), "syslog[%d]", LOG_PRI(pri));
    ek_log_message(kind, msg);
    vsyslog(pri, fmt, ap);
}

static void ek_syslog(int pri, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    ek_vsyslog(pri, fmt, ap);
    va_end(ap);
}

static void ek_NSLogv(NSString *format, va_list ap)
{
    va_list cp;
    va_copy(cp, ap);
    NSString *s = [[NSString alloc] initWithFormat:format arguments:cp];
    va_end(cp);
    ek_log_message("NSLog", s.UTF8String ?: "");
    NSLogv(format, ap);
}

static void ek_NSLog(NSString *format, ...)
{
    va_list ap;
    va_start(ap, format);
    ek_NSLogv(format, ap);
    va_end(ap);
}

// ---- crashes ----

static void ek_write_str(const char *s)
{
    if (ek_log_fd >= 0) write(ek_log_fd, s, strlen(s));
}

// Text a register points to (an abort's reason: TCC's abort_with_payload names the missing
// privacy string there), read without faulting.
static void ek_crash_strings(void *uctx)
{
    if (uctx == NULL) return;
    ucontext_t *uc = uctx;
    if (uc->uc_mcontext == NULL) return;
    for (int r = 0; r < 29; r++) {
        uint64_t p = uc->uc_mcontext->__ss.__x[r] & 0x0000007fffffffffULL;
        if (p < 0x100000000ULL) continue;
        char buf[240];
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)p, sizeof(buf) - 1, (vm_address_t)buf, &got) != KERN_SUCCESS) continue;
        buf[got] = 0;
        size_t len = 0;
        while (len < got && buf[len] && ((unsigned char)buf[len] >= 0x20 || buf[len] == '\n')) len++;
        if (len < 12 || buf[len] != 0) continue;
        char line[320];
        snprintf(line, sizeof(line), "    x%d: \"%s\"\n", r, buf);
        ek_write_str(line);
    }
}

// The message a library leaves for the crash reporter before it traps (libdispatch's "BUG IN
// CLIENT OF LIBDISPATCH: …", Swift's fatal errors, malloc): each image's __crash_info section.
// apt-get stopped in libdispatch with SIGTRAP and the log could not say why (build a7029b94e8c1).
struct ek_crash_annotations { uint64_t version, message, signature, backtrace, message2; };

static void ek_crash_read_string(uint64_t addr, char *out, size_t size)
{
    out[0] = 0;
    if (addr < 0x100000000ULL) return;
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, size - 1, (vm_address_t)out, &got) != KERN_SUCCESS) { out[0] = 0; return; }
    out[got] = 0;
}

// Only text: a stale or non-string pointer gave lines like "crash info (CoreUI): g~\xee".
static bool ek_crash_printable(const char *msg)
{
    size_t n = 0;
    for (; msg[n]; n++) if ((unsigned char)msg[n] < 0x20 && msg[n] != '\n' && msg[n] != '\t') return false;
    return n >= 4;
}

static void ek_crash_image_info(const struct mach_header_64 *mh, const char *path)
{
    for (int s = 0; s < 2; s++) {
        unsigned long size = 0;
        const struct ek_crash_annotations *a = (const void *)getsectiondata(mh, s ? "__DATA_DIRTY" : "__DATA", "__crash_info", &size);
        if (a == NULL || size < sizeof(*a)) continue;
        uint64_t ptrs[2] = { a->message, a->message2 };
        for (int k = 0; k < 2; k++) {
            char msg[400];
            ek_crash_read_string(ptrs[k], msg, sizeof(msg));
            if (msg[0] == 0 || !ek_crash_printable(msg)) continue;
            const char *name = strrchr(path ?: "", '/');
            char line[520];
            snprintf(line, sizeof(line), "    crash info (%s): %s\n", name ? name + 1 : "?", msg);
            ek_write_str(line);
        }
    }
}

// dyld is not among the images _dyld_get_image_header lists, and it says why it stopped (a library
// it could not load, a symbol it could not find) in dyld_all_image_infos, not in a log. YouTube and
// Edge stopped in dyld while iOS's FramePacing dlopen()ed a library of the OS cryptex
// (libMetalMetricsInterpose.dylib) and the reason was nowhere.
static void ek_crash_dyld_info(void)
{
    struct task_dyld_info info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&info, &count) != KERN_SUCCESS || info.all_image_info_addr == 0) return;
    const struct dyld_all_image_infos *all = (const void *)info.all_image_info_addr;
    if (all->dyldImageLoadAddress) ek_crash_image_info((const void *)all->dyldImageLoadAddress, "dyld");
    char text[400], line[520];
    if (all->version >= 1 && all->errorMessage) {
        ek_crash_read_string((uint64_t)(uintptr_t)all->errorMessage, text, sizeof(text));
        if (text[0] && ek_crash_printable(text)) { snprintf(line, sizeof(line), "    dyld error: %s\n", text); ek_write_str(line); }
    }
    if (all->version >= 11) {
        const char *fields[3] = { all->errorClientOfDylibPath, all->errorTargetDylibPath, all->errorSymbol };
        const char *names[3] = { "client", "target", "symbol" };
        for (int i = 0; i < 3; i++) {
            if (!fields[i]) continue;
            ek_crash_read_string((uint64_t)(uintptr_t)fields[i], text, sizeof(text));
            if (!text[0] || !ek_crash_printable(text)) continue;
            snprintf(line, sizeof(line), "    dyld error %s: %s (kind %llu)\n", names[i], text, (unsigned long long)all->errorKind);
            ek_write_str(line);
        }
    }
}

static void ek_crash_info(void)
{
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header_64 *mh = (const void *)_dyld_get_image_header(i);
        if (mh != NULL) ek_crash_image_info(mh, _dyld_get_image_name(i));
    }
    ek_crash_dyld_info();
}

// Extension loss alone has no reliable signal. Mirror the fatal signal into
// this worker's command pipe before attempting a backtrace.
static volatile sig_atomic_t deckWorker;

static void ek_crash_signal(int sig, siginfo_t *info, void *uctx)
{
    char line[256];
    const char *name = strrchr(ek_proc.path, '/');
    snprintf(line, sizeof(line), "\n*** [%d %s] crashed: signal %d (%s), address %p\n", ek_id.pid, name ? name + 1 : ek_proc.path,
             sig, strsignal(sig), info ? info->si_addr : NULL);
    if (deckWorker) write(STDERR_FILENO, line, strlen(line));
    ek_write_str(line);
    if (sig == SIGTRAP && info && ek_dyld_map_stub() && (uint64_t)(uintptr_t)info->si_addr == ek_dyld_map_stub()) {
        // the breakpoint Escapist puts on dyld's mmap reached the process: the handler did not take it
        ek_write_str("    this is the breakpoint on dyld's mmap (EKDyldMap): its handler did not take it\n");
    }
    if (sig == SIGABRT || sig == SIGTRAP || sig == SIGILL) {
        ek_crash_info();
        ek_crash_strings(uctx);
    }
    void *frames[64];
    int n = backtrace(frames, 64);
    if (ek_log_fd >= 0) backtrace_symbols_fd(frames, n, ek_log_fd);
    // die the way it would have
    signal(sig, SIG_DFL);
    raise(sig);
}

static NSUncaughtExceptionHandler *gGuestHandler;

static void ek_exception(NSException *e)
{
    NSString *s = [NSString stringWithFormat:@"\n*** [%d] uncaught exception %@: %@\n%@\n", ek_id.pid, e.name, e.reason,
                   [e.callStackSymbols componentsJoinedByString:@"\n"]];
    ek_write_str(s.UTF8String ?: "");
    if (gGuestHandler) gGuestHandler(e);
}

static void ek_set_uncaught_handler(NSUncaughtExceptionHandler *h)
{
    gGuestHandler = h;
}

static NSUncaughtExceptionHandler *ek_get_uncaught_handler(void)
{
    return gGuestHandler;
}

void ek_crash_install(void)
{
    deckWorker = ek_proc.deckWorker;
    static uint8_t altstack[64 * 1024];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof(altstack), .ss_flags = 0 };
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = ek_crash_signal;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
    int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP, SIGSYS };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) sigaction(sigs[i], &sa, NULL);
    NSSetUncaughtExceptionHandler(ek_exception);
    ek_rebind((void *)NSSetUncaughtExceptionHandler, (void *)ek_set_uncaught_handler);
    ek_rebind((void *)NSGetUncaughtExceptionHandler, (void *)ek_get_uncaught_handler);
    ek_rebind((void *)_os_log_impl, (void *)ek_os_log_impl);
    ek_rebind_named("_os_log_error_impl", (void *)ek_os_log_error_impl);
    ek_rebind_named("_os_log_fault_impl", (void *)ek_os_log_error_impl);
    ek_rebind_named("_os_log_debug_impl", (void *)ek_os_log_error_impl);
    ek_rebind((void *)syslog, (void *)ek_syslog);
    ek_rebind((void *)vsyslog, (void *)ek_vsyslog);
    ek_rebind((void *)NSLog, (void *)ek_NSLog);
    ek_rebind((void *)NSLogv, (void *)ek_NSLogv);
}
