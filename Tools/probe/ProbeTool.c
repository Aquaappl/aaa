//
//  ProbeTool.c
//  SBHost
//
//  Standalone probe tool dylib: three C mains exercising the ExecBridge paths from a
//  SEPARATE image (hooked: litehook rebinds this image's calls). This is structurally the
//  same as the real tool conversions (dpkg, dash, ...) — a compiled-from-source dylib with
//  main-style entry points registered under their logical paths.
//

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>

static void pr(const char *s) { write(1, s, strlen(s)); }
static void prx(const char *tag, unsigned long long v) {
    char buf[128]; int k = 0;
    const char *hex = "0123456789abcdef";
    while (*tag) buf[k++] = *tag++;
    buf[k++] = '=';
    for (int i = 60; i >= 0; i -= 4) buf[k++] = hex[(v >> i) & 0xf];
    buf[k++] = '\n';
    write(1, buf, (size_t)k);
}

__attribute__((visibility("default")))
int probe_main(int argc, char **argv, char **envp) {
    prx("argc", (unsigned long long)argc);
    prx("argv0", (unsigned long long)(uintptr_t)argv[0]);
    prx("argv1", (unsigned long long)(uintptr_t)(argc > 1 ? argv[1] : 0));
    prx("envp0", (unsigned long long)(uintptr_t)(envp[0] ?: 0));
    for (int i = 0; i < argc && i < 2; i++) {
        pr("argv bytes:");
        pr(argv[i] ?: "NULL");
        pr("\n");
    }
    const char *ad = getenv("DPKG_ADMINDIR");
    prx("ad", (unsigned long long)(uintptr_t)ad);
    pr("adval=");
    pr(ad ?: "(null)");
    pr("\n");
    printf("stdio-check printf works\n");
    fflush(stdout);
    return 7;
}

__attribute__((visibility("default")))
int probe_exit_main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    printf("probe-exit: before exit\n"); fflush(stdout);
    exit(11);   // must unwind to the bridge runner: the host must survive
}

__attribute__((visibility("default")))
int probe_exec_main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    printf("probe-exec: exec-ing probe main\n"); fflush(stdout);
    char *nargv[] = { "dpkg", "--probe-exec", NULL };
    execve("/var/jb/usr/bin/dpkg", nargv, envp);   // hooked: re-entry as probe_main, status 7
    printf("probe-exec: execve returned!\n"); fflush(stdout);
    return 99;
}

__attribute__((visibility("default")))
int probe_write_main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    const char *msg = "probe-write: raw stdout\n";
    write(1, msg, strlen(msg));
    return 0;
}
