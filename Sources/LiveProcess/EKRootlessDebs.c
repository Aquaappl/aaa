// Escapist — rootless packages installed like roothide ones (the loader's "Rootless packages" switch).
//
// With the switch on (EK_ROOTLESS_MODE_FLAG in the jbroot):
// - a package index that apt or Sileo moves into /var/lib/apt/lists lists the rootless packages as
//   roothide ones (EKRootlessIndex.c), so the package managers offer and install them as usual;
// - when dpkg is started on a .deb that is still rootless (iphoneos-arm64), the .deb is first
//   converted with RootHide Patcher's own script (patch.sh … AutoPatches, as the Patcher app does)
//   and dpkg gets the converted one. The conversion runs in the process that starts dpkg (apt, or the
//   loader's import), as root like dpkg itself.
#include "EKGuest.h"
#include "../Shared/EKRootlessIndex.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

bool ek_rootless_mode(void)
{
    if (ek_proc.jbrootLen == 0) return false;
    char flag[PATH_MAX];
    snprintf(flag, sizeof(flag), "%s" EK_ROOTLESS_MODE_FLAG, ek_proc.jbroot);
    return access(flag, F_OK) == 0;
}

void ek_rootless_index_written(const char *path)
{
    if (!ek_rootless_is_index(path) || !ek_rootless_mode()) return;
    int n = ek_rootless_index_rewrite(path, true);
    if (n != 0) {
        const char *base = strrchr(path, '/');
        ek_log("rootless: %s: %d rootless package(s) offered as roothide ones%s", base ? base + 1 : path, n < 0 ? 0 : n,
               n < 0 ? " — could not rewrite the index" : "");
    }
}

// A path as a jbroot program gave it → the real path.
static void ek_real_path(const char *arg, char *out, size_t size)
{
    if (strncmp(arg, "/rootfs/", 8) == 0) snprintf(out, size, "%s", arg + 7);
    else if (strncmp(arg, ek_proc.jbroot, ek_proc.jbrootLen) == 0) snprintf(out, size, "%s", arg);
    else if (arg[0] == '/') snprintf(out, size, "%s%s", ek_proc.jbroot, arg);
    else {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == NULL) strlcpy(cwd, "/", sizeof(cwd));
        snprintf(out, size, "%s/%s", cwd, arg);
    }
}

// A real path → as a jbroot program sees it.
static void ek_ns_path(const char *real, char *out, size_t size)
{
    if (strncmp(real, ek_proc.jbroot, ek_proc.jbrootLen) == 0) snprintf(out, size, "%s", real + ek_proc.jbrootLen);
    else snprintf(out, size, "/rootfs%s", real);
}

// Runs a jbroot program and waits; its output (stdout + stderr) in out. The exit status, or -1.
static int ek_run(const char *program, char *const argv[], char *out, size_t size)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s%s", ek_proc.jbroot, program);
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = 0;
    int r = ek_task_spawn(&pid, path, argv, NULL, NULL, -1, fds[1], fds[1]);
    close(fds[1]);
    size_t n = 0;
    if (out && size) out[0] = 0;
    for (;;) {
        char chunk[4096];
        ssize_t got = read(fds[0], chunk, sizeof(chunk));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        if (out && size > 1) {
            // keep the last part
            size_t room = size - 1;
            if ((size_t)got >= room) { memcpy(out, chunk + got - room, room); n = room; }
            else {
                if (n + got > room) { memmove(out, out + (n + got - room), room - got); n = room - got; }
                memcpy(out + n, chunk, got);
                n += got;
            }
            out[n] = 0;
        }
    }
    close(fds[0]);
    if (r != 0) return -1;
    int st = 0;
    pid_t w;
    do { w = ek_task_wait(pid, &st, 0); } while (w < 0 && errno == EINTR);
    return w < 0 ? -1 : WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void ek_log_tail(const char *what, const char *text)
{
    char copy[2048];
    strlcpy(copy, text, sizeof(copy));
    int lines = 0;
    for (char *p = copy + strlen(copy); p > copy; p--) if (*p == '\n' && ++lines > 12) { memmove(copy, p + 1, strlen(p + 1) + 1); break; }
    for (char *line = strtok(copy, "\n"); line; line = strtok(NULL, "\n")) ek_log("rootless: %s | %s", what, line);
}

char **ek_rootless_convert_debs(const char *path, char *const argv[])
{
    if (path == NULL || argv == NULL || ek_proc.jbrootLen == 0) return NULL;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strcmp(base, "dpkg") != 0 || !ek_rootless_mode()) return NULL;

    int argc = 0;
    bool anyDeb = false;
    for (; argv[argc]; argc++) {
        size_t n = strlen(argv[argc]);
        if (argc > 0 && n > 4 && strcmp(argv[argc] + n - 4, ".deb") == 0) anyDeb = true;
    }
    if (!anyDeb) return NULL;

    char **out = NULL;
    for (int i = 1; i < argc; i++) {
        size_t n = strlen(argv[i]);
        if (n <= 4 || strcmp(argv[i] + n - 4, ".deb") != 0) continue;
        char real[PATH_MAX], ns[PATH_MAX];
        ek_real_path(argv[i], real, sizeof(real));
        struct stat st;
        if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        ek_ns_path(real, ns, sizeof(ns));

        char arch[256];
        char *const query[] = { "dpkg-deb", "-f", ns, "Architecture", NULL };
        if (ek_run("/usr/bin/dpkg-deb", query, arch, sizeof(arch)) != 0) continue;
        arch[strcspn(arch, "\r\n")] = 0;
        if (strcmp(arch, "iphoneos-arm64") != 0) continue;

        const char *name = strrchr(real, '/') + 1;
        char patcher[PATH_MAX];
        snprintf(patcher, sizeof(patcher), "%s/Applications/Patcher.app/patch.sh", ek_proc.jbroot);
        if (access(patcher, R_OK) != 0) {
            ek_log("rootless: %s is a rootless package, but RootHide Patcher is not installed; dpkg will refuse it", name);
            continue;
        }
        char dirReal[PATH_MAX], outName[PATH_MAX], outReal[PATH_MAX], outNs[PATH_MAX];
        snprintf(dirReal, sizeof(dirReal), "%s/var/cache/escapist/rootless", ek_proc.jbroot);
        mkdir(dirReal, 0755);
        strlcpy(outName, name, sizeof(outName));
        char *suffix = strstr(outName, "iphoneos-arm64.deb");
        if (suffix) strlcpy(suffix, "iphoneos-arm64e.deb", sizeof(outName) - (suffix - outName));
        else strlcat(outName, ".roothide.deb", sizeof(outName));
        snprintf(outReal, sizeof(outReal), "%s/%s", dirReal, outName);
        ek_ns_path(outReal, outNs, sizeof(outNs));
        unlink(outReal);

        ek_log("rootless: converting %s with RootHide Patcher (AutoPatches)", name);
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        static char log[16384];
        char *const conv[] = { "bash", "-p", "/Applications/Patcher.app/patch.sh", ns, outNs, "AutoPatches", NULL };
        int rc = ek_run("/bin/bash", conv, log, sizeof(log));
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
        if (rc != 0 || stat(outReal, &st) != 0) {
            ek_log("rootless: converting %s failed (exit %d, %.0f s); dpkg gets it as it is", name, rc, secs);
            ek_log_tail("patch.sh", log);
            continue;
        }
        ek_log("rootless: %s converted in %.0f s → %s", name, secs, outName);
        if (out == NULL) {
            out = calloc(argc + 1, sizeof(char *));
            for (int k = 0; k < argc; k++) out[k] = strdup(argv[k]);
        }
        free(out[i]);
        out[i] = strdup(outNs);
    }
    return out;
}
