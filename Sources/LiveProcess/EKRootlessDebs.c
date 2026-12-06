// Escapist — rootless packages installed like roothide ones (the loader's "Rootless packages" switch).
//
// With the switch on (EK_ROOTLESS_MODE_FLAG in the jbroot):
// - a package index that apt or Sileo moves into /var/lib/apt/lists lists the rootless packages as
//   roothide ones (EKRootlessIndex.c), so the package managers offer and install them as usual;
// - when dpkg is started on a .deb that is still rootless (iphoneos-arm64), the .deb is first
//   converted with RootHide Patcher's own script (patch.sh … AutoPatches, as the Patcher app does)
//   and dpkg gets the converted one. The conversion runs in the process that starts dpkg (apt, or the
//   loader's import), as root like dpkg itself;
// - when a package manager app (Sileo) looks into a downloaded rootless .deb with dpkg-deb, the file
//   is converted in place first (roothide Sileo checks the .deb's own Architecture and refuses it).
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
#include <crt_externs.h>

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

// Runs a jbroot program and waits; its output (stdout, and stderr if asked) in out. The exit status, or -1.
static int ek_run(const char *program, char *const argv[], char *out, size_t size, bool withStderr)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s%s", ek_proc.jbroot, program);
    int fds[2];
    if (pipe(fds) != 0) return -1;
    // the programs started here (dpkg-deb, patch.sh and its dpkg-deb) are not converted again
    char **env = *_NSGetEnviron();
    int envc = 0;
    while (env[envc]) envc++;
    char **envp = calloc(envc + 2, sizeof(char *));
    memcpy(envp, env, envc * sizeof(char *));
    envp[envc] = "EK_ROOTLESS_CONVERTING=1";
    pid_t pid = 0;
    // patch.sh needs root: from a package manager app (mobile) it is started as root like apt
    int errfd = withStderr ? fds[1] : -1;
    int r = ek_id.uid == 0 ? ek_task_spawn(&pid, path, argv, envp, NULL, -1, fds[1], errfd)
                          : ek_task_spawn_root(&pid, path, argv, envp, -1, fds[1], errfd);
    free(envp);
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

// Converts one .deb if it is rootless (iphoneos-arm64): 1 converted into outReal, 0 not rootless (or
// Patcher missing), -1 the conversion failed.
static int ek_rootless_convert_one(const char *real, const char *outReal)
{
    char ns[PATH_MAX], outNs[PATH_MAX];
    ek_ns_path(real, ns, sizeof(ns));
    ek_ns_path(outReal, outNs, sizeof(outNs));
    const char *name = strrchr(real, '/');
    name = name ? name + 1 : real;

    char arch[256];
    char *const query[] = { "dpkg-deb", "-f", ns, "Architecture", NULL };
    // stdout only: dpkg-deb warns about the control file on stderr (Felicity Pro's "Replaces" field), and
    // reading the warning as the architecture let the rootless .deb through to dpkg unconverted
    int qr = ek_run("/usr/bin/dpkg-deb", query, arch, sizeof(arch), false);
    bool rootless = false;
    for (char *line = strtok(arch, "\r\n"); line; line = strtok(NULL, "\r\n"))
        if (strcmp(line, "iphoneos-arm64") == 0) rootless = true;
    if (qr != 0) ek_log("rootless: %s: dpkg-deb -f Architecture failed (exit %d)", name, qr);
    if (!rootless) return 0;

    char patcher[PATH_MAX];
    snprintf(patcher, sizeof(patcher), "%s/Applications/Patcher.app/patch.sh", ek_proc.jbroot);
    if (access(patcher, R_OK) != 0) {
        ek_log("rootless: %s is a rootless package, but RootHide Patcher is not installed", name);
        return 0;
    }
    unlink(outReal);
    // patch.sh works in /var/mobile/RootHidePatcher, which the Patcher app makes when it is first
    // opened: right after Patcher was installed (as the converted package's pre-dependency, in the
    // same apt run) it was missing and mktemp failed ("No such file or directory")
    char work[PATH_MAX];
    snprintf(work, sizeof(work), "%s/var/mobile/RootHidePatcher", ek_proc.jbroot);
    mkdir(work, 0755);
    snprintf(work, sizeof(work), "%s/var/tmp/com.roothide.patcher-Inbox", ek_proc.jbroot);
    mkdir(work, 0777);
    ek_log("rootless: converting %s with RootHide Patcher (AutoPatches)", name);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    static char log[16384];
    char *const conv[] = { "bash", "-p", "/Applications/Patcher.app/patch.sh", ns, outNs, "AutoPatches", NULL };
    int rc = ek_run("/bin/bash", conv, log, sizeof(log), true);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    struct stat st;
    if (rc != 0 || stat(outReal, &st) != 0) {
        ek_log("rootless: converting %s failed (exit %d, %.0f s)", name, rc, secs);
        ek_log_tail("patch.sh", log);
        return -1;
    }
    ek_log("rootless: %s converted in %.0f s", name, secs);
    return 1;
}

static void ek_rootless_cache_dir(char *out, size_t size)
{
    char var[PATH_MAX];
    snprintf(var, sizeof(var), "%s/var/cache/escapist", ek_proc.jbroot);
    mkdir(var, 0755);
    snprintf(out, size, "%s/rootless", var);
    mkdir(out, 0755);
}

// A package manager (Sileo) looks into a downloaded .deb with dpkg-deb before installing it, and
// roothide Sileo refuses one whose control says iphoneos-arm64 ("Not Updated … convert it via
// roothide Patcher"). With the switch on, the downloaded file is converted in place first, so the
// package manager sees — and later installs — the roothide one.
static void ek_rootless_convert_in_place(char *const argv[], int argc)
{
    static const char *actions[] = { "-R", "--raw-extract", "-e", "--control", "-x", "--extract", "-X", "--vextract",
                                     "-f", "--field", "-I", "--info", "-c", "--contents", "--ctrl-tarfile",
                                     "--fsys-tarfile", NULL };
    int at = -1;
    for (int i = 1; i < argc && at < 0; i++)
        for (const char **a = actions; *a; a++) if (strcmp(argv[i], *a) == 0) { at = i; break; }
    if (at < 0 || at + 1 >= argc) return;
    const char *arg = argv[at + 1];
    char real[PATH_MAX];
    ek_real_path(arg, real, sizeof(real));
    struct stat st;
    if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) return;
    FILE *f = fopen(real, "rb");
    if (f == NULL) return;
    char magic[8] = {0};
    size_t got = fread(magic, 1, 8, f);
    fclose(f);
    if (got != 8 || memcmp(magic, "!<arch>\n", 8) != 0) return;   // not a .deb

    char dir[PATH_MAX], outReal[PATH_MAX];
    ek_rootless_cache_dir(dir, sizeof(dir));
    snprintf(outReal, sizeof(outReal), "%s/in-place-%d.deb", dir, getpid());
    // patch.sh removes its input, so it gets a copy
    char copyReal[PATH_MAX];
    snprintf(copyReal, sizeof(copyReal), "%s/input-%d.deb", dir, getpid());
    unlink(copyReal);
    if (link(real, copyReal) != 0) {
        FILE *in = fopen(real, "rb"), *out = fopen(copyReal, "wb");
        char buf[65536];
        size_t n;
        bool ok = in && out;
        while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0) ok = fwrite(buf, 1, n, out) == n;
        if (in) fclose(in);
        if (out) fclose(out);
        if (!ok) { unlink(copyReal); return; }
    }
    int r = ek_rootless_convert_one(copyReal, outReal);
    unlink(copyReal);
    if (r != 1) return;
    if (rename(outReal, real) != 0) {
        ek_log("rootless: could not put the converted package in place of %s (errno %d)", arg, errno);
        unlink(outReal);
        return;
    }
    ek_log("rootless: %s is now the roothide package", arg);
}

char **ek_rootless_convert_debs(const char *path, char *const argv[])
{
    if (path == NULL || argv == NULL || ek_proc.jbrootLen == 0) return NULL;
    if (getenv("EK_ROOTLESS_CONVERTING")) return NULL;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    bool dpkg = strcmp(base, "dpkg") == 0;
    bool dpkgDeb = strcmp(base, "dpkg-deb") == 0 && ek_proc.bundleID[0] != 0;   // from a package manager app
    if ((!dpkg && !dpkgDeb) || !ek_rootless_mode()) return NULL;

    int argc = 0;
    while (argv[argc]) argc++;
    if (dpkgDeb) {
        ek_rootless_convert_in_place(argv, argc);
        return NULL;
    }

    char **out = NULL;
    for (int i = 1; i < argc; i++) {
        size_t n = strlen(argv[i]);
        if (n <= 4 || strcmp(argv[i] + n - 4, ".deb") != 0) continue;
        char real[PATH_MAX];
        ek_real_path(argv[i], real, sizeof(real));
        struct stat st;
        if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        const char *name = strrchr(real, '/') + 1;
        char dirReal[PATH_MAX], outName[PATH_MAX], outReal[PATH_MAX], outNs[PATH_MAX];
        ek_rootless_cache_dir(dirReal, sizeof(dirReal));
        strlcpy(outName, name, sizeof(outName));
        char *suffix = strstr(outName, "iphoneos-arm64.deb");
        if (suffix) strlcpy(suffix, "iphoneos-arm64e.deb", sizeof(outName) - (suffix - outName));
        else strlcat(outName, ".roothide.deb", sizeof(outName));
        snprintf(outReal, sizeof(outReal), "%s/%s", dirReal, outName);
        if (ek_rootless_convert_one(real, outReal) != 1) continue;
        ek_ns_path(outReal, outNs, sizeof(outNs));
        if (out == NULL) {
            out = calloc(argc + 1, sizeof(char *));
            for (int k = 0; k < argc; k++) out[k] = strdup(argv[k]);
        }
        free(out[i]);
        out[i] = strdup(outNs);
    }
    return out;
}
