// apt-key verify compatibility: run the bootstrap gpgv in-process with the
// repository keyrings. Sileo invokes `sh apt-key verify -q --status-fd 1 ...`
// and parses gpgv's [GNUPG:] status lines from stdout.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char g_sbhHostHome[1024];
extern const char *KGBindfsMapPath(const char *path, char *buf, size_t n, int forceCreate);
int KGExecBridgeRunSync(const char *path, char *const argv[], char *const envp[]);
void KGExecBridgeFaInit(posix_spawn_file_actions_t *a);
void KGExecBridgeFaAddOpen(posix_spawn_file_actions_t *a, int fd, const char *path, int oflag, mode_t mode);
void KGExecBridgeFaAddDup2(posix_spawn_file_actions_t *a, int newfd, int target);
void KGExecBridgeFaDestroy(posix_spawn_file_actions_t *a);
int KGExecBridgePosixSpawn(pid_t *pid, const char *path,
                           const posix_spawn_file_actions_t *file_actions,
                           const posix_spawnattr_t *attr,
                           char *const argv[], char *const envp[]);
int KGExecBridgeWaitPid(pid_t pid, int *status, int options);

static void gpgv_log(const char *format, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, format);
    int length = vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (length <= 0) return;
    if (length > (int)sizeof(line) - 1) length = (int)sizeof(line) - 1;
    if (getenv("KAGURA_LOG_STDERR")) write(2, line, (size_t)length);
    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp";
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/kagura.log", tmp) >= (int)sizeof(path)) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) { write(fd, line, (size_t)length); close(fd); }
}

static int appendKeyring(char **args, int count, const char *path,
                         char **owned, int *nOwned) {
    char mapped[2048];
    // This function runs in the host image, whose libc calls are not path-hooked.
    // Resolve /var/jb to the bindfs copy before stat/exec; gpgv itself may use
    // either spelling because its guest image is rebound.
    const char *physical = KGBindfsMapPath(path, mapped, sizeof(mapped), 0);
    struct stat st;
    if (stat(physical, &st) || !S_ISREG(st.st_mode)) {
        if (getenv("KAGURA_GPGV_DEBUG"))
            gpgv_log("[gpgv] keyring missing path=%s physical=%s errno=%d\n", path, physical, errno);
        return count;
    }
    char *copy = strdup(physical);
    if (!copy) return count;
    args[count++] = (char *)"--keyring";
    args[count++] = copy;
    owned[(*nOwned)++] = copy;
    if (getenv("KAGURA_GPGV_DEBUG"))
        gpgv_log("[gpgv] keyring path=%s physical=%s\n", path, physical);
    return count;
}

int KGGpgvVerifyMain(int argc, char **argv, char **envp) {
    (void)envp;
    if (getenv("KAGURA_GPGV_DEBUG"))
        gpgv_log("[gpgvverify] argc=%d a1=%s a2=%s a3=%s\n",
                 argc, argc > 1 ? argv[1] : "-", argc > 2 ? argv[2] : "-",
                 argc > 3 ? argv[3] : "-");
    char **args = (char **)calloc((size_t)argc + 64, sizeof(char *));
    if (!args) return 111;
    int count = 0;
    char *owned[64];
    int nOwned = 0;
    args[count++] = (char *)"gpgv";
    count = appendKeyring(args, count, "/var/jb/etc/apt/trusted.gpg", owned, &nOwned);
    const char *directory = "/var/jb/etc/apt/trusted.gpg.d";
    char directoryMap[2048];
    DIR *dir = opendir(KGBindfsMapPath(directory, directoryMap, sizeof(directoryMap), 0));
    if (dir) {
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL && count < argc + 56) {
            size_t length = strlen(entry->d_name);
            if (length < 4 || strcmp(entry->d_name + length - 4, ".gpg") != 0) continue;
            char path[1024];
            if (snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name) >= (int)sizeof(path)) continue;
            count = appendKeyring(args, count, path, owned, &nOwned);
        }
        closedir(dir);
    }
    int first = 1;
    if (argc > 1 && strcmp(argv[1], "verify") == 0) first = 2;
    for (int i = first; i < argc && count < argc + 60; i++) args[count++] = argv[i];
    args[count] = NULL;
    if (count <= 1) {
        fputs("kagura-gpgv-verify: no signature arguments\n", stderr);
        free(args);
        return 111;
    }
    int status = KGExecBridgeRunSync("/var/jb/usr/bin/gpgv", args, NULL);
    for (int i = 0; i < nOwned; i++) free(owned[i]);
    free(args);
    if (status < 0) {
        fputs("kagura-gpgv-verify: in-process gpgv is unavailable\n", stderr);
        return 111;
    }
    return status;
}

// Device-only diagnostic: verify Documents/gpgtest/{Release,Release.gpg} with
// the repository keyrings and print a status summary to kagura.log.
int KGGpgvProbe(void) {
    char dir[1024], sig[1100], data[1100], log[1100], result[1100];
    const char *home = g_sbhHostHome[0] ? g_sbhHostHome : getenv("HOME");
    if (!home) home = "/var/mobile";
    snprintf(dir, sizeof(dir), "%s/Documents/gpgtest", home);
    snprintf(sig, sizeof(sig), "%s/Release.gpg", dir);
    snprintf(data, sizeof(data), "%s/Release", dir);
    snprintf(log, sizeof(log), "%s/gpgv-status.log", dir);
    snprintf(result, sizeof(result), "%s/result.txt", dir);
    int output = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (output < 0) { dprintf(2, "[gpgvprobe] cannot open %s\n", log); return 111; }
    posix_spawn_file_actions_t actions;
    KGExecBridgeFaInit(&actions);
    KGExecBridgeFaAddOpen(&actions, 0, "/dev/null", O_RDONLY, 0);
    KGExecBridgeFaAddDup2(&actions, output, 1);
    KGExecBridgeFaAddDup2(&actions, output, 2);
    char *args[] = {"kagura-gpgv-verify", "-q", "--status-fd", "1", sig, data, NULL};
    pid_t pid = -1;
    int spawned = KGExecBridgePosixSpawn(&pid, "/var/jb/usr/bin/kagura-gpgv-verify",
                                          &actions, NULL, args, NULL);
    KGExecBridgeFaDestroy(&actions);
    int status = -1;
    if (!spawned) KGExecBridgeWaitPid(pid, &status, 0);
    close(output);
    int good = 0, valid = 0, bad = 0, missing = 0;
    FILE *file = fopen(log, "r");
    char line[512];
    while (file && fgets(line, sizeof(line), file)) {
        if (strstr(line, "[GNUPG:] GOODSIG")) good++;
        else if (strstr(line, "[GNUPG:] VALIDSIG")) valid++;
        else if (strstr(line, "[GNUPG:] BADSIG") || strstr(line, "[GNUPG:] ERRSIG")) bad++;
        else if (strstr(line, "[GNUPG:] NO_PUBKEY")) missing++;
    }
    if (file) fclose(file);
    int exitStatus = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    int summary = open(result, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (summary >= 0) {
        dprintf(summary, "spawned=%d exit=%d good=%d valid=%d bad=%d missing=%d\n",
                spawned, exitStatus, good, valid, bad, missing);
        close(summary);
    }
    gpgv_log("[gpgvprobe] spawned=%d exit=%d good=%d valid=%d bad=%d missing=%d result=%s\n",
             spawned, exitStatus, good, valid, bad, missing, result);

    // Exercise the exact path Sileo uses: sh /var/jb/usr/bin/apt-key verify ...
    char aptLog[1100], aptResult[1100];
    snprintf(aptLog, sizeof(aptLog), "%s/apt-key-status.log", dir);
    snprintf(aptResult, sizeof(aptResult), "%s/apt-key-result.txt", dir);
    int aptOutput = open(aptLog, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (aptOutput >= 0) {
        posix_spawn_file_actions_t aptActions;
        KGExecBridgeFaInit(&aptActions);
        KGExecBridgeFaAddOpen(&aptActions, 0, "/dev/null", O_RDONLY, 0);
        KGExecBridgeFaAddDup2(&aptActions, aptOutput, 1);
        KGExecBridgeFaAddDup2(&aptActions, aptOutput, 2);
        char *aptArgs[] = {"sh", "/var/jb/usr/bin/apt-key", "verify", "-q",
                            "--status-fd", "1", sig, data, NULL};
        pid_t aptPid = -1;
        int aptSpawned = KGExecBridgePosixSpawn(&aptPid, "/var/jb/bin/sh",
                                                 &aptActions, NULL, aptArgs, NULL);
        KGExecBridgeFaDestroy(&aptActions);
        int aptStatus = -1;
        if (!aptSpawned) KGExecBridgeWaitPid(aptPid, &aptStatus, 0);
        close(aptOutput);
        int aptGood = 0, aptValid = 0, aptBad = 0, aptMissing = 0;
        FILE *aptFile = fopen(aptLog, "r");
        char aptLine[512];
        while (aptFile && fgets(aptLine, sizeof(aptLine), aptFile)) {
            if (strstr(aptLine, "[GNUPG:] GOODSIG")) aptGood++;
            else if (strstr(aptLine, "[GNUPG:] VALIDSIG")) aptValid++;
            else if (strstr(aptLine, "[GNUPG:] BADSIG") || strstr(aptLine, "[GNUPG:] ERRSIG")) aptBad++;
            else if (strstr(aptLine, "[GNUPG:] NO_PUBKEY")) aptMissing++;
        }
        if (aptFile) fclose(aptFile);
        int aptExit = WIFEXITED(aptStatus) ? WEXITSTATUS(aptStatus) : -1;
        int summaryFd = open(aptResult, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (summaryFd >= 0) {
            dprintf(summaryFd, "spawned=%d exit=%d good=%d valid=%d bad=%d missing=%d\n",
                    aptSpawned, aptExit, aptGood, aptValid, aptBad, aptMissing);
            close(summaryFd);
        }
        gpgv_log("[gpgvprobe] apt-key spawned=%d exit=%d good=%d valid=%d bad=%d missing=%d result=%s\n",
                 aptSpawned, aptExit, aptGood, aptValid, aptBad, aptMissing, aptResult);
    }
    return exitStatus < 0 ? 111 : exitStatus;
}
