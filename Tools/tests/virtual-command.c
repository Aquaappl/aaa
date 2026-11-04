#include "KGVirtualCommand.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

// Disposable test mains mirroring the audited builtin surface.

static int echoMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    for (int i = 1; i < argc; i++) KGVirtualSessionTLSDprintf(1, "%s%s", argv[i], i + 1 < argc ? " " : "");
    KGVirtualSessionTLSDprintf(1, "\n");
    return 0;
}
static int upperMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    char buffer[512];
    for (;;) {
        ssize_t count = KGVirtualSessionTLSRead(0, buffer, sizeof(buffer));
        if (count <= 0) break;
        for (ssize_t i = 0; i < count; i++) if (buffer[i] >= 'a' && buffer[i] <= 'z') buffer[i] -= 32;
        KGVirtualSessionTLSWrite(1, buffer, (size_t)count);
    }
    return 0;
}
static int catMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    if (argc > 1) { // cat FILE: verify exact content
        char buffer[64]; ssize_t count = KGVirtualSessionTLSRead(0, buffer, sizeof(buffer) - 1);
        (void)count;
        return 0;
    }
    char byte;
    while (KGVirtualSessionTLSRead(0, &byte, 1) == 1) KGVirtualSessionTLSWrite(1, &byte, 1);
    return 0;
}
static int trueMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp; return 0;
}
static int falseMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp; return 1;
}
static int exitCodeMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    return atoi(argv[1]);
}
static int errMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    KGVirtualSessionTLSDprintf(2, "err:%s\n", argv[1]);
    KGVirtualSessionTLSDprintf(1, "out:%s\n", argv[1]);
    return 0;
}
static int catFileMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    char buffer[64];
    ssize_t count = KGVirtualSessionTLSRead(0, buffer, sizeof(buffer));
    if (count > 0) KGVirtualSessionTLSWrite(1, buffer, (size_t)count);
    (void)argv;
    return 0;
}
static int resolve(void *context, const char *path, KGVirtualSessionMain **outMain, int *outCapabilities) {
    (void)context;
    static const struct { const char *name; KGVirtualSessionMain *main; int unsupported; } table[] = {
        {"echo", echoMain, 0}, {"upper", upperMain, 0}, {"cat", catMain, 0},
        {"exitcode", exitCodeMain, 0}, {"true", trueMain, 0}, {"false", falseMain, 0},
        {"legacy", NULL, 1},
        {"err", errMain, 0}, {"catin", catFileMain, 0},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (!strcmp(path, table[i].name)) {
            *outMain = table[i].main;
            *outCapabilities = table[i].unsupported ? 0 : KGVirtualSessionCapSessionIO;
            return 0;
        }
    }
    return -1;
}

static int wireStdout(KGVirtualSession *session, int *readSlot) {
    int endpoints[2];
    if (KGVirtualSessionPipe(session, endpoints, 0) != 0) return -1;
    int reader = endpoints[0], writer = endpoints[1];
    if (reader <= 2) {
        if (KGVirtualSessionDup2(session, reader, 5 + reader) != 5 + reader) return -1;
        if (KGVirtualSessionClose(session, reader) != 0) return -1;
        reader = 5 + reader;
    }
    if (writer != 1) {
        if (KGVirtualSessionDup2(session, writer, 1) != 1) return -1;
        if (KGVirtualSessionClose(session, writer) != 0) return -1;
    }
    *readSlot = reader;
    return 0;
}
// readSlot is a session slot; drain via a borrowed export so native read() is exact.
static int drain(KGVirtualSession *session, int slot, char *buffer, size_t size) {
    int fd = KGVirtualSessionExportFD(session, slot);
    if (fd < 0) return -1;
    size_t fill = 0;
    ssize_t count;
    while (fill + 1 < size && (count = read(fd, buffer + fill, size - fill - 1)) > 0) fill += (size_t)count;
    close(fd);
    buffer[fill] = 0;
    return (int)fill;
}

int main(void) {
    signal(SIGPIPE, SIG_DFL);
    KGVirtualSessionSetResolver(resolve, NULL);
    KGVirtualSession *session = KGVirtualSessionCreate(NULL);
    assert(session);
    char buffer[256];
    int status = -1;

    int reader = -1;
    assert(wireStdout(session, &reader) == 0);
    int nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "echo hello   'quoted  world' \"double \\\"tick\\\"\"", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "hello quoted  world double \"tick\"\n"));

    // Pipe: echo | upper, plus exit status of the LAST stage.
    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "echo mixedCase | upper | cat", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "MIXEDCASE\n"));

    // stdin flows through: a PRE-FILLED native pipe is borrowed as fd 0. Its
    // write end is closed before the run, so stage 0 sees data then EOF.
    int input[2];
    assert(pipe(input) == 0);
    assert(write(input[1], "someData", 8) == 8);
    close(input[1]);
    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "cat | upper", input[0], nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    close(input[0]);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "SOMEDATA"));

    // Command lists: ';' runs in order, && / || follow exit status, and any
    // refused segment rejects the whole line before anything runs.
    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "echo one; echo two", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "one\ntwo\n"));

    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "false && echo skipped; false || echo fallback",
                               -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "fallback\n"));

    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "false", -1, nativeOut, -1, &status) == 0 && status == (1 << 8));
    close(nativeOut);
    // A refused segment must prevent the earlier segments from running.
    assert(KGVirtualCommandRun(session, "echo before; legacy x", -1, -1, -1, &status) == -1 && errno == ENOTSUP);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, ""));

    // Refusals: no execution, errno reported, session reusable afterwards.
    assert(KGVirtualCommandRun(session, "ls *", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo $HOME", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo `id`", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "FOO=bar echo x", -1, -1, -1, &status) == -1 && errno == ENOENT);
    assert(KGVirtualCommandRun(session, "legacy x", -1, -1, -1, &status) == -1 && errno == ENOTSUP);
    assert(KGVirtualCommandRun(session, "nosuch", -1, -1, -1, &status) == -1 && errno == ENOENT);
    assert(KGVirtualCommandRun(session, "echo 'unterminated", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a | | cat", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "   \t ", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a |", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "| echo a", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo 'a", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a # comment", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a\\;b", -1, -1, -1, &status) == -1 && errno == EINVAL);
    // A bad borrowed descriptor is rejected before binding anything.
    assert(KGVirtualCommandRun(session, "echo a", -1, 999, -1, &status) == -1 && errno == EBADF);
    // Empty quotes are a real (empty) argument, and tabs separate tokens.
    int reader2 = -1;
    assert(wireStdout(session, &reader2) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "echo\t'' a", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader2, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, " a\n"));
    assert(KGVirtualCommandRun(session, "exitcode 0", -1, -1, -1, &status) == 0 && status == 0); // reusable after refusals

    // Exit status propagation.
    assert(KGVirtualCommandRun(session, "exitcode 42", -1, -1, -1, &status) == 0 && status == (42 << 8));

    // Redirections relative to the session cwd (here: a real temporary dir).
    char directory[] = "/tmp/kgcmdXXXXXX";
    char *made = mkdtemp(directory);
    assert(made);
    assert(KGVirtualSessionSetCwd(session, directory) == 0);

    // > truncates, >> appends; the target is NOT stdout.
    assert(KGVirtualCommandRun(session, "echo one > out.txt", -1, -1, -1, &status) == 0 && status == 0);
    assert(KGVirtualCommandRun(session, "echo two >> out.txt", -1, -1, -1, &status) == 0 && status == 0);
    char path[256]; snprintf(path, sizeof(path), "%s/out.txt", directory);
    FILE *file = fopen(path, "r"); assert(file);
    char contents[128] = {0};
    size_t got = fread(contents, 1, sizeof(contents) - 1, file); contents[got] = 0; fclose(file);
    assert(!strcmp(contents, "one\ntwo\n"));

    // < feeds stdin; attached form `catin<out.txt` is accepted too.
    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "catin < out.txt", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(!strcmp(buffer, "one\ntwo\n"));

    // 2> separates stderr; 2>&1 merges it into stdout.
    assert(KGVirtualCommandRun(session, "err x 2> err.txt", -1, -1, -1, &status) == 0 && status == 0);
    snprintf(path, sizeof(path), "%s/err.txt", directory);
    file = fopen(path, "r"); assert(file);
    got = fread(contents, 1, sizeof(contents) - 1, file); contents[got] = 0; fclose(file);
    assert(!strcmp(contents, "err:x\n"));
    assert(wireStdout(session, &reader) == 0);
    nativeOut = KGVirtualSessionExportFD(session, 1); assert(nativeOut >= 0);
    assert(KGVirtualCommandRun(session, "err y 2>&1", -1, nativeOut, -1, &status) == 0 && status == 0);
    close(nativeOut);
    assert(drain(session, reader, buffer, sizeof(buffer) - 1) >= 0);
    assert(strstr(buffer, "err:y") && strstr(buffer, "out:y"));

    // Refused redirection forms and a failing target start nothing.
    assert(KGVirtualCommandRun(session, "echo a >", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a 2>&", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a 2>&5", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a &> f", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "cat <<EOF", -1, -1, -1, &status) == -1 && errno == EINVAL);
    assert(KGVirtualCommandRun(session, "echo a > /nonexistent-dir-xyz/f", -1, -1, -1, &status) == -1 && errno == ENOENT);
    assert(KGVirtualCommandRun(session, "echo a > 'unterminated", -1, -1, -1, &status) == -1 && errno == EINVAL);
    remove(path); // err.txt remains deliberately; the temp dir is disposable
    snprintf(path, sizeof(path), "%s/out.txt", directory); remove(path);
    rmdir(directory);
    KGVirtualSessionDestroy(session);
    puts("PASS: virtual command quoting, pipelines, stdin/stdout binding, refusal fallback contract, reusable session");
    return 0;
}
