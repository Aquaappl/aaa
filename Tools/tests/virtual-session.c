#include "KGVirtualSession.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <sys/resource.h>

static atomic_int gMainsStarted;
static pthread_mutex_t gSnapshotLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gSnapshotCondition = PTHREAD_COND_INITIALIZER;
static int gSnapshotEntered, gSnapshotRelease;

// Disposable test mains. All route stdio through the session helpers; none
// touch the host's real descriptors.

static int markerMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    char buffer[4096];
    memset(buffer, argv[1][0], sizeof(buffer));
    size_t total = (size_t)strtoull(argv[2], NULL, 10);
    while (total) {
        size_t chunk = total < sizeof(buffer) ? total : sizeof(buffer);
        ssize_t written = KGVirtualSessionTLSWrite(1, buffer, chunk);
        if (written < 0 && errno == EINTR) continue;
        assert(written == (ssize_t)chunk);
        total -= (size_t)written;
    }
    (void)argc;
    return 0;
}
static int consumeMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    char expectedByte = argv[1][0];
    size_t expectedTotal = (size_t)strtoull(argv[2], NULL, 10);
    char buffer[4096];
    size_t seen = 0;
    for (;;) {
        ssize_t count = KGVirtualSessionTLSRead(0, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count == 0) break;
        assert(count > 0);
        for (ssize_t i = 0; i < count; i++) assert(buffer[i] == expectedByte);
        seen += (size_t)count;
    }
    assert(seen == expectedTotal);
    (void)argc;
    return 0;
}
static int upperMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    char buffer[512];
    for (;;) {
        ssize_t count = KGVirtualSessionTLSRead(0, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        for (ssize_t i = 0; i < count; i++) if (buffer[i] >= 'a' && buffer[i] <= 'z') buffer[i] -= 32;
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t written = KGVirtualSessionTLSWrite(1, buffer + offset, (size_t)(count - offset));
            if (written <= 0) return 1;
            offset += written;
        }
    }
    return 0;
}
static int echoMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    atomic_fetch_add(&gMainsStarted, 1);
    for (int i = 1; i < argc; i++) KGVirtualSessionTLSDprintf(1, "%s%s", argv[i], i + 1 < argc ? " " : "");
    KGVirtualSessionTLSDprintf(1, "\n");
    return 0;
}
static int grepMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    char line[2048];
    size_t fill = 0;
    char byte;
    for (;;) {
        ssize_t count = KGVirtualSessionTLSRead(0, &byte, 1);
        if (count <= 0) break;
        if (byte == '\n' || fill == sizeof(line) - 1) {
            line[fill] = 0;
            if (strstr(line, argv[1])) KGVirtualSessionTLSDprintf(1, "%s\n", line);
            fill = 0;
            if (byte == '\n') continue;
        }
        line[fill++] = byte;
    }
    if (fill) { line[fill] = 0; if (strstr(line, argv[1])) KGVirtualSessionTLSDprintf(1, "%s\n", line); }
    (void)argc;
    return 0;
}
static int cwdEnvMain(int argc, char *const argv[], char *const envp[]) {
    (void)envp;
    char resolved[2048];
    const char *cwd = KGVirtualSessionResolvePath("relative.txt", resolved, sizeof(resolved));
    KGVirtualSessionTLSDprintf(1, "cwd=%s user=%s arg=%s\n", cwd,
                            KGVirtualSessionTLSGetEnv("SESSION_USER") ?: "-", argv[1]);
    (void)argc;
    return 0;
}
static int exitCodeMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    return atoi(argv[1]);
}
static int brokenPipeMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    char buffer[4096];
    memset(buffer, 'X', sizeof(buffer));
    for (int i = 0; i < 4096; i++) { // 16 MiB against a reader that exits early
        ssize_t written = KGVirtualSessionTLSWrite(1, buffer, sizeof(buffer));
        if (written < 0) { if (errno == EINTR) continue; assert(errno == EPIPE); return 0; }
    }
    assert(!"writer was never cut off");
    return 0;
}
static int slowMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    usleep(200 * 1000);
    KGVirtualSessionTLSDprintf(1, "slow-done\n");
    return 0;
}
static int snapshotMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    pthread_mutex_lock(&gSnapshotLock);
    gSnapshotEntered = 1;
    pthread_cond_broadcast(&gSnapshotCondition);
    while (!gSnapshotRelease) pthread_cond_wait(&gSnapshotCondition, &gSnapshotLock);
    pthread_mutex_unlock(&gSnapshotLock);
    char path[4096];
    assert(KGVirtualSessionResolvePath("relative", path, sizeof(path)));
    assert(!strcmp(path, "/before/relative"));
    assert(!strcmp(argv[1], "original"));
    assert(!strcmp(KGVirtualSessionTLSGetEnv("SESSION_USER"), "before"));
    assert(KGVirtualSessionTLSGetEnv("HOME") == NULL); // No host-env fallback.
    char tiny[2];
    assert(KGVirtualSessionResolvePath("relative", tiny, sizeof(tiny)) == NULL && errno == ENAMETOOLONG);
    return 19;
}
static int longFormatMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    char *longText = malloc(20001); assert(longText);
    memset(longText, 'L', 20000); longText[20000] = 0;
    assert(KGVirtualSessionTLSDprintf(1, "%s", longText) == 20000);
    free(longText); return 0;
}
static int mutableMain(int argc, char *const argv[], char *const envp[]) {
    assert(argc == 2 && !strcmp(argv[1], "unchanged"));
    assert(!strcmp(envp[0], "SESSION_USER=mobile"));
    argv[1][0] = 'X'; envp[0][0] = 'X';
    return -1;
}

static int resolve(void *context, const char *path, KGVirtualSessionMain **outMain, int *outCapabilities) {
    (void)context;
    static const struct { const char *name; KGVirtualSessionMain *main; int unsupported; } table[] = {
        {"marker", markerMain, 0},
        {"consume", consumeMain, 0},
        {"upper", upperMain, 0},
        {"echo", echoMain, 0},
        {"grep", grepMain, 0},
        {"cwdenv", cwdEnvMain, 0},
        {"exitcode", exitCodeMain, 0},
        {"brokenpipe", brokenPipeMain, 0},
        {"slow", slowMain, 0},
        {"snapshot", snapshotMain, 0},
        {"longformat", longFormatMain, 0},
        {"mutable", mutableMain, 0},
        {"legacy", NULL, 1},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strcmp(path, table[i].name)) continue;
        *outCapabilities = table[i].unsupported ? 0 : KGVirtualSessionCapSessionIO;
        *outMain = table[i].main;
        return 0;
    }
    return -1;
}

// Unix-honest stdout wiring: the session's fd 1 becomes a pipe write end, so
// EOF only happens once the session itself closes it (runs clone their own
// references). Endpoint slot collisions are rescued like a real shell would.
static int wireStdout(KGVirtualSession *session, int *readSlot) {
    int endpoints[2];
    if (KGVirtualSessionPipe(session, endpoints, 0) != 0) return -1;
    int reader = endpoints[0], writer = endpoints[1];
    if (reader >= 0 && reader <= 2) {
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
static int unwireStdout(KGVirtualSession *session) { return KGVirtualSessionClose(session, 1); }

struct PipelineJob {
    KGVirtualSession *session;
    char marker;
    size_t bytes;
    int result;
};
static void *runPipelineJob(void *argument) {
    struct PipelineJob *job = argument;
    char marker[2] = {job->marker, 0};
    char amount[32];
    snprintf(amount, sizeof(amount), "%zu", job->bytes);
    char *producer[] = {marker, marker, amount, NULL};          // argv[0]="marker"
    producer[0] = (char *)"marker";
    char *consumer[] = {(char *)"consume", marker, amount, NULL};
    char *const *stages[] = {producer, consumer};
    int status = -1;
    job->result = KGVirtualSessionRunPipeline(job->session, stages, 2, &status);
    if (job->result == 0) job->result = status;
    return NULL;
}
struct SnapshotJob { KGVirtualSession *session; char **argv; int status; };
static void *runSnapshot(void *pointer) {
    struct SnapshotJob *job = pointer;
    assert(KGVirtualSessionRun(job->session, "snapshot", job->argv, &job->status) == 0);
    return NULL;
}
static size_t countFDs(void) {
    struct rlimit limit; assert(!getrlimit(RLIMIT_NOFILE, &limit));
    size_t count = 0;
    for (rlim_t fd = 0; fd < limit.rlim_cur; fd++) if (fcntl((int)fd, F_GETFD) >= 0) count++;
    return count;
}

int main(void) {
    signal(SIGPIPE, SIG_DFL); // proves the engine never raises a host SIGPIPE
    KGVirtualSessionSetResolver(resolve, NULL);
    char *environment[] = {(char *)"SESSION_USER=mobile", NULL};
    char byteBuffer[128];
    ssize_t got;
    int status = -1;
    size_t fdBaseline = countFDs();
    char hostCwd[4096]; assert(getcwd(hostCwd, sizeof(hostCwd)));

    KGVirtualSession *session = KGVirtualSessionCreate(environment);
    assert(session);

    // Run with captured stdout: data, then EOF once the session closes fd 1.
    int readSlot = -1;
    assert(wireStdout(session, &readSlot) == 0);
    char *echoVector[] = {(char *)"echo", (char *)"hello", (char *)"world", NULL};
    assert(KGVirtualSessionRun(session, "echo", echoVector, &status) == 0 && status == 0);
    got = KGVirtualSessionRead(session, readSlot, byteBuffer, sizeof(byteBuffer) - 1);
    assert(got > 0);
    byteBuffer[got] = 0;
    assert(strcmp(byteBuffer, "hello world\n") == 0);
    assert(unwireStdout(session) == 0);
    assert(KGVirtualSessionRead(session, readSlot, byteBuffer, 1) == 0);

    // Producer/consumer pipeline, 1 MiB, marker-checked end to end.
    char *m1[] = {(char *)"marker", (char *)"A", (char *)"1048576", NULL};
    char *c1[] = {(char *)"consume", (char *)"A", (char *)"1048576", NULL};
    char *const *stages1[] = {m1, c1};
    assert(KGVirtualSessionRunPipeline(session, stages1, 2, &status) == 0 && status == 0);

    // 3-stage: echo | grep | upper, output captured on session stdout.
    assert(wireStdout(session, &readSlot) == 0);
    char *s0[] = {(char *)"echo", (char *)"apple\nbanana\napricot", NULL};
    char *s1[] = {(char *)"grep", (char *)"ap", NULL};
    char *s2[] = {(char *)"upper", NULL};
    char *const *stages2[] = {s0, s1, s2};
    assert(KGVirtualSessionRunPipeline(session, stages2, 3, &status) == 0 && status == 0);
    assert(unwireStdout(session) == 0);
    char collected[64]; size_t fill = 0;
    while ((got = KGVirtualSessionRead(session, readSlot, byteBuffer, sizeof(byteBuffer))) > 0) {
        assert(fill + (size_t)got < sizeof(collected));
        memcpy(collected + fill, byteBuffer, (size_t)got);
        fill += (size_t)got;
    }
    collected[fill] = 0;
    assert(strcmp(collected, "APPLE\nAPRICOT\n") == 0);

    // cwd/env snapshots stay inside the session; another session is unaffected.
    KGVirtualSession *other = KGVirtualSessionCreate(NULL);
    assert(other);
    assert(KGVirtualSessionSetCwd(session, "/var/jb") == 0);
    assert(KGVirtualSessionSetCwd(session, "usr") == 0);
    char cwd[128];
    assert(KGVirtualSessionCopyCwd(session, cwd, sizeof(cwd)) == 0 && !strcmp(cwd, "/var/jb/usr"));
    assert(KGVirtualSessionCopyCwd(other, cwd, sizeof(cwd)) == 0 && !strcmp(cwd, "/"));
    assert(wireStdout(session, &readSlot) == 0);
    char *cwdVector[] = {(char *)"cwdenv", (char *)"arg", NULL};
    assert(KGVirtualSessionRun(session, "cwdenv", cwdVector, &status) == 0 && status == 0);
    got = KGVirtualSessionRead(session, readSlot, byteBuffer, sizeof(byteBuffer) - 1);
    assert(got > 0);
    byteBuffer[got] = 0;
    assert(strcmp(byteBuffer, "cwd=/var/jb/usr/relative.txt user=mobile arg=arg\n") == 0);
    assert(unwireStdout(session) == 0);

    // Capability gate and unknown paths are refused, not silently shared.
    char *legacyVector[] = {(char *)"legacy", NULL};
    assert(KGVirtualSessionRun(session, "legacy", legacyVector, &status) == -1 && errno == ENOTSUP);
    char *missingVector[] = {(char *)"missing", NULL};
    assert(KGVirtualSessionRun(session, "missing", missingVector, &status) == -1 && errno == ENOENT);
    int mainsBefore = atomic_load(&gMainsStarted);
    char *const *invalidPipeline[] = {echoVector, legacyVector};
    assert(KGVirtualSessionRunPipeline(session, invalidPipeline, 2, &status) == -1 && errno == ENOTSUP);
    assert(atomic_load(&gMainsStarted) == mainsBefore); // preflight starts no earlier side effects
    char *const *startFailure[] = {echoVector, echoVector};
    KGVirtualSessionTestFailThreadAfter(1);
    assert(KGVirtualSessionRunPipeline(session, startFailure, 2, &status) == -1 && errno == EAGAIN);
    assert(atomic_load(&gMainsStarted) == mainsBefore); // rollback must not join a blocked writer
    KGVirtualSessionTestFailThreadAfter(-1);
    for (int attempt = 0; attempt < 20; attempt++) {
        KGVirtualSessionTestFailThreadAfter(attempt % 2);
        assert(KGVirtualSessionRunPipeline(session, startFailure, 2, &status) == -1 && errno == EAGAIN);
    }
    KGVirtualSessionTestFailThreadAfter(-1);
    assert(atomic_load(&gMainsStarted) == mainsBefore);
    // Exit status propagation.
    char *exitVector[] = {(char *)"exitcode", (char *)"42", NULL};
    assert(KGVirtualSessionRun(session, "exitcode", exitVector, &status) == 0 && status == (42 << 8));

    // EPIPE without a host SIGPIPE: writer into a reader that is already gone.
    int dead[2]; assert(KGVirtualSessionPipe(session, dead, 0) == 0);
    assert(KGVirtualSessionClose(session, dead[0]) == 0); // reader slot (0 or 1)
    int writeSlot = dead[1];
    if (writeSlot != 1) {
        assert(KGVirtualSessionDup2(session, writeSlot, 1) == 1);
        assert(KGVirtualSessionClose(session, writeSlot) == 0);
    }
    char *broken[] = {(char *)"brokenpipe", NULL};
    assert(KGVirtualSessionRun(session, "brokenpipe", broken, &status) == 0 && status == 0);
    assert(unwireStdout(session) == 0);

    // Two concurrent pipelines in two sessions: isolated, both complete.
    KGVirtualSession *a = KGVirtualSessionCreate(environment);
    KGVirtualSession *b = KGVirtualSessionCreate(environment);
    assert(a && b);
    struct PipelineJob jobA = {a, 'P', 2097152, -1};
    struct PipelineJob jobB = {b, 'Q', 3145728, -1};
    pthread_t threads[2];
    assert(pthread_create(&threads[0], NULL, runPipelineJob, &jobA) == 0);
    assert(pthread_create(&threads[1], NULL, runPipelineJob, &jobB) == 0);
    assert(pthread_join(threads[0], NULL) == 0);
    assert(pthread_join(threads[1], NULL) == 0);
    assert(jobA.result == 0 && jobB.result == 0);
    // Also permit two pipelines to snapshot the SAME session concurrently.
    jobB.session = a;
    assert(!pthread_create(&threads[0], NULL, runPipelineJob, &jobA));
    assert(!pthread_create(&threads[1], NULL, runPipelineJob, &jobB));
    assert(!pthread_join(threads[0], NULL) && !pthread_join(threads[1], NULL));
    assert(jobA.result == 0 && jobB.result == 0);

    char *mutateVector[] = {(char *)"mutable", (char *)"unchanged", NULL};
    assert(!KGVirtualSessionRun(a, "mutable", mutateVector, &status) && status == (255 << 8));
    assert(!KGVirtualSessionRun(a, "mutable", mutateVector, &status));
    assert(!strcmp(mutateVector[1], "unchanged") && !strcmp(environment[0], "SESSION_USER=mobile"));

    FILE *capture = tmpfile(); assert(capture);
    assert(!KGVirtualSessionBindFD(b, fileno(capture), 1));
    char *longVector[] = {(char *)"longformat", NULL};
    assert(!KGVirtualSessionRun(b, "longformat", longVector, &status));
    assert(lseek(fileno(capture), 0, SEEK_END) == 20000); fclose(capture);

    char *beforeEnvironment[] = {(char *)"SESSION_USER=before", NULL};
    KGVirtualSession *snapshot = KGVirtualSessionCreate(beforeEnvironment); assert(snapshot);
    assert(!KGVirtualSessionSetCwd(snapshot, "/before"));
    char original[] = "original";
    char *snapshotVector[] = {(char *)"snapshot", original, NULL};
    struct SnapshotJob snapshotJob = {snapshot, snapshotVector, -1};
    pthread_t snapshotThread; assert(!pthread_create(&snapshotThread, NULL, runSnapshot, &snapshotJob));
    pthread_mutex_lock(&gSnapshotLock);
    while (!gSnapshotEntered) pthread_cond_wait(&gSnapshotCondition, &gSnapshotLock);
    assert(!KGVirtualSessionSetCwd(snapshot, "/after"));
    assert(!KGVirtualSessionSetEnvp(snapshot, environment)); original[0] = 'X';
    gSnapshotRelease = 1; pthread_cond_broadcast(&gSnapshotCondition);
    pthread_mutex_unlock(&gSnapshotLock);
    assert(!pthread_join(snapshotThread, NULL) && snapshotJob.status == (19 << 8));
    KGVirtualSessionDestroy(snapshot);

    // SetEnvp validation and rotation; later runs observe the new value.
    char *newEnvironment[] = {(char *)"SESSION_USER=root", NULL};
    assert(KGVirtualSessionSetEnvp(session, newEnvironment) == 0);
    assert(wireStdout(session, &readSlot) == 0);
    assert(KGVirtualSessionRun(session, "cwdenv", cwdVector, &status) == 0);
    assert(unwireStdout(session) == 0);
    got = KGVirtualSessionRead(session, readSlot, byteBuffer, sizeof(byteBuffer) - 1);
    assert(got > 0); byteBuffer[got] = 0;
    assert(strstr(byteBuffer, "user=root") != NULL);
    char *badEnvironment[] = {(char *)"NOTKV", NULL};
    assert(KGVirtualSessionSetEnvp(session, badEnvironment) == -1 && errno == EINVAL);
    assert(KGVirtualSessionCreate(badEnvironment) == NULL && errno == EINVAL);

    KGVirtualSessionDestroy(session);
    KGVirtualSessionDestroy(other);
    KGVirtualSessionDestroy(a);
    KGVirtualSessionDestroy(b);
    assert(countFDs() == fdBaseline);
    char afterCwd[4096]; assert(getcwd(afterCwd, sizeof(afterCwd)) && !strcmp(afterCwd, hostCwd));
    puts("PASS: virtual session pipeline isolation, EOF, EPIPE, cwd/env snapshots, capability gate, exit status, concurrent streams");
    return 0;
}
