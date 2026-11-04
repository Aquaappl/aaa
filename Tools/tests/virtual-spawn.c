#include "KGVirtualSession.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// The failure mode this test encodes: a reader exits early while a writer keeps
// writing. On the legacy runner that wedges the whole executor. A session child
// must instead see EPIPE, return, and leave the session usable.

static int producerMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)envp;
    size_t total = (size_t)strtoull(argv[1], NULL, 10);
    char buffer[4096];
    memset(buffer, 'P', sizeof(buffer));
    for (size_t sent = 0; sent < total; /**/) {
        ssize_t written = KGVirtualSessionTLSWrite(1, buffer, sizeof(buffer));
        if (written < 0 && errno == EINTR) continue;
        if (written < 0) {
            if (errno != EPIPE) fprintf(stderr, "producer write errno=%d (%s)\n", errno, strerror(errno));
            assert(errno == EPIPE); return 0;
        } // expected end
        sent += (size_t)written;
    }
    return 1; // never cut off -> the reader did not close
}
static int sinkMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    char buffer[256];
    while (KGVirtualSessionTLSRead(0, buffer, sizeof(buffer)) > 0) { }
    return 0;
}
static int statusMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    return atoi(argv[1]);
}

// Runs inside a session: spawn a big producer into a pipe, read a little, close
// the read end, wait, then prove the session still works.
static int driverMain(int argc, char *const argv[], char *const envp[]) {
    (void)argc; (void)argv; (void)envp;
    KGVirtualSession *session = KGVirtualSessionCurrent();
    assert(session);

    int endpoints[2];
    assert(KGVirtualSessionPipe(session, endpoints, 0) == 0);
    int reader = endpoints[0], writer = endpoints[1];
    // The current run must own the pipe it just created.
    int probe = KGVirtualSessionExportFD(session, writer);
    assert(probe >= 0);
    close(probe);

    char *producer[] = {(char *)"producer", (char *)"16777216", NULL};
    // Child: stdout -> pipe write end, and it must not keep the read end alive
    // (otherwise the pipe never reports EPIPE, exactly like a real shell).
    KGVirtualRedirection childSetup[] = {
        {1, KGVirtualRedirectionDup, NULL, writer},
        {reader, KGVirtualRedirectionClose, NULL, -1},
    };
    KGVirtualSessionJob *job = NULL;
    assert(KGVirtualSessionSpawnInCurrentContext(producer, childSetup, 2, &job) == 0);

    char buffer[1024];
    assert(KGVirtualSessionRead(session, reader, buffer, sizeof(buffer)) > 0);
    assert(KGVirtualSessionClose(session, reader) == 0); // early exit
    int status = -1;
    assert(KGVirtualSessionJobWait(job, &status) == 0);
    assert((status >> 8) == 0); // producer returned 0 after EPIPE
    assert(KGVirtualSessionClose(session, writer) == 0);

    // Same session still usable: a second child, polled non-blocking first.
    char *statusArg[] = {(char *)"status", (char *)"7", NULL};
    assert(KGVirtualSessionSpawnInCurrentContext(statusArg, NULL, 0, &job) == 0);
    int polls = 0;
    while (KGVirtualSessionJobPoll(job, &status, 1) == 1) {
        assert(++polls < 10000);
        usleep(1000);
    }
    assert(KGVirtualSessionJobWait(job, &status) == 0 && status == (7 << 8));

    // ENOTSUP/ENOENT children are refused and start nothing.
    char *legacy[] = {(char *)"legacy", NULL};
    assert(KGVirtualSessionSpawnInCurrentContext(legacy, NULL, 0, &job) == -1 && errno == ENOTSUP);
    char *missing[] = {(char *)"missing", NULL};
    assert(KGVirtualSessionSpawnInCurrentContext(missing, NULL, 0, &job) == -1 && errno == ENOENT);
    return 0;
}

static int resolve(void *context, const char *path, KGVirtualSessionMain **outMain, int *outCapabilities) {
    (void)context;
    static const struct { const char *name; KGVirtualSessionMain *main; int unsupported; } table[] = {
        {"producer", producerMain, 0}, {"sink", sinkMain, 0},
        {"status", statusMain, 0}, {"driver", driverMain, 0}, {"legacy", NULL, 1},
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

int main(void) {
    KGVirtualSessionSetResolver(resolve, NULL);
    KGVirtualSession *session = KGVirtualSessionCreate(NULL);
    assert(session);
    struct timespec started, finished;
    clock_gettime(CLOCK_MONOTONIC, &started);
    int status = -1;
    char *driver[] = {(char *)"driver", NULL};
    assert(KGVirtualSessionRun(session, "driver", driver, &status) == 0);
    clock_gettime(CLOCK_MONOTONIC, &finished);
    double seconds = (double)(finished.tv_sec - started.tv_sec) +
        (double)(finished.tv_nsec - started.tv_nsec) / 1e9;
    assert(status == 0); // driver's own asserts prove the semantics
    assert(seconds < 20.0); // an early-exit writer must not hang the session
    KGVirtualSessionDestroy(session);
    printf("PASS: session spawn/wait, EPIPE on early reader exit, poll, refused children (%.2fs)\n", seconds);
    return 0;
}
