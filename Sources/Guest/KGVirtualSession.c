#include "KGVirtualSession.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;
enum { KGSessionFDLimit = 1024 };
struct KGVirtualSession {
    pthread_mutex_t lock;
    KGVirtualFDTable *table;
    char *cwd;
    char **envp;
    KGVirtualSessionPathMapFn pathMapper;
    void *pathMapperContext;
};
static pthread_mutex_t gResolverLock = PTHREAD_MUTEX_INITIALIZER;
static KGVirtualSessionResolveFn gResolver;
static void *gResolverContext;
static KGVirtualSessionImageResolveFn gImageResolver;
static void *gImageResolverContext;
static KGVirtualSessionReleaseFn gImageRelease;

void KGVirtualSessionSetImageResolver(KGVirtualSessionImageResolveFn resolver,
                                      void *context, KGVirtualSessionReleaseFn release) {
    pthread_mutex_lock(&gResolverLock);
    gImageResolver = resolver;
    gImageResolverContext = context;
    gImageRelease = release;
    pthread_mutex_unlock(&gResolverLock);
}

// Resolve without holding the lock across the (possibly dlopen'ing) callback.
static int kgResolve(const char *path, KGVirtualSessionMain **main, int *capabilities, void **handle) {
    KGVirtualSessionImageResolveFn image;
    void *imageContext;
    KGVirtualSessionResolveFn plain;
    void *plainContext;
    pthread_mutex_lock(&gResolverLock);
    image = gImageResolver; imageContext = gImageResolverContext;
    plain = gResolver; plainContext = gResolverContext;
    pthread_mutex_unlock(&gResolverLock);
    if (handle) *handle = NULL;
    if (image && image(imageContext, path, main, capabilities, handle) == 0) return 0;
    if (!plain) return -1;
    return plain(plainContext, path, main, capabilities);
}
static void kgRelease(void *handle) {
    KGVirtualSessionReleaseFn release;
    pthread_mutex_lock(&gResolverLock);
    release = gImageRelease;
    pthread_mutex_unlock(&gResolverLock);
    if (handle && release) release(handle);
}

typedef struct {
    KGVirtualFDTable *table;
    char *cwd;
    char **envp;
    KGVirtualSession *session; // owning session for nested spawns
    jmp_buf exitJump;          // set by the runner while the main executes
    int exitArmed;
    int exitStatus;
    void (*cleanup)(void *);   // runs after main or an exit-trap longjmp
    void *cleanupContext;
} KGRunContext;
static _Thread_local KGRunContext *gCurrent;
int KGVirtualSessionTLSIsActive(void) { return gCurrent != NULL; }
void KGVirtualSessionTLSSetCleanup(void (*cleanup)(void *), void *context) {
    if (!gCurrent) return;
    gCurrent->cleanup = cleanup;
    gCurrent->cleanupContext = context;
}
static void kgRunCleanup(KGRunContext *context) {
    void (*cleanup)(void *) = context->cleanup;
    void *argument = context->cleanupContext;
    context->cleanup = NULL;
    context->cleanupContext = NULL;
    if (cleanup) cleanup(argument);
}
// A tool's exit()/abort() must end only that tool. Returns 1 when it was captured
// (the caller must not return normally), 0 when no run is active.
int KGVirtualSessionTLSExit(int status) {
    if (!gCurrent || !gCurrent->exitArmed) return 0;
    gCurrent->exitStatus = ((status & 0xff) << 8);
    longjmp(gCurrent->exitJump, 1);
}

static void kgFreeVector(char **vector) {
    if (!vector) return;
    for (char **entry = vector; *entry; entry++) free(*entry);
    free(vector);
}
static char **kgCopyVector(char *const vector[], int environment) {
    size_t count = 0;
    if (vector) while (vector[count]) {
        if (environment && (vector[count][0] == '=' || !strchr(vector[count], '='))) { errno = EINVAL; return NULL; }
        if (++count > INT_MAX) { errno = E2BIG; return NULL; }
    }
    char **copy = calloc(count + 1, sizeof(*copy));
    if (!copy) return NULL;
    for (size_t i = 0; i < count; i++) {
        copy[i] = strdup(vector[i]);
        if (!copy[i]) { kgFreeVector(copy); return NULL; }
    }
    return copy;
}
static char *kgPath(const char *cwd, const char *path) {
    if (!path || !path[0]) { errno = EINVAL; return NULL; }
    if (path[0] == '/') return strdup(path);
    char *result = NULL;
    if (asprintf(&result, "%s%s%s", cwd, !strcmp(cwd, "/") ? "" : "/", path) < 0) return NULL;
    return result;
}
void KGVirtualSessionSetResolver(KGVirtualSessionResolveFn resolver, void *context) {
    pthread_mutex_lock(&gResolverLock);
    gResolver = resolver; gResolverContext = context;
    pthread_mutex_unlock(&gResolverLock);
}
KGVirtualSession *KGVirtualSessionCreate(char *const envp[]) {
    KGVirtualSession *session = calloc(1, sizeof(*session));
    if (!session) return NULL;
    int error = pthread_mutex_init(&session->lock, NULL);
    if (error) { free(session); errno = error; return NULL; }
    session->table = KGVFDCreate(KGSessionFDLimit);
    session->cwd = strdup("/");
    session->envp = kgCopyVector(envp ? envp : environ, 1);
    if (!session->table || !session->cwd || !session->envp) {
        int saved = errno;
        KGVirtualSessionDestroy(session); errno = saved; return NULL;
    }
    return session;
}
void KGVirtualSessionDestroy(KGVirtualSession *session) {
    if (!session) return;
    KGVFDDestroy(session->table); free(session->cwd); kgFreeVector(session->envp);
    pthread_mutex_destroy(&session->lock); free(session);
}
int KGVirtualSessionSetCwd(KGVirtualSession *session, const char *path) {
    if (!session) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&session->lock);
    char *next = kgPath(session->cwd, path);
    if (next) { free(session->cwd); session->cwd = next; }
    pthread_mutex_unlock(&session->lock);
    return next ? 0 : -1;
}
int KGVirtualSessionCopyCwd(KGVirtualSession *session, char *buffer, size_t size) {
    if (!session || !buffer || !size) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&session->lock);
    size_t length = strlen(session->cwd);
    if (length < size) memcpy(buffer, session->cwd, length + 1);
    pthread_mutex_unlock(&session->lock);
    if (length >= size) { errno = ERANGE; return -1; }
    return 0;
}
int KGVirtualSessionSetEnvp(KGVirtualSession *session, char *const envp[]) {
    if (!session || !envp) { errno = EINVAL; return -1; }
    char **copy = kgCopyVector(envp, 1);
    if (!copy) return -1;
    pthread_mutex_lock(&session->lock);
    char **old = session->envp; session->envp = copy;
    pthread_mutex_unlock(&session->lock);
    kgFreeVector(old); return 0;
}
// Inside a run the caller means ITS descriptor space; outside a run it means
// the session template. This keeps host-side wiring (SSH stdio, pipelines)
// separate from what a running tool sees.
static KGVirtualFDTable *kgTableFor(KGVirtualSession *session) {
    return (gCurrent && gCurrent->session == session) ? gCurrent->table : session->table;
}
int KGVirtualSessionOpen(KGVirtualSession *session, const char *path, int flags, mode_t mode) {
    if (!session) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&session->lock);
    char *resolved = kgPath(session->cwd, path);
    pthread_mutex_unlock(&session->lock);
    // FIFO/device open may block; never hold the context lock across native I/O.
    int result = resolved ? KGVFDOpen(kgTableFor(session), resolved, flags, mode) : -1;
    free(resolved); return result;
}
int KGVirtualSessionPipe(KGVirtualSession *session, int endpoints[2], int flags) {
    if (!session) { errno = EINVAL; return -1; }
    KGVirtualFDTable *table = kgTableFor(session);
    pthread_mutex_lock(&session->lock);
    int result = KGVFDPipe(table, endpoints, flags);
    pthread_mutex_unlock(&session->lock); return result;
}
int KGVirtualSessionClose(KGVirtualSession *session, int fd) {
    if (!session) { errno = EINVAL; return -1; }
    KGVirtualFDTable *table = kgTableFor(session);
    pthread_mutex_lock(&session->lock);
    int result = KGVFDClose(table, fd);
    pthread_mutex_unlock(&session->lock); return result;
}
int KGVirtualSessionDup2(KGVirtualSession *session, int source, int target) {
    if (!session) { errno = EINVAL; return -1; }
    KGVirtualFDTable *table = kgTableFor(session);
    pthread_mutex_lock(&session->lock);
    int result = KGVFDDup2(table, source, target);
    pthread_mutex_unlock(&session->lock); return result;
}
int KGVirtualSessionBindFD(KGVirtualSession *session, int hostFD, int target) {
    if (!session || target < 0 || target >= KGSessionFDLimit) { errno = EINVAL; return -1; }
    KGVirtualFDTable *table = kgTableFor(session);
    pthread_mutex_lock(&session->lock);
    int imported = KGVFDImport(table, hostFD, 0);
    int result = imported < 0 ? -1 : KGVFDDup2(table, imported, target);
    int saved = errno;
    if (imported >= 0 && imported != target) KGVFDClose(table, imported);
    pthread_mutex_unlock(&session->lock); errno = saved; return result < 0 ? -1 : 0;
}
int KGVirtualSessionExportFD(KGVirtualSession *session, int fd) {
    if (!session) { errno = EINVAL; return -1; }
    KGVirtualFDTable *table = kgTableFor(session);
    pthread_mutex_lock(&session->lock);
    int result = KGVFDExport(table, fd);
    pthread_mutex_unlock(&session->lock);
    return result;
}
void KGVirtualSessionSetPathMapper(KGVirtualSession *session,
                                   KGVirtualSessionPathMapFn mapper, void *context) {
    if (!session) return;
    pthread_mutex_lock(&session->lock);
    session->pathMapper = mapper;
    session->pathMapperContext = context;
    pthread_mutex_unlock(&session->lock);
}
ssize_t KGVirtualSessionRead(KGVirtualSession *session, int fd, void *buffer, size_t length) {
    if (!session) { errno = EINVAL; return -1; }
    return KGVFDRead(kgTableFor(session), fd, buffer, length);
}
ssize_t KGVirtualSessionWrite(KGVirtualSession *session, int fd, const void *buffer, size_t length) {
    if (!session) { errno = EINVAL; return -1; }
    return KGVFDWrite(kgTableFor(session), fd, buffer, length);
}
ssize_t KGVirtualSessionTLSWrite(int fd, const void *buffer, size_t length) {
    return gCurrent ? KGVFDWrite(gCurrent->table, fd, buffer, length) : write(fd, buffer, length);
}
ssize_t KGVirtualSessionTLSRead(int fd, void *buffer, size_t length) {
    return gCurrent ? KGVFDRead(gCurrent->table, fd, buffer, length) : read(fd, buffer, length);
}
int KGVirtualSessionTLSDprintf(int fd, const char *format, ...) {
    char *text = NULL;
    va_list arguments; va_start(arguments, format);
    int length = vasprintf(&text, format, arguments);
    va_end(arguments);
    if (length < 0) return -1;
    size_t offset = 0;
    while (offset < (size_t)length) {
        ssize_t written = KGVirtualSessionTLSWrite(fd, text + offset, (size_t)length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) { int saved = written ? errno : EIO; free(text); errno = saved; return -1; }
        offset += (size_t)written;
    }
    free(text); return length;
}
char *KGVirtualSessionTLSGetEnv(const char *name) {
    if (!name || !name[0] || strchr(name, '=')) return NULL;
    if (!gCurrent) return getenv(name);
    size_t length = strlen(name);
    for (char **entry = gCurrent->envp; *entry; entry++)
        if (!strncmp(*entry, name, length) && (*entry)[length] == '=') return *entry + length + 1;
    return NULL;
}
const char *KGVirtualSessionResolvePath(const char *path, char *buffer, size_t size) {
    if (!gCurrent || !path || path[0] == '/') return path;
    if (!buffer || !size) { errno = EINVAL; return NULL; }
    char *resolved = kgPath(gCurrent->cwd, path);
    if (!resolved) return NULL;
    size_t length = strlen(resolved);
    if (length >= size) { free(resolved); errno = ENAMETOOLONG; return NULL; }
    memcpy(buffer, resolved, length + 1); free(resolved); return buffer;
}

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t condition;
    int released, canceled;
} KGStartGate;
typedef struct {
    KGRunContext context;
    char **argv;
    KGVirtualSessionMain *main;
    void *imageHandle;
    int argc, status;
    KGStartGate *gate;
    pthread_t thread;
} KGStage;
static void kgFreeStage(KGStage *stage) {
    KGVFDDestroy(stage->context.table); stage->context.table = NULL;
    free(stage->context.cwd); kgFreeVector(stage->context.envp); kgFreeVector(stage->argv);
    if (stage->imageHandle) { kgRelease(stage->imageHandle); stage->imageHandle = NULL; }
}
static void *kgStageThread(void *argument) {
    KGStage *stage = argument;
    pthread_mutex_lock(&stage->gate->lock);
    while (!stage->gate->released) pthread_cond_wait(&stage->gate->condition, &stage->gate->lock);
    int canceled = stage->gate->canceled;
    pthread_mutex_unlock(&stage->gate->lock);
    if (!canceled) {
        KGRunContext *previous = gCurrent;
        gCurrent = &stage->context;
        stage->context.exitArmed = 1;
        if (setjmp(stage->context.exitJump) == 0) {
            int result = stage->main(stage->argc, stage->argv, stage->context.envp);
            stage->status = (result & 0xff) << 8;
        } else {
            stage->status = stage->context.exitStatus;
        }
        stage->context.exitArmed = 0;
        kgRunCleanup(&stage->context);
        gCurrent = previous;
    }
    // Close endpoints immediately on completion, not when the coordinator joins.
    // Otherwise joining an upstream writer can deadlock on a downstream reader.
    KGVFDDestroy(stage->context.table); stage->context.table = NULL;
    return NULL;
}
static int kgEnsureStdio(KGVirtualFDTable *table) {
    for (int fd = 0; fd < 3; fd++) if (KGVFDGetFDFlags(table, fd) < 0) {
        int opened = KGVFDOpen(table, "/dev/null", fd ? O_WRONLY : O_RDONLY, 0);
        if (opened < 0) return -1;
        if (opened != fd) {
            int result = KGVFDDup2(table, opened, fd), saved = errno;
            KGVFDClose(table, opened); errno = saved;
            if (result < 0) return -1;
        }
    }
    return 0;
}
static int kgConnect(KGVirtualFDTable *table, KGVirtualFDTable *pipes, int source, int target) {
    // Standard slots are reserved first, so a temporary import cannot replace
    // stdin while wiring stdout (or vice versa).
    int native = KGVFDExport(pipes, source);
    if (native < 0) return -1;
    int imported = KGVFDImport(table, native, 0), saved = errno;
    close(native); errno = saved;
    if (imported < 0) return -1;
    int result = KGVFDDup2(table, imported, target); saved = errno;
    KGVFDClose(table, imported); errno = saved;
    return result < 0 ? -1 : 0;
}
#ifdef KG_VIRTUAL_SESSION_TESTING
static atomic_int gFailThreadAfter = -1;
void KGVirtualSessionTestFailThreadAfter(int successes) { atomic_store(&gFailThreadAfter, successes); }
#endif
static int kgCreateThread(KGStage *stage) {
#ifdef KG_VIRTUAL_SESSION_TESTING
    int remaining = atomic_load(&gFailThreadAfter);
    if (remaining == 0) return EAGAIN;
    if (remaining > 0) atomic_fetch_sub(&gFailThreadAfter, 1);
#endif
    return pthread_create(&stage->thread, NULL, kgStageThread, stage);
}

static int kgApplyRedirections(KGVirtualFDTable *table, const char *cwd,
                               KGVirtualSessionPathMapFn mapper, void *mapperContext,
                               const KGVirtualRedirection *redirections, int count) {
    for (int i = 0; i < count; i++) {
        const KGVirtualRedirection *r = &redirections[i];
        if (r->kind == KGVirtualRedirectionClose) {
            if (r->fd < 0 || r->fd >= KGSessionFDLimit) { errno = EINVAL; return -1; }
            if (KGVFDClose(table, r->fd) < 0 && errno != EBADF) return -1;
            errno = 0;
            continue;
        }
        if (!r->path && r->kind != KGVirtualRedirectionDup) { errno = EINVAL; return -1; }
        if (r->fd < 0 || r->fd >= KGSessionFDLimit) { errno = EINVAL; return -1; }
        if (r->kind == KGVirtualRedirectionDup) {
            if (KGVFDDup2(table, r->sourceFD, r->fd) < 0) return -1;
            continue;
        }
        const char *path = kgPath(cwd, r->path);
        if (!path) return -1;
        const char *resolved = path;
        char mapped[2048];
        if (mapper) {
            int create = r->kind != KGVirtualRedirectionRead;
            resolved = mapper(mapperContext, path, create, mapped, sizeof(mapped));
            if (!resolved) { free((char *)path); errno = EINVAL; return -1; }
        }
        int flags = r->kind == KGVirtualRedirectionRead ? O_RDONLY
                  : (r->kind == KGVirtualRedirectionAppend ? (O_WRONLY | O_CREAT | O_APPEND)
                                                           : (O_WRONLY | O_CREAT | O_TRUNC));
        int opened = KGVFDOpen(table, resolved, flags, 0644);
        int saved = errno;
        free((char *)path);
        errno = saved;
        if (opened < 0) return -1;
        int result = KGVFDDup2(table, opened, r->fd);
        saved = errno;
        if (opened != r->fd) KGVFDClose(table, opened);
        errno = saved;
        if (result < 0) return -1;
    }
    return 0;
}
static int kgRun(KGVirtualSession *session, const char *singlePath,
    char *const *const vectors[], const KGVirtualRedirection *const redirections[],
    const int redirectionCounts[], int count, int *exitStatus) {
    if (!session || !vectors || count <= 0) { errno = EINVAL; return -1; }
    // The configured per-context FD limit is a reported resource limit, not a
    // silent truncation of pipeline stages or argv.
    if ((size_t)count > KGSessionFDLimit / 2) { errno = EMFILE; return -1; }
    KGStage *stages = calloc((size_t)count, sizeof(*stages));
    int (*boundaries)[2] = calloc((size_t)count, sizeof(*boundaries));
    KGVirtualFDTable *pipes = KGVFDCreate(KGSessionFDLimit);
    int error = (!stages || !boundaries || !pipes) ? ENOMEM : 0;
    for (int i = 0; i < count && !error; i++) {
        if (!vectors[i] || !vectors[i][0] || !vectors[i][0][0] || (singlePath && !singlePath[0])) { error = EINVAL; break; }
        int capabilities = 0;
        void *handle = NULL;
        if (kgResolve(singlePath ? singlePath : vectors[i][0], &stages[i].main, &capabilities, &handle)) error = ENOENT;
        else if (!(capabilities & KGVirtualSessionCapSessionIO)) error = ENOTSUP;
        else if (!stages[i].main) error = ENOENT;
        else stages[i].imageHandle = handle;
    }
    if (!error) {
        pthread_mutex_lock(&session->lock);
        for (int i = 0; i < count && !error; i++) {
            stages[i].context.table = KGVFDClone(session->table);
            stages[i].context.session = session;
            stages[i].context.cwd = strdup(session->cwd);
            stages[i].context.envp = kgCopyVector(session->envp, 0);
            stages[i].argv = kgCopyVector(vectors[i], 0);
            if (!stages[i].context.table || !stages[i].context.cwd || !stages[i].context.envp || !stages[i].argv) error = errno ? errno : ENOMEM;
            else { while (stages[i].argv[stages[i].argc]) stages[i].argc++; }
        }
        pthread_mutex_unlock(&session->lock);
    }
    for (int i = 0; i < count - 1 && !error; i++) if (KGVFDPipe(pipes, boundaries[i], 0) < 0) error = errno;
    for (int i = 0; i < count && !error; i++) {
        KGVirtualFDTable *table = stages[i].context.table;
        KGVFDCloseOnExec(table);
        if (kgEnsureStdio(table) < 0) error = errno;
        else if (i && kgConnect(table, pipes, boundaries[i-1][0], 0) < 0) error = errno;
        else if (i < count - 1 && kgConnect(table, pipes, boundaries[i][1], 1) < 0) error = errno;
        else if (redirections && redirectionCounts && redirectionCounts[i] > 0) {
            pthread_mutex_lock(&session->lock);
            KGVirtualSessionPathMapFn mapper = session->pathMapper;
            void *mapperContext = session->pathMapperContext;
            pthread_mutex_unlock(&session->lock);
            if (kgApplyRedirections(table, stages[i].context.cwd, mapper, mapperContext,
                                    redirections[i], redirectionCounts[i]) < 0) error = errno;
        }
    }
    KGVFDDestroy(pipes); free(boundaries);
    if (!error) {
        KGStartGate gate = {0};
        error = pthread_mutex_init(&gate.lock, NULL);
        if (!error) {
            error = pthread_cond_init(&gate.condition, NULL);
            if (!error) {
                int started = 0;
                for (int i = 0; i < count; i++) {
                    stages[i].gate = &gate;
                    error = kgCreateThread(&stages[i]);
                    if (error) break;
                    started++;
                }
                pthread_mutex_lock(&gate.lock);
                gate.canceled = error != 0; gate.released = 1;
                pthread_cond_broadcast(&gate.condition);
                pthread_mutex_unlock(&gate.lock);
                for (int i = 0; i < started; i++) pthread_join(stages[i].thread, NULL);
                pthread_cond_destroy(&gate.condition);
            }
            pthread_mutex_destroy(&gate.lock);
        }
    }
    if (!error && exitStatus) *exitStatus = stages[count-1].status;
    if (stages) { for (int i = 0; i < count; i++) kgFreeStage(&stages[i]); free(stages); }
    if (error) { errno = error; return -1; }
    return 0;
}
int KGVirtualSessionRun(KGVirtualSession *session, const char *path, char *const argv[], int *exitStatus) {
    if (!path) { errno = EINVAL; return -1; }
    char *const *vectors[] = {argv};
    return kgRun(session, path, vectors, NULL, NULL, 1, exitStatus);
}
int KGVirtualSessionRunPipeline(KGVirtualSession *session, char *const *const stages[], int count, int *exitStatus) {
    return kgRun(session, NULL, stages, NULL, NULL, count, exitStatus);
}
int KGVirtualSessionRunPipelineRedirections(KGVirtualSession *session,
    char *const *const stages[], const KGVirtualRedirection *const redirections[],
    const int counts[], int stageCount, int *exitStatus) {
    if (!redirections || !counts) { errno = EINVAL; return -1; }
    for (int i = 0; i < stageCount; i++)
        if (counts[i] < 0 || (counts[i] > 0 && !redirections[i])) { errno = EINVAL; return -1; }
    return kgRun(session, NULL, stages, redirections, counts, stageCount, exitStatus);
}

// ---- asynchronous children (explicit-I/O replacement for fork+exec) ----

struct KGVirtualSessionJob {
    pthread_mutex_t lock;
    pthread_cond_t condition;
    pthread_t thread;
    KGVirtualFDTable *table;
    char **argv;
    KGVirtualSessionMain *main;
    KGRunContext context;
    int argc, done, status, started;
    void *imageHandle;
    KGVirtualSession *session;
};

static void *kgJobThread(void *argument) {
    KGVirtualSessionJob *job = argument;
    KGRunContext *previous = gCurrent;
    gCurrent = &job->context;
    int status;
    job->context.exitArmed = 1;
    if (setjmp(job->context.exitJump) == 0) {
        int result = job->main(job->argc, job->argv, job->context.envp);
        status = (result & 0xff) << 8;
    } else {
        status = job->context.exitStatus;
    }
    job->context.exitArmed = 0;
    kgRunCleanup(&job->context);
    gCurrent = previous;
    KGVFDDestroy(job->table);
    job->table = NULL;
    pthread_mutex_lock(&job->lock);
    job->status = status;
    job->done = 1;
    pthread_cond_broadcast(&job->condition);
    pthread_mutex_unlock(&job->lock);
    return NULL;
}

static void kgJobFree(KGVirtualSessionJob *job) {
    if (!job) return;
    if (job->table) KGVFDDestroy(job->table);
    kgFreeVector(job->argv);
    free(job->context.cwd);
    kgFreeVector(job->context.envp);
    if (job->imageHandle) { kgRelease(job->imageHandle); job->imageHandle = NULL; }
    pthread_cond_destroy(&job->condition);
    pthread_mutex_destroy(&job->lock);
    free(job);
}

int KGVirtualSessionSpawn(KGVirtualSession *session, char *const argv[],
                          const KGVirtualRedirection *redirections, int redirectionCount,
                          KGVirtualSessionJob **job) {
    if (!session || !argv || !argv[0] || !job) { errno = EINVAL; return -1; }
    if (redirectionCount < 0 || (redirectionCount > 0 && !redirections)) { errno = EINVAL; return -1; }
    KGVirtualSessionMain *mainFn = NULL;
    int capabilities = 0;
    void *imageHandle = NULL;
    if (kgResolve(argv[0], &mainFn, &capabilities, &imageHandle)) { errno = ENOENT; return -1; }
    if (!(capabilities & KGVirtualSessionCapSessionIO)) { kgRelease(imageHandle); errno = ENOTSUP; return -1; }
    if (!mainFn) { kgRelease(imageHandle); errno = ENOENT; return -1; }

    KGVirtualSessionJob *entry = calloc(1, sizeof(*entry));
    if (!entry) return -1;
    int error = pthread_mutex_init(&entry->lock, NULL);
    if (!error) error = pthread_cond_init(&entry->condition, NULL);
    if (error) {
        pthread_mutex_destroy(&entry->lock);
        free(entry);
        errno = error;
        return -1;
    }
    KGVirtualSessionPathMapFn mapper;
    void *mapperContext;
    pthread_mutex_lock(&session->lock);
    entry->table = KGVFDClone(session->table);
    entry->context.table = entry->table;
    entry->context.cwd = strdup(session->cwd);
    entry->context.envp = kgCopyVector(session->envp, 0);
    entry->argv = kgCopyVector(argv, 0);
    mapper = session->pathMapper;
    mapperContext = session->pathMapperContext;
    pthread_mutex_unlock(&session->lock);
    if (!entry->table || !entry->context.cwd || !entry->context.envp || !entry->argv) {
        error = errno ? errno : ENOMEM;
    } else {
        while (entry->argv[entry->argc]) entry->argc++;
        KGVFDCloseOnExec(entry->table);
        if (kgEnsureStdio(entry->table) < 0) error = errno;
        else if (redirectionCount > 0 &&
                 kgApplyRedirections(entry->table, entry->context.cwd, mapper, mapperContext,
                                     redirections, redirectionCount) < 0) error = errno;
    }
    if (!error) {
        entry->main = mainFn;
        entry->imageHandle = imageHandle;
        entry->session = session;
        entry->context.session = session;
#ifdef KG_VIRTUAL_SESSION_TESTING
        int remaining = atomic_load(&gFailThreadAfter);
        if (remaining == 0) error = EAGAIN;
        else if (remaining > 0) atomic_fetch_sub(&gFailThreadAfter, 1);
#endif
    }
    if (!error) {
        error = pthread_create(&entry->thread, NULL, kgJobThread, entry);
        if (!error) entry->started = 1;
    }
    if (error) { kgJobFree(entry); errno = error; return -1; }
    *job = entry;
    return 0;
}

int KGVirtualSessionJobPoll(KGVirtualSessionJob *job, int *status, int nonblock) {
    if (!job) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&job->lock);
    if (!job->done && !nonblock) {
        while (!job->done) pthread_cond_wait(&job->condition, &job->lock);
    }
    int done = job->done, value = job->status;
    pthread_mutex_unlock(&job->lock);
    if (done && status) *status = value;
    return done ? 0 : 1;
}

int KGVirtualSessionJobWait(KGVirtualSessionJob *job, int *status) {
    if (!job) { errno = EINVAL; return -1; }
    if (job->started) pthread_join(job->thread, NULL);
    int value = job->status;
    if (status) *status = value;
    kgJobFree(job);
    return 0;
}

int KGVirtualSessionJobCancel(KGVirtualSessionJob *job) {
    (void)job;
    errno = ENOTSUP; // native mains cannot be stopped safely
    return -1;
}

KGVirtualSession *KGVirtualSessionCurrent(void) {
    return gCurrent ? gCurrent->session : NULL;
}

int KGVirtualSessionSpawnWithNativeStdio(char *const argv[], int nativeIn,
    int nativeOut, int nativeErr, KGVirtualSessionJob **job) {
    if (!gCurrent || !gCurrent->session) { errno = EINVAL; return -1; }
    KGVirtualSession *session = gCurrent->session;
    const int natives[3] = {nativeIn, nativeOut, nativeErr};
    KGVirtualRedirection redirections[3];
    int sources[3] = {-1, -1, -1};
    int count = 0, error = 0;
    for (int target = 0; target < 3 && !error; target++) {
        if (natives[target] < 0) continue;
        int slot = KGSessionFDLimit - 1;
        for (; slot >= 3; slot--) {
            int probe = KGVirtualSessionExportFD(session, slot);
            if (probe < 0) break; // EBADF means the slot is free
            close(probe);
        }
        if (slot < 3) { error = EMFILE; break; }
        if (KGVirtualSessionBindFD(session, natives[target], slot) < 0) { error = errno; break; }
        sources[target] = slot;
        redirections[count++] = (KGVirtualRedirection){target, KGVirtualRedirectionDup, NULL, slot};
    }
    int result = -1;
    if (!error) {
        result = KGVirtualSessionSpawnInCurrentContext(argv, redirections, count, job);
        error = errno;
    }
    for (int target = 0; target < 3; target++)
        if (sources[target] >= 0) KGVirtualSessionClose(session, sources[target]);
    errno = error;
    return result;
}

int KGVirtualSessionSpawnInCurrentContext(char *const argv[],
    const KGVirtualRedirection *redirections, int redirectionCount,
    KGVirtualSessionJob **job) {
    if (!gCurrent || !gCurrent->session) { errno = EINVAL; return -1; }
    if (!argv || !argv[0] || !job) { errno = EINVAL; return -1; }
    if (redirectionCount < 0 || (redirectionCount > 0 && !redirections)) { errno = EINVAL; return -1; }
    KGVirtualSessionMain *mainFn = NULL;
    int capabilities = 0;
    void *imageHandle = NULL;
    if (kgResolve(argv[0], &mainFn, &capabilities, &imageHandle)) { errno = ENOENT; return -1; }
    if (!(capabilities & KGVirtualSessionCapSessionIO)) { kgRelease(imageHandle); errno = ENOTSUP; return -1; }
    if (!mainFn) { kgRelease(imageHandle); errno = ENOENT; return -1; }

    KGVirtualSessionJob *entry = calloc(1, sizeof(*entry));
    if (!entry) return -1;
    int error = pthread_mutex_init(&entry->lock, NULL);
    if (!error) error = pthread_cond_init(&entry->condition, NULL);
    if (error) { pthread_mutex_destroy(&entry->lock); free(entry); errno = error; return -1; }

    // The child inherits THIS run's table, not the session template.
    entry->table = KGVFDClone(gCurrent->table);
    entry->context.table = entry->table;
    entry->context.cwd = strdup(gCurrent->cwd);
    entry->context.envp = kgCopyVector(gCurrent->envp, 0);
    entry->argv = kgCopyVector(argv, 0);
    entry->context.session = gCurrent->session;
    entry->session = gCurrent->session;
    if (!entry->table || !entry->context.cwd || !entry->context.envp || !entry->argv) {
        error = errno ? errno : ENOMEM;
    } else {
        while (entry->argv[entry->argc]) entry->argc++;
        KGVFDCloseOnExec(entry->table);
        if (kgEnsureStdio(entry->table) < 0) error = errno;
        else if (redirectionCount > 0 &&
                 kgApplyRedirections(entry->table, entry->context.cwd,
                                     gCurrent->session->pathMapper,
                                     gCurrent->session->pathMapperContext,
                                     redirections, redirectionCount) < 0) error = errno;
    }
    if (!error) {
        entry->main = mainFn;
        entry->imageHandle = imageHandle;
#ifdef KG_VIRTUAL_SESSION_TESTING
        int remaining = atomic_load(&gFailThreadAfter);
        if (remaining == 0) error = EAGAIN;
        else if (remaining > 0) atomic_fetch_sub(&gFailThreadAfter, 1);
#endif
    }
    if (!error) {
        error = pthread_create(&entry->thread, NULL, kgJobThread, entry);
        if (!error) entry->started = 1;
    }
    if (error) { kgJobFree(entry); errno = error; return -1; }
    *job = entry;
    return 0;
}
