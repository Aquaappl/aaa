#include "KGVirtualFD.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>

typedef struct {
    KGVirtualFDTable *table;
    unsigned char marker;
    size_t bytes;
    int producer;
} Pipeline;
static void *runPipeline(void *argument) {
    Pipeline *job = argument;
    unsigned char buffer[4096];
    memset(buffer, job->marker, sizeof(buffer));
    size_t total = 0;
    while (job->producer ? total < job->bytes : 1) {
        ssize_t count = job->producer
            ? KGVFDWrite(job->table, 1, buffer, sizeof(buffer))
            : KGVFDRead(job->table, 0, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        assert(count >= 0);
        if (!count) break;
        if (!job->producer) for (ssize_t i = 0; i < count; i++) assert(buffer[i] == job->marker);
        total += (size_t)count;
    }
    assert(total == job->bytes);
    KGVFDDestroy(job->table);
    return NULL;
}
static void parallelPipelines(void) {
    Pipeline jobs[4]; pthread_t threads[4];
    for (int i = 0; i < 2; i++) {
        KGVirtualFDTable *parent = KGVFDCreate(32);
        int endpoints[2]; assert(KGVFDPipe(parent, endpoints, 0) == 0);
        KGVirtualFDTable *producer = KGVFDClone(parent), *consumer = KGVFDClone(parent);
        assert(producer && consumer);
        assert(KGVFDDup2(producer, endpoints[1], 1) == 1);
        assert(KGVFDClose(producer, endpoints[0]) == 0);
        assert(KGVFDDup2(consumer, endpoints[0], 0) == 0);
        assert(KGVFDClose(consumer, endpoints[1]) == 0);
        KGVFDDestroy(parent);
        jobs[2*i] = (Pipeline){producer, (unsigned char)('A' + i), 4*1024*1024, 1};
        jobs[2*i+1] = (Pipeline){consumer, (unsigned char)('A' + i), 4*1024*1024, 0};
    }
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, runPipeline, &jobs[i]) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
}
static void descriptors(const char *path) {
    KGVirtualFDTable *table = KGVFDCreate(64); assert(table);
    int host = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600); assert(host >= 0);
    assert(write(host, "abcd", 4) == 4 && lseek(host, 0, SEEK_SET) == 0);
    int fd = KGVFDImport(table, host, FD_CLOEXEC); assert(fd == 0);
    int duplicate = KGVFDDup(table, fd, 10, 0); assert(duplicate == 10);
    char byte;
    assert(KGVFDRead(table, fd, &byte, 1) == 1 && byte == 'a');
    assert(KGVFDRead(table, duplicate, &byte, 1) == 1 && byte == 'b');
    assert(KGVFDGetFDFlags(table, fd) == FD_CLOEXEC && KGVFDGetFDFlags(table, duplicate) == 0);
    assert(KGVFDDup2(table, fd, fd) == fd && KGVFDGetFDFlags(table, fd) == FD_CLOEXEC);
    assert(KGVFDDup2(table, fd, 11) == 11 && KGVFDGetFDFlags(table, 11) == 0);
    assert(KGVFDDup2(table, 63, 11) == -1 && errno == EBADF);
    assert(KGVFDRead(table, 11, &byte, 1) == 1 && byte == 'c');
    KGVirtualFDTable *child = KGVFDClone(table); assert(child);
    assert(KGVFDSetFDFlags(child, 10, FD_CLOEXEC) == 0);
    assert(KGVFDGetFDFlags(table, 10) == 0);
    KGVFDCloseOnExec(child);
    assert(KGVFDRead(child, 0, &byte, 1) == -1 && errno == EBADF);
    assert(KGVFDRead(child, 10, &byte, 1) == -1 && errno == EBADF);
    assert(KGVFDRead(child, 11, &byte, 1) == 1 && byte == 'd');
    assert(KGVFDSeek(table, 0, 0, SEEK_SET) == 0);
    int exported = KGVFDExport(child, 11); assert(exported >= 3);
    assert(read(exported, &byte, 1) == 1 && byte == 'a'); close(exported);
    KGVFDDestroy(child); KGVFDDestroy(table);
    assert(fcntl(host, F_GETFD) >= 0); close(host);
    table = KGVFDCreate(4);
    fd = KGVFDOpen(table, path, O_RDONLY | O_CLOEXEC, 0); assert(fd == 0);
    struct stat result; assert(KGVFDStat(table, fd, &result) == 0 && result.st_size == 4);
    assert(KGVFDSetFDFlags(table, fd, 0) == 0);
    assert(KGVFDSetFDFlags(table, fd, 128) == -1 && errno == EINVAL);
    assert(KGVFDClose(table, fd) == 0);
    assert(KGVFDClose(table, fd) == -1 && errno == EBADF);
    assert(KGVFDRead(table, 0, &byte, 1) == -1 && errno == EBADF); // No host-stdin fallback.
    KGVFDDestroy(table);
}
static void pipes(void) {
    KGVirtualFDTable *table = KGVFDCreate(16);
    int endpoints[2]; assert(KGVFDPipe(table, endpoints, O_NONBLOCK | O_CLOEXEC) == 0);
    KGVirtualFDTable *child = KGVFDClone(table); assert(child);
    char byte;
    assert(KGVFDClose(table, endpoints[1]) == 0);
    assert(KGVFDRead(table, endpoints[0], &byte, 1) == -1 && errno == EAGAIN);
    assert(KGVFDWrite(child, endpoints[1], "z", 1) == 1);
    struct pollfd events[] = {{endpoints[0], POLLIN, 0}, {15, POLLIN, 0}, {-1, POLLIN, 0}};
    assert(KGVFDPoll(table, events, 3, 5000) == 2);
    assert(events[0].revents & POLLIN); assert(events[1].revents & POLLNVAL); assert(!events[2].revents);
    assert(KGVFDRead(table, endpoints[0], &byte, 1) == 1 && byte == 'z');
    assert(KGVFDClose(child, endpoints[1]) == 0);
    assert(KGVFDRead(table, endpoints[0], &byte, 1) == 0);
    KGVFDDestroy(child); KGVFDDestroy(table);

    table = KGVFDCreate(8); assert(KGVFDPipe(table, endpoints, 0) == 0);
    int duplicate = KGVFDDup(table, endpoints[0], 3, 0); assert(duplicate == 3);
    assert(KGVFDClose(table, endpoints[0]) == 0);
    assert(KGVFDWrite(table, endpoints[1], "x", 1) == 1);
    assert(KGVFDRead(table, duplicate, &byte, 1) == 1);
    assert(KGVFDClose(table, duplicate) == 0);
    assert(KGVFDWrite(table, endpoints[1], "x", 1) == -1 && errno == EPIPE); // Must not kill host.
    KGVFDDestroy(table);

    table = KGVFDCreate(1); endpoints[0] = 123; endpoints[1] = 456;
    assert(KGVFDPipe(table, endpoints, 0) == -1 && errno == EMFILE);
    assert(endpoints[0] == 123 && endpoints[1] == 456);
    assert(KGVFDGetFDFlags(table, 0) == -1 && errno == EBADF); // No partially installed reader.
    KGVFDDestroy(table);

    table = KGVFDCreate(8); assert(KGVFDPipe(table, endpoints, 0) == 0);
    duplicate = KGVFDDup(table, endpoints[0], 3, 0);
    assert(KGVFDSetStatusFlags(table, duplicate, O_NONBLOCK) == 0);
    assert(KGVFDGetStatusFlags(table, endpoints[0]) & O_NONBLOCK);
    assert(KGVFDRead(table, endpoints[0], &byte, 1) == -1 && errno == EAGAIN);
    KGVFDDestroy(table);
}
static void *descriptorWorker(void *argument) {
    KGVirtualFDTable *table = argument;
    for (int i = 0; i < 1000; i++) {
        int fd = KGVFDDup(table, 0, 1, FD_CLOEXEC); assert(fd > 0);
        KGVirtualFDTable *child = KGVFDClone(table); assert(child);
        assert(KGVFDClose(table, fd) == 0);
        // The child owns its snapshot even after the parent's slot is closed/reused.
        struct stat result; assert(KGVFDStat(child, fd, &result) == 0);
        KGVFDCloseOnExec(child);
        assert(KGVFDStat(child, fd, &result) == -1 && errno == EBADF);
        KGVFDDestroy(child);
    }
    return NULL;
}
static void descriptorConcurrency(const char *path) {
    KGVirtualFDTable *table = KGVFDCreate(64);
    assert(KGVFDOpen(table, path, O_RDONLY, 0) == 0);
    pthread_t workers[8];
    for (int i = 0; i < 8; i++) assert(pthread_create(&workers[i], NULL, descriptorWorker, table) == 0);
    for (int i = 0; i < 8; i++) assert(pthread_join(workers[i], NULL) == 0);
    KGVFDDestroy(table);
}
static size_t descriptorCount(void) {
    struct rlimit limit; assert(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    size_t count = 0;
    for (rlim_t fd = 0; fd < limit.rlim_cur; fd++) if (fcntl((int)fd, F_GETFD) >= 0) count++;
    return count;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    struct stat before[3], after;
    for (int i = 0; i < 3; i++) assert(fstat(i, &before[i]) == 0);
    int fdBaseline = dup(1); assert(fdBaseline >= 3); close(fdBaseline);
    size_t descriptorBaseline = descriptorCount();
    descriptors(argv[1]);
    descriptorConcurrency(argv[1]);
    for (int i = 0; i < 40; i++) { pipes(); parallelPipelines(); }
    int fdAfter = dup(1); assert(fdAfter == fdBaseline); close(fdAfter);
    assert(descriptorCount() == descriptorBaseline);
    for (int i = 0; i < 3; i++) {
        assert(fstat(i, &after) == 0);
        assert(before[i].st_dev == after.st_dev && before[i].st_ino == after.st_ino && before[i].st_mode == after.st_mode);
    }
    puts("PASS: virtual FD inheritance, offsets, flags, atomic pipe failure, EOF, EPIPE, poll, parallel 4MiB streams and unchanged host stdio");
    return 0;
}
