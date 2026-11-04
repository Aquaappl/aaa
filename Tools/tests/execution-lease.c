#include "KGExecutionLease.h"
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>

static KGExecutionLease lease = KG_EXECUTION_LEASE_INITIALIZER;
static atomic_int active;
static void *releaseElsewhere(void *pointer) {
    uint64_t token = *(uint64_t *)pointer;
    assert(KGExecutionLeaseRelease(&lease, token) == 0);
    return NULL;
}
static void *contend(void *unused) {
    (void)unused;
    for (int i = 0; i < 1000; i++) {
        uint64_t token = KGExecutionLeaseAcquire(&lease, 1); assert(token);
        assert(atomic_fetch_add(&active, 1) == 0);
        assert(atomic_fetch_sub(&active, 1) == 1);
        assert(KGExecutionLeaseRelease(&lease, token) == 0);
    }
    return NULL;
}
int main(void) {
    uint64_t first = KGExecutionLeaseAcquire(&lease, 0); assert(first);
    assert(KGExecutionLeaseAcquire(&lease, 0) == 0 && errno == EBUSY);
    pthread_t reaper; assert(pthread_create(&reaper, NULL, releaseElsewhere, &first) == 0);
    assert(pthread_join(reaper, NULL) == 0);
    uint64_t second = KGExecutionLeaseAcquire(&lease, 0); assert(second && second != first);
    assert(KGExecutionLeaseRelease(&lease, first) == -1);
    assert(KGExecutionLeaseAcquire(&lease, 0) == 0 && errno == EBUSY);
    assert(KGExecutionLeaseRelease(&lease, second) == 0);
    assert(KGExecutionLeaseRelease(&lease, second) == -1);
    pthread_t workers[8];
    for (int i = 0; i < 8; i++) assert(pthread_create(&workers[i], NULL, contend, NULL) == 0);
    for (int i = 0; i < 8; i++) assert(pthread_join(workers[i], NULL) == 0);
    assert(active == 0);
    assert(pthread_cond_destroy(&lease.changed) == 0);
    assert(pthread_mutex_destroy(&lease.lock) == 0);
    puts("PASS: transferable execution lease, stale/double cleanup and 8000 contended acquisitions");
    return 0;
}
