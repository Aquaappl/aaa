#ifndef KGExecutionLease_h
#define KGExecutionLease_h

#include <errno.h>
#include <pthread.h>
#include <stdint.h>

// Transferable ownership of a legacy process-global resource. The mutex guards
// only bookkeeping; no thread leaves this API holding it. A shell may acquire
// on an event-loop worker and release on a reaper without violating pthread
// mutex ownership. Generation tokens prevent a stale close releasing a new job.
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    uint64_t generation;
    uint64_t owner;
} KGExecutionLease;
#define KG_EXECUTION_LEASE_INITIALIZER {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0}

static inline uint64_t KGExecutionLeaseAcquire(KGExecutionLease *lease, int wait) {
    pthread_mutex_lock(&lease->lock);
    while (lease->owner) {
        if (!wait) { pthread_mutex_unlock(&lease->lock); errno = EBUSY; return 0; }
        int error = pthread_cond_wait(&lease->changed, &lease->lock);
        if (error) { pthread_mutex_unlock(&lease->lock); errno = error; return 0; }
    }
    if (!++lease->generation) ++lease->generation;
    uint64_t token = lease->owner = lease->generation;
    pthread_mutex_unlock(&lease->lock);
    return token;
}
static inline int KGExecutionLeaseRelease(KGExecutionLease *lease, uint64_t token) {
    pthread_mutex_lock(&lease->lock);
    if (!token || lease->owner != token) {
        pthread_mutex_unlock(&lease->lock); errno = EINVAL; return -1;
    }
    lease->owner = 0;
    pthread_cond_broadcast(&lease->changed);
    pthread_mutex_unlock(&lease->lock);
    return 0;
}

#endif
