/* POSIX pthread + clock_gettime port implementation (FSA_HOST_NO_SYS=0). */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "tcpip_os_port.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <time.h>

static fsa_os_clock_fn g_posix_clock_fn = NULL;

void fsa_os_set_clock_fn(fsa_os_clock_fn fn) {
    g_posix_clock_fn = fn;
}

int64_t fsa_os_monotonic_ms(void) {
    struct timespec ts;
    if (g_posix_clock_fn) {
        return g_posix_clock_fn();
    }
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
    }
    return 0;
}

#if !(defined(FSA_HOST_NO_SYS) && (FSA_HOST_NO_SYS != 0))

typedef struct posix_os_sync {
    pthread_mutex_t lock;
    pthread_cond_t wake_cv;
    pthread_cond_t app_cv;
    pthread_t actor_thread;
    fsa_os_thread_fn fn;
    void *fn_arg;
    int sync_inited;
    int thread_started;
} posix_os_sync_t;

typedef char fsa_os_posix_sync_size_ok[(sizeof(posix_os_sync_t) <= sizeof(fsa_os_sync_t)) ? 1 : -1];

static void deadline_add_ms(struct timespec *ts, uint32_t ms) {
    ts->tv_sec += (time_t)(ms / 1000U);
    ts->tv_nsec += (long)(ms % 1000U) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static void *posix_thread_trampoline(void *arg) {
    posix_os_sync_t *p = (posix_os_sync_t *)arg;
    if (p && p->fn) {
        p->fn(p->fn_arg);
    }
    return NULL;
}

int fsa_os_sync_init(fsa_os_sync_t *s, uint16_t mbox_cap, int *sems_out, int *mboxes_out) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    (void)mbox_cap;
    if (!p) return -1;
    memset(p, 0, sizeof(*p));
    if (pthread_mutex_init(&p->lock, NULL) != 0) {
        return -1;
    }
    (void)pthread_cond_init(&p->wake_cv, NULL);
    (void)pthread_cond_init(&p->app_cv, NULL);
    p->sync_inited = 1;
    if (sems_out) *sems_out = 2;
    if (mboxes_out) *mboxes_out = 1;
    return 0;
}

void fsa_os_sync_deinit(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (!p || !p->sync_inited) return;
    (void)pthread_cond_destroy(&p->app_cv);
    (void)pthread_cond_destroy(&p->wake_cv);
    (void)pthread_mutex_destroy(&p->lock);
    p->sync_inited = 0;
}

void fsa_os_lock(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (p && p->sync_inited) {
        (void)pthread_mutex_lock(&p->lock);
    }
}

void fsa_os_unlock(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (p && p->sync_inited) {
        (void)pthread_mutex_unlock(&p->lock);
    }
}

void fsa_os_notify_actor(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (p && p->sync_inited) {
        (void)pthread_cond_signal(&p->wake_cv);
    }
}

void fsa_os_notify_app(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (p && p->sync_inited) {
        (void)pthread_cond_broadcast(&p->app_cv);
    }
}

void fsa_os_deadline_init(fsa_os_deadline_t *dl, uint32_t timeout_ms) {
    struct timespec ts;
    if (!dl) return;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    deadline_add_ms(&ts, timeout_ms);
    dl->sec = (int64_t)ts.tv_sec;
    dl->nsec = (int64_t)ts.tv_nsec;
}

int fsa_os_wait_app_until(fsa_os_sync_t *s, const fsa_os_deadline_t *dl) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    struct timespec ts;
    if (!p || !p->sync_inited || !dl) return 1;
    ts.tv_sec = (time_t)dl->sec;
    ts.tv_nsec = (long)dl->nsec;
    return (pthread_cond_timedwait(&p->app_cv, &p->lock, &ts) == ETIMEDOUT) ? 1 : 0;
}

void fsa_os_wait_actor_locked(fsa_os_sync_t *s, uint32_t wait_ms) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    struct timespec ts;
    if (!p || !p->sync_inited) return;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        deadline_add_ms(&ts, wait_ms);
        (void)pthread_cond_timedwait(&p->wake_cv, &p->lock, &ts);
    }
}

int fsa_os_thread_start(fsa_os_sync_t *s, fsa_os_thread_fn fn, void *arg) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (!p || !fn) return -1;
    p->fn = fn;
    p->fn_arg = arg;
    if (pthread_create(&p->actor_thread, NULL, posix_thread_trampoline, p) != 0) {
        return -1;
    }
    p->thread_started = 1;
    return 0;
}

void fsa_os_thread_join(fsa_os_sync_t *s) {
    posix_os_sync_t *p = (posix_os_sync_t *)s;
    if (!p || !p->thread_started) return;
    (void)pthread_join(p->actor_thread, NULL);
    p->thread_started = 0;
}

int fsa_os_has_threads(void) {
    return 1;
}

#endif
