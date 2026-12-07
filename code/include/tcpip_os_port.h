/* OS & threading port abstraction for the formal TCP/IP runtime.
 *
 * Keeps host_runtime.c independent of POSIX, FreeRTOS, or bare-metal APIs.
 * Ports implement this ABI under code/ports/{nosys,posix,freertos}/.
 */
#ifndef TCPIP_OS_PORT_H
#define TCPIP_OS_PORT_H

#include <stddef.h>
#include <stdint.h>

#ifndef FSA_HOST_NO_SYS
#define FSA_HOST_NO_SYS 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*fsa_os_thread_fn)(void *arg);
typedef int64_t (*fsa_os_clock_fn)(void);

typedef struct fsa_os_deadline {
    int64_t sec;
    int64_t nsec;
} fsa_os_deadline_t;

int64_t fsa_os_monotonic_ms(void);
void fsa_os_set_clock_fn(fsa_os_clock_fn fn);

#if defined(FSA_HOST_NO_SYS) && (FSA_HOST_NO_SYS != 0)

typedef struct fsa_os_sync {
    uint8_t unused;
} fsa_os_sync_t;

static inline int fsa_os_sync_init(fsa_os_sync_t *s, uint16_t mbox_cap,
                                     int *sems_out, int *mboxes_out) {
    (void)s;
    (void)mbox_cap;
    if (sems_out) *sems_out = 0;
    if (mboxes_out) *mboxes_out = 0;
    return 0;
}

static inline void fsa_os_sync_deinit(fsa_os_sync_t *s) { (void)s; }
static inline void fsa_os_lock(fsa_os_sync_t *s) { (void)s; }
static inline void fsa_os_unlock(fsa_os_sync_t *s) { (void)s; }
static inline void fsa_os_notify_actor(fsa_os_sync_t *s) { (void)s; }
static inline void fsa_os_notify_app(fsa_os_sync_t *s) { (void)s; }

static inline void fsa_os_deadline_init(fsa_os_deadline_t *dl, uint32_t timeout_ms) {
    (void)timeout_ms;
    if (dl) {
        dl->sec = 0;
        dl->nsec = 0;
    }
}

static inline int fsa_os_wait_app_until(fsa_os_sync_t *s, const fsa_os_deadline_t *dl) {
    (void)s;
    (void)dl;
    return 1;
}

static inline void fsa_os_wait_actor_locked(fsa_os_sync_t *s, uint32_t wait_ms) {
    (void)s;
    (void)wait_ms;
}

static inline int fsa_os_thread_start(fsa_os_sync_t *s, fsa_os_thread_fn fn, void *arg) {
    (void)s;
    (void)fn;
    (void)arg;
    return 0;
}

static inline void fsa_os_thread_join(fsa_os_sync_t *s) { (void)s; }
static inline int fsa_os_has_threads(void) { return 0; }

#else /* Threaded OS port (POSIX, FreeRTOS, RTOS) */

typedef struct fsa_os_sync {
    uint64_t opaque[32];
} fsa_os_sync_t;

int fsa_os_sync_init(fsa_os_sync_t *s, uint16_t mbox_cap, int *sems_out, int *mboxes_out);
void fsa_os_sync_deinit(fsa_os_sync_t *s);
void fsa_os_lock(fsa_os_sync_t *s);
void fsa_os_unlock(fsa_os_sync_t *s);
void fsa_os_notify_actor(fsa_os_sync_t *s);
void fsa_os_notify_app(fsa_os_sync_t *s);
void fsa_os_deadline_init(fsa_os_deadline_t *dl, uint32_t timeout_ms);
int fsa_os_wait_app_until(fsa_os_sync_t *s, const fsa_os_deadline_t *dl);
void fsa_os_wait_actor_locked(fsa_os_sync_t *s, uint32_t wait_ms);
int fsa_os_thread_start(fsa_os_sync_t *s, fsa_os_thread_fn fn, void *arg);
void fsa_os_thread_join(fsa_os_sync_t *s);
int fsa_os_has_threads(void);

#endif /* FSA_HOST_NO_SYS */

#ifdef __cplusplus
}
#endif

#endif /* TCPIP_OS_PORT_H */
