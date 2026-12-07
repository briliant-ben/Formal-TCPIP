/* FreeRTOS task + semaphore + queue OS port implementation. */
#include "tcpip_os_port.h"
#include "host_runtime.h"

#include <string.h>

#include "FreeRTOS.h"
#include "task.h"
#include "semphr.h"
#include "queue.h"

static fsa_os_clock_fn g_freertos_clock_fn = NULL;

void fsa_os_set_clock_fn(fsa_os_clock_fn fn) {
    g_freertos_clock_fn = fn;
}

int64_t fsa_os_monotonic_ms(void) {
    if (g_freertos_clock_fn) {
        return g_freertos_clock_fn();
    }
    return (int64_t)xTaskGetTickCount() * (int64_t)portTICK_PERIOD_MS;
}

typedef struct freertos_os_sync {
    SemaphoreHandle_t lock;
    SemaphoreHandle_t wake_sem;
    SemaphoreHandle_t app_sem;
    QueueHandle_t mbox_handle;
    TaskHandle_t actor_task;
    fsa_os_thread_fn fn;
    void *fn_arg;
} freertos_os_sync_t;

typedef char fsa_os_freertos_sync_size_ok[(sizeof(freertos_os_sync_t) <= sizeof(fsa_os_sync_t)) ? 1 : -1];

static void freertos_thread_trampoline(void *arg) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)arg;
    if (p && p->fn) {
        p->fn(p->fn_arg);
    }
    vTaskDelete(NULL);
}

int fsa_os_sync_init(fsa_os_sync_t *s, uint16_t mbox_cap, int *sems_out, int *mboxes_out) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    int sems = 0;
    int mboxes = 0;
    if (!p) return -1;
    memset(p, 0, sizeof(*p));
    p->lock = xSemaphoreCreateMutex();
    p->wake_sem = xSemaphoreCreateBinary();
    p->app_sem = xSemaphoreCreateBinary();
    p->mbox_handle = xQueueCreate((UBaseType_t)mbox_cap, (UBaseType_t)sizeof(uint16_t));
    if (p->lock) sems++;
    if (p->wake_sem) sems++;
    if (p->mbox_handle) mboxes++;
    if (sems_out) *sems_out = sems;
    if (mboxes_out) *mboxes_out = mboxes;
    return 0;
}

void fsa_os_sync_deinit(fsa_os_sync_t *s) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (!p) return;
    if (p->mbox_handle) {
        vQueueDelete(p->mbox_handle);
        p->mbox_handle = NULL;
    }
    if (p->app_sem) {
        vSemaphoreDelete(p->app_sem);
        p->app_sem = NULL;
    }
    if (p->wake_sem) {
        vSemaphoreDelete(p->wake_sem);
        p->wake_sem = NULL;
    }
    if (p->lock) {
        vSemaphoreDelete(p->lock);
        p->lock = NULL;
    }
}

void fsa_os_lock(fsa_os_sync_t *s) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (p && p->lock) {
        (void)xSemaphoreTake(p->lock, portMAX_DELAY);
    }
}

void fsa_os_unlock(fsa_os_sync_t *s) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (p && p->lock) {
        (void)xSemaphoreGive(p->lock);
    }
}

void fsa_os_notify_actor(fsa_os_sync_t *s) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (p && p->wake_sem) {
        (void)xSemaphoreGive(p->wake_sem);
    }
}

void fsa_os_notify_app(fsa_os_sync_t *s) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (p && p->app_sem) {
        (void)xSemaphoreGive(p->app_sem);
    }
}

void fsa_os_deadline_init(fsa_os_deadline_t *dl, uint32_t timeout_ms) {
    int64_t target_ms;
    if (!dl) return;
    target_ms = fsa_os_monotonic_ms() + (int64_t)timeout_ms;
    dl->sec = target_ms / 1000;
    dl->nsec = (target_ms % 1000) * 1000000L;
}

int fsa_os_wait_app_until(fsa_os_sync_t *s, const fsa_os_deadline_t *dl) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    int64_t target_ms;
    int64_t rem_ms;
    TickType_t ticks;
    BaseType_t got;
    if (!p || !p->app_sem || !dl) return 1;
    target_ms = dl->sec * 1000 + (dl->nsec / 1000000L);
    rem_ms = target_ms - fsa_os_monotonic_ms();
    if (rem_ms <= 0) return 1;
    ticks = pdMS_TO_TICKS((uint32_t)rem_ms);
    if (ticks == (TickType_t)0) {
        ticks = (TickType_t)1;
    }
    fsa_os_unlock(s);
    got = xSemaphoreTake(p->app_sem, ticks);
    fsa_os_lock(s);
    return (got == pdPASS) ? 0 : 1;
}

void fsa_os_wait_actor_locked(fsa_os_sync_t *s, uint32_t wait_ms) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    TickType_t ticks;
    if (!p || !p->wake_sem) return;
    ticks = pdMS_TO_TICKS(wait_ms);
    if (ticks == (TickType_t)0) {
        ticks = (TickType_t)1;
    }
    fsa_os_unlock(s);
    (void)xSemaphoreTake(p->wake_sem, ticks);
    fsa_os_lock(s);
}

int fsa_os_thread_start(fsa_os_sync_t *s, fsa_os_thread_fn fn, void *arg) {
    freertos_os_sync_t *p = (freertos_os_sync_t *)s;
    if (!p || !fn) return -1;
    p->fn = fn;
    p->fn_arg = arg;
    if (xTaskCreate(freertos_thread_trampoline, "fsa_stack", 4096U, p, 2U, &p->actor_task) == pdPASS) {
        return 0;
    }
    return -1;
}

void fsa_os_thread_join(fsa_os_sync_t *s) {
    (void)s;
}

int fsa_os_has_threads(void) {
    return 1;
}

static void freertos_wire_noop_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    (void)ctx;
    (void)frame;
    (void)len;
    (void)now_ms;
}

int fsa_host_udp_wire_open(fsa_host_udp_wire_t *w, fsa_host_pcap_t *pcap) {
    (void)w;
    (void)pcap;
    return -1;
}

void fsa_host_udp_wire_close(fsa_host_udp_wire_t *w) {
    (void)w;
}

fsa_host_wire_tx_fn fsa_host_udp_wire_tx_a(void) {
    return freertos_wire_noop_cb;
}

fsa_host_wire_tx_fn fsa_host_udp_wire_tx_b(void) {
    return freertos_wire_noop_cb;
}

int fsa_host_udp_wire_pump(fsa_host_udp_wire_t *w, fsa_host_stack_t *side_a,
                             fsa_host_stack_t *side_b, int64_t now_ms) {
    (void)w;
    (void)side_a;
    (void)side_b;
    (void)now_ms;
    return 0;
}

int fsa_host_tap_open(fsa_host_tap_t *tap, const char *ifname, fsa_host_pcap_t *pcap) {
    (void)ifname;
    (void)pcap;
    if (tap) {
        memset(tap, 0, sizeof(*tap));
        tap->fd = -1;
    }
    return -1;
}

void fsa_host_tap_close(fsa_host_tap_t *tap) {
    if (tap) tap->fd = -1;
}

fsa_host_wire_tx_fn fsa_host_tap_tx_fn(void) {
    return freertos_wire_noop_cb;
}

int fsa_host_tap_poll(fsa_host_tap_t *tap, fsa_host_stack_t *st, int timeout_ms) {
    (void)tap;
    (void)st;
    (void)timeout_ms;
    return -1;
}
