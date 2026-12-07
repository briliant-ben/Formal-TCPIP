/* Bare-metal / single-threaded (FSA_HOST_NO_SYS=1) port implementation. */
#include "tcpip_os_port.h"
#include "host_runtime.h"

#include <string.h>
#include <time.h>

static fsa_os_clock_fn g_nosys_clock_fn = NULL;

void fsa_os_set_clock_fn(fsa_os_clock_fn fn) {
    g_nosys_clock_fn = fn;
}

int64_t fsa_os_monotonic_ms(void) {
    if (g_nosys_clock_fn) {
        return g_nosys_clock_fn();
    }
    return (int64_t)((uint64_t)clock() * 1000ULL / (uint64_t)CLOCKS_PER_SEC);
}

static void nosys_wire_noop_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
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
    return nosys_wire_noop_cb;
}

fsa_host_wire_tx_fn fsa_host_udp_wire_tx_b(void) {
    return nosys_wire_noop_cb;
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
    return nosys_wire_noop_cb;
}

int fsa_host_tap_poll(fsa_host_tap_t *tap, fsa_host_stack_t *st, int timeout_ms) {
    (void)tap;
    (void)st;
    (void)timeout_ms;
    return -1;
}
