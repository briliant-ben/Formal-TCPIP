/* POSIX loopback UDP wire bridge and Linux /dev/net/tun TAP interface bridge. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "host_runtime.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <sys/ioctl.h>
#endif

/* ---- Real POSIX UDP Loopback Wire Bridge ---- */

static int open_loopback_udp(uint16_t *port_out) {
    struct sockaddr_in sin;
    socklen_t slen = sizeof(sin);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int flags;
    if (fd < 0) return -1;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(UINT32_C(0x7F000001));
    sin.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
        getsockname(fd, (struct sockaddr *)&sin, &slen) != 0) {
        close(fd);
        return -1;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    *port_out = ntohs(sin.sin_port);
    return fd;
}

static void udp_wire_send(fsa_host_udp_wire_t *w, int from_a, const uint8_t *frame,
                          uint16_t len, int64_t now_ms) {
    struct sockaddr_in dst;
    int fd;
    if (!w || !frame || len == 0U) return;
    if (w->pcap) (void)fsa_host_pcap_write(w->pcap, frame, len, now_ms);
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(UINT32_C(0x7F000001));
    dst.sin_port = htons(from_a ? w->port_b : w->port_a);
    fd = from_a ? w->fd_a : w->fd_b;
    if (fd >= 0 && sendto(fd, frame, len, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) {
        if (from_a) w->tx_a_to_b++;
        else w->tx_b_to_a++;
    }
}

static void udp_wire_tx_a_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    udp_wire_send((fsa_host_udp_wire_t *)ctx, 1, frame, len, now_ms);
}

static void udp_wire_tx_b_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    udp_wire_send((fsa_host_udp_wire_t *)ctx, 0, frame, len, now_ms);
}

int fsa_host_udp_wire_open(fsa_host_udp_wire_t *w, fsa_host_pcap_t *pcap) {
    if (!w) return -1;
    memset(w, 0, sizeof(*w));
    w->fd_a = -1;
    w->fd_b = -1;
    w->pcap = pcap;
    w->fd_a = open_loopback_udp(&w->port_a);
    w->fd_b = open_loopback_udp(&w->port_b);
    if (w->fd_a < 0 || w->fd_b < 0) {
        fsa_host_udp_wire_close(w);
        return -1;
    }
    return 0;
}

void fsa_host_udp_wire_close(fsa_host_udp_wire_t *w) {
    if (!w) return;
    if (w->fd_a >= 0) {
        close(w->fd_a);
        w->fd_a = -1;
    }
    if (w->fd_b >= 0) {
        close(w->fd_b);
        w->fd_b = -1;
    }
}

fsa_host_wire_tx_fn fsa_host_udp_wire_tx_a(void) {
    return udp_wire_tx_a_cb;
}

fsa_host_wire_tx_fn fsa_host_udp_wire_tx_b(void) {
    return udp_wire_tx_b_cb;
}

int fsa_host_udp_wire_pump(fsa_host_udp_wire_t *w, fsa_host_stack_t *side_a,
                             fsa_host_stack_t *side_b, int64_t now_ms) {
    uint8_t buf[FSA_HOST_MAX_FRAME_LEN];
    int total = 0, guard;
    if (!w) return 0;
    for (guard = 0; guard < 128; guard++) {
        int progressed = 0;
        ssize_t n;
        if (w->fd_a >= 0 && side_a) {
            n = recv(w->fd_a, buf, sizeof(buf), 0);
            if (n > 0) {
                (void)fsa_host_input_frame(side_a, now_ms, buf, (uint16_t)n);
                total++;
                progressed = 1;
            }
        }
        if (w->fd_b >= 0 && side_b) {
            n = recv(w->fd_b, buf, sizeof(buf), 0);
            if (n > 0) {
                (void)fsa_host_input_frame(side_b, now_ms, buf, (uint16_t)n);
                total++;
                progressed = 1;
            }
        }
        if (!progressed) break;
    }
    return total;
}

/* ---- Linux /dev/net/tun TAP interface bridge ---- */

#if defined(__linux__)
static void tap_tx_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    fsa_host_tap_t *tap = (fsa_host_tap_t *)ctx;
    if (!tap || tap->fd < 0 || !frame || len == 0U) return;
    if (tap->pcap) (void)fsa_host_pcap_write(tap->pcap, frame, len, now_ms);
    if (write(tap->fd, frame, (size_t)len) > 0) {
        tap->tx_frames++;
    }
}

int fsa_host_tap_open(fsa_host_tap_t *tap, const char *ifname, fsa_host_pcap_t *pcap) {
    struct ifreq ifr;
    int fd;
    int flags;
    if (!tap || !ifname || !ifname[0]) return -1;
    memset(tap, 0, sizeof(*tap));
    tap->fd = -1;
    tap->pcap = pcap;
    fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)(IFF_TAP | IFF_NO_PI);
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        close(fd);
        return -1;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    tap->fd = fd;
    (void)snprintf(tap->ifname, sizeof(tap->ifname), "%s", ifr.ifr_name);
    return 0;
}

void fsa_host_tap_close(fsa_host_tap_t *tap) {
    if (!tap) return;
    if (tap->fd >= 0) {
        close(tap->fd);
        tap->fd = -1;
    }
}

fsa_host_wire_tx_fn fsa_host_tap_tx_fn(void) {
    return tap_tx_cb;
}

int fsa_host_tap_poll(fsa_host_tap_t *tap, fsa_host_stack_t *st, int timeout_ms) {
    uint8_t buf[FSA_HOST_MAX_FRAME_LEN];
    struct pollfd pfd;
    int total = 0;
    int guard;
    if (!tap || tap->fd < 0 || !st) return -1;
    if (timeout_ms > 0) {
        pfd.fd = tap->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        (void)poll(&pfd, 1U, timeout_ms);
    }
    for (guard = 0; guard < 128; guard++) {
        ssize_t n = read(tap->fd, buf, sizeof(buf));
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            break;
        }
        {
            int64_t now_ms = fsa_host_monotonic_ms();
            if (tap->pcap) (void)fsa_host_pcap_write(tap->pcap, buf, (uint16_t)n, now_ms);
            (void)fsa_host_input_frame(st, now_ms, buf, (uint16_t)n);
            tap->rx_frames++;
            total++;
        }
    }
    return total;
}
#else
static void tap_noop_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    (void)ctx;
    (void)frame;
    (void)len;
    (void)now_ms;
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
    return tap_noop_cb;
}

int fsa_host_tap_poll(fsa_host_tap_t *tap, fsa_host_stack_t *st, int timeout_ms) {
    (void)tap;
    (void)st;
    (void)timeout_ms;
    return -1;
}
#endif
