/* Interactive Linux TAP demo wiring the verified C99 stack + socket facade to /dev/net/tun. */
#if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host_runtime.h"
#include "tcpip_sock.h"

#define TAP_MAX_CLIENTS 12
#define TAP_BUF_BYTES 8192U

typedef struct tap_client {
    int fd;
    size_t tx_off;
    size_t tx_len;
    int eof_seen;
    uint8_t tx_buf[TAP_BUF_BYTES];
} tap_client_t;

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int parse_ipv4(const char *s, uint8_t out[4]) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return -1;
    if (a > 255U || b > 255U || c > 255U || d > 255U) return -1;
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
    return 0;
}

static void write_ready_file(const char *path, const char *ifname, const uint8_t ip[4]) {
    FILE *fp;
    if (!path || !path[0]) return;
    fp = fopen(path, "w");
    if (!fp) return;
    fprintf(fp, "ifname=%s ip=%u.%u.%u.%u\n",
            ifname, (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    fclose(fp);
}

int main(int argc, char **argv) {
    const char *ifname = "fsa0";
    const char *pcap_path = NULL;
    const char *ready_path = NULL;
    uint8_t ip[4] = {10, 77, 0, 2};
    uint8_t gw[4] = {10, 77, 0, 1};
    const uint8_t mask[4] = {255, 255, 255, 0};
    const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x02};
    int64_t duration_ms = 15000;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ifname") == 0 && i + 1 < argc) {
            ifname = argv[++i];
        } else if (strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_path = argv[++i];
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            if (parse_ipv4(argv[++i], ip) != 0) {
                fprintf(stderr, "invalid --ip\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--gw") == 0 && i + 1 < argc) {
            if (parse_ipv4(argv[++i], gw) != 0) {
                fprintf(stderr, "invalid --gw\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--duration-ms") == 0 && i + 1 < argc) {
            duration_ms = strtoll(argv[++i], NULL, 10);
        } else {
            fprintf(stderr,
                    "usage: %s [--ifname fsa0] [--ip 10.77.0.2] [--gw 10.77.0.1] "
                    "[--duration-ms 15000] [--pcap out.pcap] [--ready-file ready.txt]\n",
                    argv[0]);
            return 2;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    fsa_host_pcap_t pcap;
    fsa_host_pcap_t *pcap_ptr = NULL;
    if (pcap_path && pcap_path[0]) {
        if (fsa_host_pcap_open(&pcap, pcap_path) != 0) {
            fprintf(stderr, "failed to open pcap path: %s\n", pcap_path);
            return 1;
        }
        pcap_ptr = &pcap;
    }

    fsa_host_tap_t tap;
    if (fsa_host_tap_open(&tap, ifname, pcap_ptr) != 0) {
        fprintf(stderr, "fsa_host_tap_open(%s) failed (requires Linux /dev/net/tun + CAP_NET_ADMIN)\n",
                ifname);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    /* Keep polling single-threaded (no actor thread) so the TAP fd and pcap writer stay race-free. */
    fsa_host_stack_t *st = fsa_host_create(fsa_host_tap_tx_fn(), &tap, NULL);
    if (!st) {
        fprintf(stderr, "fsa_host_create failed\n");
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    static const uint8_t ip6[16] = {0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    int64_t t0 = fsa_host_monotonic_ms();
    if (fsa_host_init_if(st, t0, ip, mask, gw, mac, 1500U) != FSA_OK ||
        fsa_host_init_if6(st, t0, ip6, 64U, gw6, mac, 1500U) != FSA_OK) {
        fprintf(stderr, "fsa_host_init_if/if6 failed\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    tcpip_sock_ctx_t sock_ctx;
    if (tcpip_sock_init(&sock_ctx, st) != 0) {
        fprintf(stderr, "tcpip_sock_init failed\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    int udp_fd = tcpip_socket(&sock_ctx, TCPIP_SOCK_DGRAM);
    tcpip_sockaddr_t udp_addr;
    memset(&udp_addr, 0, sizeof(udp_addr));
    memcpy(udp_addr.ip, ip, 4U);
    udp_addr.port = 7007U;
    if (udp_fd < 0 || tcpip_bind(&sock_ctx, udp_fd, &udp_addr, t0) != 0) {
        fprintf(stderr, "failed to bind UDP echo port 7007\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    int udp6_fd = tcpip_socket_af(&sock_ctx, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    tcpip_sockaddr6_t udp6_addr;
    memset(&udp6_addr, 0, sizeof(udp6_addr));
    memcpy(udp6_addr.ip, ip6, 16U);
    udp6_addr.port = 7007U;
    if (udp6_fd < 0 || tcpip_bind6(&sock_ctx, udp6_fd, &udp6_addr, t0) != 0) {
        fprintf(stderr, "failed to bind UDPv6 echo port 7007\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    int tcp_listen_fd = tcpip_socket(&sock_ctx, TCPIP_SOCK_STREAM);
    tcpip_sockaddr_t tcp_addr;
    memset(&tcp_addr, 0, sizeof(tcp_addr));
    memcpy(tcp_addr.ip, ip, 4U);
    tcp_addr.port = 8080U;
    if (tcp_listen_fd < 0 ||
        tcpip_bind(&sock_ctx, tcp_listen_fd, &tcp_addr, t0) != 0 ||
        tcpip_listen(&sock_ctx, tcp_listen_fd, 4, t0) != 0) {
        fprintf(stderr, "failed to listen TCP echo port 8080\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    int tcp6_listen_fd = tcpip_socket_af(&sock_ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    tcpip_sockaddr6_t tcp6_addr;
    memset(&tcp6_addr, 0, sizeof(tcp6_addr));
    memcpy(tcp6_addr.ip, ip6, 16U);
    tcp6_addr.port = 8080U;
    if (tcp6_listen_fd < 0 ||
        tcpip_bind6(&sock_ctx, tcp6_listen_fd, &tcp6_addr, t0) != 0 ||
        tcpip_listen(&sock_ctx, tcp6_listen_fd, 4, t0) != 0) {
        fprintf(stderr, "failed to listen TCPv6 echo port 8080\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }

    tap_client_t *clients = (tap_client_t *)calloc((size_t)TAP_MAX_CLIENTS, sizeof(tap_client_t));
    uint8_t *udp_buf = (uint8_t *)malloc(TAP_BUF_BYTES);
    if (!clients || !udp_buf) {
        fprintf(stderr, "out of memory\n");
        free(clients);
        free(udp_buf);
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        return 1;
    }
    for (i = 0; i < TAP_MAX_CLIENTS; i++) clients[i].fd = -1;

    write_ready_file(ready_path, tap.ifname, ip);
    printf("stack_tap_demo: ifname=%s ip=%u.%u.%u.%u udp=7007 tcp=8080\n",
           tap.ifname, (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    fflush(stdout);

    int64_t deadline = (duration_ms > 0) ? (t0 + duration_ms) : INT64_MAX;
    while (!g_stop) {
        int64_t now_ms = fsa_host_monotonic_ms();
        if (now_ms >= deadline) break;

        (void)fsa_host_tap_poll(&tap, st, 2);
        now_ms = fsa_host_monotonic_ms();
        (void)fsa_host_tick(st, now_ms);

        /* Drain any pending UDP (IPv4 & IPv6) datagrams and echo back cleanly. */
        for (;;) {
            tcpip_sockaddr_t peer;
            int n = tcpip_recvfrom(&sock_ctx, udp_fd, udp_buf, TAP_BUF_BYTES, &peer, 0U);
            if (n < 0) break;
            (void)tcpip_sendto(&sock_ctx, udp_fd, udp_buf, (size_t)n, &peer, now_ms);
        }
        for (;;) {
            tcpip_sockaddr6_t peer6;
            int n = tcpip_recvfrom6(&sock_ctx, udp6_fd, udp_buf, TAP_BUF_BYTES, &peer6, 0U);
            if (n < 0) break;
            (void)tcpip_sendto6(&sock_ctx, udp6_fd, udp_buf, (size_t)n, &peer6, now_ms);
        }

        /* Accept any incoming TCP (IPv4 & IPv6) connections from the host kernel. */
        for (;;) {
            int child_fd = tcpip_accept(&sock_ctx, tcp_listen_fd, NULL, 0U);
            if (child_fd < 0) child_fd = tcpip_accept6(&sock_ctx, tcp6_listen_fd, NULL, 0U);
            if (child_fd < 0) break;
            int stored = 0;
            for (i = 0; i < TAP_MAX_CLIENTS; i++) {
                if (clients[i].fd < 0) {
                    memset(&clients[i], 0, sizeof(clients[i]));
                    clients[i].fd = child_fd;
                    stored = 1;
                    break;
                }
            }
            if (!stored) {
                (void)tcpip_close(&sock_ctx, child_fd, now_ms);
            }
        }

        /* Flush queued echo bytes and pull new TCP payload without dropping on backpressure. */
        for (i = 0; i < TAP_MAX_CLIENTS; i++) {
            tap_client_t *cl = &clients[i];
            if (cl->fd < 0) continue;
            (void)fsa_host_tcp_pump(st, now_ms, sock_ctx.fds[cl->fd].slot);
            if (cl->tx_off < cl->tx_len) {
                int sent = tcpip_send(&sock_ctx, cl->fd, cl->tx_buf + cl->tx_off,
                                      cl->tx_len - cl->tx_off, now_ms);
                if (sent > 0) {
                    cl->tx_off += (size_t)sent;
                    (void)fsa_host_tcp_pump(st, now_ms, sock_ctx.fds[cl->fd].slot);
                }
                if (cl->tx_off >= cl->tx_len) {
                    cl->tx_off = 0U;
                    cl->tx_len = 0U;
                }
            }
            if (cl->tx_off == cl->tx_len && !cl->eof_seen) {
                int n = tcpip_recv(&sock_ctx, cl->fd, cl->tx_buf, TAP_BUF_BYTES, now_ms, 0U);
                if (n > 0) {
                    int sent = tcpip_send(&sock_ctx, cl->fd, cl->tx_buf, (size_t)n, now_ms);
                    (void)fsa_host_tcp_pump(st, now_ms, sock_ctx.fds[cl->fd].slot);
                    if (sent < 0) {
                        cl->tx_off = 0U;
                        cl->tx_len = (size_t)n;
                    } else if ((size_t)sent < (size_t)n) {
                        cl->tx_off = (size_t)sent;
                        cl->tx_len = (size_t)n;
                    }
                } else if (n == 0) {
                    cl->eof_seen = 1;
                }
            }
            if (cl->eof_seen && cl->tx_off == cl->tx_len) {
                (void)tcpip_close(&sock_ctx, cl->fd, now_ms);
                cl->fd = -1;
            }
        }
    }

    int64_t t_end = fsa_host_monotonic_ms();
    for (i = 0; i < TAP_MAX_CLIENTS; i++) {
        if (clients[i].fd >= 0) (void)tcpip_close(&sock_ctx, clients[i].fd, t_end);
    }
    (void)tcpip_close(&sock_ctx, tcp6_listen_fd, t_end);
    (void)tcpip_close(&sock_ctx, tcp_listen_fd, t_end);
    (void)tcpip_close(&sock_ctx, udp6_fd, t_end);
    (void)tcpip_close(&sock_ctx, udp_fd, t_end);

    printf("stack_tap_demo_done rx_frames=%llu tx_frames=%llu\n",
           (unsigned long long)tap.rx_frames, (unsigned long long)tap.tx_frames);
    free(udp_buf);
    free(clients);
    fsa_host_destroy(st, t_end);
    fsa_host_tap_close(&tap);
    if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
    return 0;
}
