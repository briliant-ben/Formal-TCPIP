/* Thin BSD/POSIX-style socket facade over fsa_host_stack_t (zero protocol logic). */
#ifndef TCPIP_SOCK_H
#define TCPIP_SOCK_H

#include <stddef.h>
#include <stdint.h>

#include "host_runtime.h"

#define TCPIP_SOCK_STREAM 1
#define TCPIP_SOCK_DGRAM  2
#ifndef TCPIP_SOCK_MAX_FDS
#define TCPIP_SOCK_MAX_FDS (TCPIP_STACK_CAP_TCP_CONNECTION + TCPIP_STACK_CAP_UDP_ENDPOINT)
#endif

typedef struct tcpip_sockaddr {
    uint8_t ip[4];
    uint16_t port;
} tcpip_sockaddr_t;

typedef struct tcpip_sock_entry {
    int used;
    int type;
    int slot;
    int listening;
    int connected;
    int has_peer;
    tcpip_sockaddr_t local;
    tcpip_sockaddr_t peer;
} tcpip_sock_entry_t;

typedef struct tcpip_sock_ctx {
    fsa_host_stack_t *st;
    tcpip_sock_entry_t fds[TCPIP_SOCK_MAX_FDS];
    uint32_t next_iss;
} tcpip_sock_ctx_t;

int tcpip_sock_init(tcpip_sock_ctx_t *ctx, fsa_host_stack_t *st);
int tcpip_socket(tcpip_sock_ctx_t *ctx, int type);
int tcpip_bind(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *addr, int64_t now_ms);
int tcpip_listen(tcpip_sock_ctx_t *ctx, int fd, int backlog, int64_t now_ms);
int tcpip_accept(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *peer_out, uint32_t timeout_ms);
int tcpip_connect(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *peer,
                  int64_t now_ms, uint32_t timeout_ms);
int tcpip_send(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int64_t now_ms);
int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms);
int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms);
int tcpip_recvfrom(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                   tcpip_sockaddr_t *src_out, uint32_t timeout_ms);
int tcpip_close(tcpip_sock_ctx_t *ctx, int fd, int64_t now_ms);
int tcpip_resolve(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[4],
                  const char *hostname, uint16_t txid, uint8_t ip_out[4]);

#endif /* TCPIP_SOCK_H */
