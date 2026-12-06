/* Thin BSD/POSIX-style socket facade over fsa_host_stack_t (zero protocol logic). */
#ifndef TCPIP_SOCK_H
#define TCPIP_SOCK_H

#include <stddef.h>
#include <stdint.h>

#include "host_runtime.h"

#define TCPIP_SOCK_STREAM 1
#define TCPIP_SOCK_DGRAM  2
#define TCPIP_SOCK_RAW    3
#ifndef TCPIP_SOCK_MAX_FDS
#define TCPIP_SOCK_MAX_FDS ((int)(TCPIP_STACK_CAP_TCP_CONNECTION + TCPIP_STACK_CAP_UDP_ENDPOINT + FSA_HOST_RAW_CAP))
#endif

#define TCPIP_AF_INET 4
#define TCPIP_AF_INET6 6

#define TCPIP_SOL_SOCKET    1
#define TCPIP_IPPROTO_TCP   6
#define TCPIP_IPPROTO_IPV6 41

#define TCPIP_SO_KEEPALIVE   1
#define TCPIP_SO_TYPE        2
#define TCPIP_SO_ERROR       3

#define TCPIP_TCP_NODELAY      2
#define TCPIP_TCP_KEEPIDLE     5
#define TCPIP_TCP_KEEPINTVL    6
#define TCPIP_TCP_KEEPCNT      7
#define TCPIP_TCP_KEEPIDLE_MS  8
#define TCPIP_TCP_KEEPINTVL_MS 9

#define TCPIP_IPV6_V6ONLY      4

typedef struct tcpip_sockaddr {
    uint8_t ip[4];
    uint16_t port;
} tcpip_sockaddr_t;

typedef struct tcpip_sockaddr6 {
    uint8_t ip[16];
    uint16_t port;
} tcpip_sockaddr6_t;

typedef struct tcpip_sock_entry {
    int used;
    int type;
    int protocol;
    int slot;
    int listening;
    int connected;
    int has_peer;
    tcpip_sockaddr_t local;
    tcpip_sockaddr_t peer;
    int family;
    int v6only;
    int nodelay;
    int keepalive;
    int keepidle_ms;
    int keepintvl_ms;
    int keepcnt;
    int mapped_v4_bind;
    tcpip_sockaddr6_t local6;
    tcpip_sockaddr6_t peer6;
} tcpip_sock_entry_t;

typedef struct tcpip_sock_ctx {
    fsa_host_stack_t *st;
    tcpip_sock_entry_t fds[TCPIP_SOCK_MAX_FDS];
    uint32_t next_iss;
} tcpip_sock_ctx_t;

int tcpip_sock_init(tcpip_sock_ctx_t *ctx, fsa_host_stack_t *st);
int tcpip_socket(tcpip_sock_ctx_t *ctx, int type);
int tcpip_socket_af(tcpip_sock_ctx_t *ctx, int family, int type);
int tcpip_socket_proto(tcpip_sock_ctx_t *ctx, int family, int type, int protocol);
int tcpip_bind(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *addr, int64_t now_ms);
int tcpip_bind6(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr6_t *addr, int64_t now_ms);
int tcpip_listen(tcpip_sock_ctx_t *ctx, int fd, int backlog, int64_t now_ms);
int tcpip_accept(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *peer_out, uint32_t timeout_ms);
int tcpip_accept6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *peer_out, uint32_t timeout_ms);
int tcpip_connect(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *peer,
                  int64_t now_ms, uint32_t timeout_ms);
int tcpip_connect6(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr6_t *peer,
                   int64_t now_ms, uint32_t timeout_ms);
int tcpip_send(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int64_t now_ms);
int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms);
int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms);
int tcpip_sendto6(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                  const tcpip_sockaddr6_t *dst, int64_t now_ms);
int tcpip_recvfrom(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                   tcpip_sockaddr_t *src_out, uint32_t timeout_ms);
int tcpip_recvfrom6(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                    tcpip_sockaddr6_t *src_out, uint32_t timeout_ms);
int tcpip_close(tcpip_sock_ctx_t *ctx, int fd, int64_t now_ms);
int tcpip_setsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     const void *optval, size_t optlen, int64_t now_ms);
int tcpip_getsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     void *optval, size_t *optlen);
int tcpip_resolve(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[4],
                  const char *hostname, uint16_t txid, uint8_t ip_out[4]);
int tcpip_resolve6(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[16],
                   const char *hostname, uint16_t txid, uint8_t ip_out[16]);

#endif /* TCPIP_SOCK_H */
