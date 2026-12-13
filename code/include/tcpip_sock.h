/* Thin BSD/POSIX-style socket facade over fsa_host_stack_t (zero protocol logic). */
#ifndef TCPIP_SOCK_H
#define TCPIP_SOCK_H

#include <stddef.h>
#include <stdint.h>

#include "host_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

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
#define TCPIP_SO_RCVTIMEO    4
#define TCPIP_SO_SNDTIMEO    5
#define TCPIP_SO_RCVBUF      6
#define TCPIP_SO_SNDBUF      7

#define TCPIP_TCP_NODELAY      2
#define TCPIP_TCP_KEEPIDLE     5
#define TCPIP_TCP_KEEPINTVL    6
#define TCPIP_TCP_KEEPCNT      7
#define TCPIP_TCP_KEEPIDLE_MS  8
#define TCPIP_TCP_KEEPINTVL_MS 9
#define TCPIP_TCP_DELACK_MS    10

#define TCPIP_IPV6_V6ONLY      4

#define TCPIP_IPPROTO_IP         0
#define TCPIP_SO_REUSEADDR       8
#define TCPIP_SO_BROADCAST       9
#define TCPIP_IP_TTL            10
#define TCPIP_IP_MULTICAST_TTL  11
#define TCPIP_IP_ADD_MEMBERSHIP 12
#define TCPIP_IP_DROP_MEMBERSHIP 13

#define TCPIP_IPV6_UNICAST_HOPS   5
#define TCPIP_IPV6_MULTICAST_HOPS 6
#define TCPIP_IPV6_JOIN_GROUP     7
#define TCPIP_IPV6_LEAVE_GROUP    8

#define TCPIP_MSG_PEEK         0x02
#define TCPIP_MSG_DONTWAIT     0x40
#define TCPIP_MSG_NOSIGNAL     0x4000

#define TCPIP_EADDRINUSE       98
#define TCPIP_EACCES           13
#define TCPIP_EAFNOSUPPORT     97

#define TCPIP_AI_PASSIVE       0x01
#define TCPIP_AI_NUMERICHOST   0x04

#define TCPIP_EAI_NONAME       (-2)
#define TCPIP_EAI_FAMILY       (-6)
#define TCPIP_EAI_MEMORY       (-10)

#define TCPIP_SOCK_MAX_MCAST   4

typedef struct tcpip_ip_mreq {
    uint8_t multiaddr[4];
    uint8_t interface_ip[4];
} tcpip_ip_mreq_t;

typedef struct tcpip_ipv6_mreq {
    uint8_t multiaddr[16];
    uint32_t interface_idx;
} tcpip_ipv6_mreq_t;

#define TCPIP_EAGAIN       11
#define TCPIP_EWOULDBLOCK  TCPIP_EAGAIN
#define TCPIP_EINPROGRESS  115
#define TCPIP_EINVAL       22
#define TCPIP_ENOTCONN     107
#define TCPIP_EPIPE        32
#define TCPIP_ETIMEDOUT    110
#define TCPIP_EBADF        9

#define TCPIP_F_GETFL      3
#define TCPIP_F_SETFL      4
#define TCPIP_O_NONBLOCK   0x0800

#define TCPIP_SHUT_RD      0
#define TCPIP_SHUT_WR      1
#define TCPIP_SHUT_RDWR    2

#define TCPIP_POLLIN       0x001
#define TCPIP_POLLOUT      0x004
#define TCPIP_POLLERR      0x008
#define TCPIP_POLLHUP      0x010
#define TCPIP_POLLNVAL     0x020

typedef struct tcpip_pollfd {
    int fd;
    short events;
    short revents;
} tcpip_pollfd_t;

typedef struct tcpip_fd_set {
    uint64_t bits;
} tcpip_fd_set_t;

#define TCPIP_FD_ZERO(s)     do { (s)->bits = 0ULL; } while (0)
#define TCPIP_FD_SET(fd, s)  do { if ((fd) >= 0 && (fd) < 64) (s)->bits |= (UINT64_C(1) << (unsigned)(fd)); } while (0)
#define TCPIP_FD_CLR(fd, s)  do { if ((fd) >= 0 && (fd) < 64) (s)->bits &= ~(UINT64_C(1) << (unsigned)(fd)); } while (0)
#define TCPIP_FD_ISSET(fd, s) (((fd) >= 0 && (fd) < 64) ? ((((s)->bits >> (unsigned)(fd)) & 1ULL) != 0ULL) : 0)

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
    int rcvbuf;
    int sndbuf;
    int delack_ms;
    int mapped_v4_bind;
    int nonblock;
    int shut_rd;
    int shut_wr;
    int rcvtimeo_ms;
    int sndtimeo_ms;
    int is_loopback;
    int reuseaddr;
    int broadcast;
    int ip_ttl;
    int ip_mcast_ttl;
    int ip6_unicast_hops;
    int ip6_mcast_hops;
    uint8_t mcast4_groups[TCPIP_SOCK_MAX_MCAST][4];
    int mcast4_slots[TCPIP_SOCK_MAX_MCAST];
    uint8_t mcast6_groups[TCPIP_SOCK_MAX_MCAST][16];
    int mcast6_slots[TCPIP_SOCK_MAX_MCAST];
    tcpip_sockaddr6_t local6;
    tcpip_sockaddr6_t peer6;
} tcpip_sock_entry_t;

typedef struct tcpip_addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    size_t ai_addrlen;
    tcpip_sockaddr_t addr4;
    tcpip_sockaddr6_t addr6;
    char ai_canonname[256];
    struct tcpip_addrinfo *ai_next;
} tcpip_addrinfo_t;

typedef struct tcpip_sock_ctx {
    fsa_host_stack_t *st;
    tcpip_sock_entry_t fds[TCPIP_SOCK_MAX_FDS];
    uint32_t next_iss;
    int last_errno;
    void *mdns_ctx;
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
int tcpip_send_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int flags, int64_t now_ms);
int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms);
int tcpip_recv_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                     int flags, int64_t now_ms, uint32_t timeout_ms);
int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms);
int tcpip_sendto_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                       const tcpip_sockaddr_t *dst, int flags, int64_t now_ms);
int tcpip_sendto6(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                  const tcpip_sockaddr6_t *dst, int64_t now_ms);
int tcpip_sendto6_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                        const tcpip_sockaddr6_t *dst, int flags, int64_t now_ms);
int tcpip_recvfrom(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                   tcpip_sockaddr_t *src_out, uint32_t timeout_ms);
int tcpip_recvfrom_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                         tcpip_sockaddr_t *src_out, int flags, uint32_t timeout_ms);
int tcpip_recvfrom6(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                    tcpip_sockaddr6_t *src_out, uint32_t timeout_ms);
int tcpip_recvfrom6_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                          tcpip_sockaddr6_t *src_out, int flags, uint32_t timeout_ms);
int tcpip_close(tcpip_sock_ctx_t *ctx, int fd, int64_t now_ms);
int tcpip_setsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     const void *optval, size_t optlen, int64_t now_ms);
int tcpip_getsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     void *optval, size_t *optlen);
int tcpip_sock_errno(const tcpip_sock_ctx_t *ctx);
int tcpip_fcntl(tcpip_sock_ctx_t *ctx, int fd, int cmd, int arg);
int tcpip_shutdown(tcpip_sock_ctx_t *ctx, int fd, int how, int64_t now_ms);
int tcpip_getsockname(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *addr_out);
int tcpip_getsockname6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *addr_out);
int tcpip_getpeername(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *addr_out);
int tcpip_getpeername6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *addr_out);
int tcpip_poll(tcpip_sock_ctx_t *ctx, tcpip_pollfd_t *fds, size_t nfds, int timeout_ms);
int tcpip_select(tcpip_sock_ctx_t *ctx, int nfds, tcpip_fd_set_t *readfds,
                 tcpip_fd_set_t *writefds, tcpip_fd_set_t *exceptfds, int timeout_ms);
int tcpip_resolve(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[4],
                  const char *hostname, uint16_t txid, uint8_t ip_out[4]);
int tcpip_resolve6(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[16],
                   const char *hostname, uint16_t txid, uint8_t ip_out[16]);
int tcpip_resolve_rr(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t *server_ip, uint8_t server_ip_len,
                     const char *hostname, uint16_t qtype, uint16_t txid, fsa_host_dns_rr_t *out);
void tcpip_sock_set_mdns(tcpip_sock_ctx_t *ctx, void *mdns_ctx);
int tcpip_inet_pton(int af, const char *src, void *dst);
const char *tcpip_inet_ntop(int af, const void *src, char *dst, size_t size);
int tcpip_getaddrinfo(tcpip_sock_ctx_t *ctx, const char *node, const char *service,
                      const tcpip_addrinfo_t *hints, tcpip_addrinfo_t **res);
void tcpip_freeaddrinfo(tcpip_addrinfo_t *res);

#ifdef __cplusplus
}
#endif

#endif /* TCPIP_SOCK_H */
