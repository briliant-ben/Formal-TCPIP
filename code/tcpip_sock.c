#include "tcpip_sock.h"

#include <string.h>

static int is_zero_ip(const uint8_t ip[4]) {
    return (ip[0] | ip[1] | ip[2] | ip[3]) == 0U;
}

static int is_zero_ip16(const uint8_t ip[16]) {
    uint8_t acc = 0U;
    for (int i = 0; i < 16; i++) acc |= ip[i];
    return acc == 0U;
}

static int is_loopback_ip4(const uint8_t ip[4]) {
    return ip && ip[0] == 127U;
}

static int is_loopback_ip6(const uint8_t ip[16]) {
    if (!ip || ip[15] != 1U) return 0;
    for (int i = 0; i < 15; i++) {
        if (ip[i] != 0U) return 0;
    }
    return 1;
}

static int is_v4mapped_ip6(const uint8_t ip[16]) {
    for (int i = 0; i < 10; i++) {
        if (ip[i] != 0U) return 0;
    }
    return ip[10] == 0xFFU && ip[11] == 0xFFU;
}

static void encode_v4mapped_ip6(const uint8_t ip4[4], uint8_t out[16]) {
    memset(out, 0, 10U);
    out[10] = 0xFFU;
    out[11] = 0xFFU;
    memcpy(out + 12, ip4, 4U);
}

static void pick_local_ip6(tcpip_sock_ctx_t *ctx, const tcpip_sock_entry_t *e,
                           const uint8_t peer_ip[16], uint8_t out[16]) {
    uint8_t ll[16], gua[16], gw[16], dns[16];
    int peer_is_ll, peer_is_lo;
    if (e && !is_zero_ip16(e->local6.ip) && !is_loopback_ip6(e->local6.ip)) {
        memcpy(out, e->local6.ip, 16U);
        return;
    }
    fsa_host_get_if6_config(ctx->st, ll, gua, gw, dns, NULL, NULL);
    peer_is_lo = peer_ip && is_loopback_ip6(peer_ip);
    peer_is_ll = peer_ip && (peer_ip[0] == 0xFEU && (peer_ip[1] & 0xC0U) == 0x80U);
    if (peer_is_lo || peer_is_ll || is_zero_ip16(gua)) {
        memcpy(out, is_zero_ip16(ll) ? gua : ll, 16U);
    } else {
        memcpy(out, gua, 16U);
    }
}

static uint32_t eff_timeout_ms(const tcpip_sock_entry_t *e, uint32_t caller_tmo) {
    if (!e || e->nonblock) return 0U;
    if (caller_tmo > 0U) return caller_tmo;
    if (e->rcvtimeo_ms > 0) return (uint32_t)e->rcvtimeo_ms;
    return 0U;
}

static int set_err(tcpip_sock_ctx_t *ctx, int err) {
    if (ctx) ctx->last_errno = err;
    return -1;
}

static tcpip_sock_entry_t *get_entry(tcpip_sock_ctx_t *ctx, int fd) {
    if (!ctx || !ctx->st || fd < 0 || fd >= TCPIP_SOCK_MAX_FDS) return NULL;
    if (!ctx->fds[fd].used) return NULL;
    return &ctx->fds[fd];
}

static int alloc_fd(tcpip_sock_ctx_t *ctx, int type, int slot) {
    for (int i = 0; i < TCPIP_SOCK_MAX_FDS; i++) {
        if (!ctx->fds[i].used) {
            memset(&ctx->fds[i], 0, sizeof(ctx->fds[i]));
            ctx->fds[i].used = 1;
            ctx->fds[i].type = type;
            ctx->fds[i].slot = slot;
            return i;
        }
    }
    return -1;
}

int tcpip_sock_init(tcpip_sock_ctx_t *ctx, fsa_host_stack_t *st) {
    if (!ctx || !st) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->st = st;
    ctx->next_iss = UINT32_C(0x10203040);
    return 0;
}

int tcpip_socket_proto(tcpip_sock_ctx_t *ctx, int family, int type, int protocol) {
    int slot;
    int fd;
    if (!ctx || !ctx->st) return -1;
    if (family != TCPIP_AF_INET && family != TCPIP_AF_INET6) return -1;
    if (type == TCPIP_SOCK_STREAM) {
        slot = fsa_host_tcp_open(ctx->st);
    } else if (type == TCPIP_SOCK_DGRAM) {
        slot = fsa_host_udp_open(ctx->st);
    } else if (type == TCPIP_SOCK_RAW) {
        if (protocol < 0 || protocol > 255) return -1;
        slot = fsa_host_raw_open(ctx->st, 0, family == TCPIP_AF_INET6 ? 1U : 0U, (uint8_t)protocol);
    } else {
        return -1;
    }
    if (slot < 0) return -1;
    fd = alloc_fd(ctx, type, slot);
    if (fd < 0) {
        if (type == TCPIP_SOCK_RAW) (void)fsa_host_raw_close(ctx->st, 0, slot);
        return -1;
    }
    ctx->fds[fd].family = family;
    ctx->fds[fd].protocol = protocol;
    ctx->fds[fd].v6only = 0;
    ctx->fds[fd].keepidle_ms = 7200000;
    ctx->fds[fd].keepintvl_ms = 75000;
    ctx->fds[fd].keepcnt = 9;
    ctx->fds[fd].rcvbuf = 8192;
    ctx->fds[fd].sndbuf = 8192;
    ctx->fds[fd].delack_ms = 40;
    return fd;
}

int tcpip_socket_af(tcpip_sock_ctx_t *ctx, int family, int type) {
    return tcpip_socket_proto(ctx, family, type, 0);
}

int tcpip_socket(tcpip_sock_ctx_t *ctx, int type) {
    return tcpip_socket_af(ctx, TCPIP_AF_INET, type);
}

int tcpip_bind(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *addr, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || !addr) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (is_loopback_ip4(addr->ip)) e->is_loopback = 1;
    if (e->type == TCPIP_SOCK_STREAM) {
        e->local = *addr;
        /* TCP IR performs explicit bind at listen() or connect() time. */
        return 0;
    }
    if (fsa_host_udp_bind(ctx->st, now_ms, e->slot, addr->ip, addr->port) != FSA_OK) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    e->local = *addr;
    return 0;
}

int tcpip_bind6(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr6_t *addr, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || e->family != TCPIP_AF_INET6 || !addr) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (is_loopback_ip6(addr->ip)) e->is_loopback = 1;
    if (is_v4mapped_ip6(addr->ip)) {
        if (e->v6only) return set_err(ctx, TCPIP_EINVAL);
        e->mapped_v4_bind = 1;
        memcpy(e->local.ip, addr->ip + 12, 4U);
        e->local.port = addr->port;
        e->local6 = *addr;
        if (is_loopback_ip4(e->local.ip)) e->is_loopback = 1;
        if (e->type == TCPIP_SOCK_STREAM) return 0;
        if (fsa_host_udp_bind(ctx->st, now_ms, e->slot, addr->ip + 12, addr->port) != FSA_OK) {
            return set_err(ctx, TCPIP_EINVAL);
        }
        return 0;
    }
    e->mapped_v4_bind = 0;
    if (e->type == TCPIP_SOCK_STREAM) {
        e->local6 = *addr;
        return 0;
    }
    if (fsa_host_udp6_bind(ctx->st, now_ms, e->slot, addr->ip, addr->port) != FSA_OK) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    e->local6 = *addr;
    return 0;
}

int tcpip_listen(tcpip_sock_ctx_t *ctx, int fd, int backlog, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int bk;
    if (!e || e->type != TCPIP_SOCK_STREAM) return -1;
    bk = backlog > 0 ? backlog : 4;
    if (bk > 16) bk = 16;
    if (fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, 3, (int64_t)bk) != FSA_OK) {
        return -1;
    }
    if (e->family == TCPIP_AF_INET6 && !e->mapped_v4_bind) {
        if (fsa_host_tcp6_listen(ctx->st, now_ms, e->slot, e->local6.ip, e->local6.port) != FSA_OK) {
            return -1;
        }
    } else {
        const uint8_t *ip4 = e->mapped_v4_bind ? (e->local6.ip + 12) : e->local.ip;
        uint16_t port = e->mapped_v4_bind ? e->local6.port : e->local.port;
        if (fsa_host_tcp_listen(ctx->st, now_ms, e->slot, ip4, port) != FSA_OK) {
            return -1;
        }
    }
    e->listening = 1;
    return 0;
}

int tcpip_accept(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *peer_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_accept_item_t item;
    uint32_t tmo;
    int child_fd;
    if (!e || e->type != TCPIP_SOCK_STREAM || !e->listening) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    tmo = eff_timeout_ms(e, timeout_ms);
    if (fsa_host_tcp_accept(ctx->st, e->slot, &item, tmo) < 0) {
        return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
    }
    child_fd = alloc_fd(ctx, TCPIP_SOCK_STREAM, item.child_slot);
    if (child_fd < 0) return set_err(ctx, TCPIP_EAGAIN);
    ctx->fds[child_fd].family = TCPIP_AF_INET;
    ctx->fds[child_fd].nodelay = e->nodelay;
    ctx->fds[child_fd].keepalive = e->keepalive;
    ctx->fds[child_fd].keepidle_ms = e->keepidle_ms;
    ctx->fds[child_fd].keepintvl_ms = e->keepintvl_ms;
    ctx->fds[child_fd].keepcnt = e->keepcnt;
    ctx->fds[child_fd].rcvbuf = e->rcvbuf;
    ctx->fds[child_fd].sndbuf = e->sndbuf;
    ctx->fds[child_fd].delack_ms = e->delack_ms;
    ctx->fds[child_fd].is_loopback = e->is_loopback;
    ctx->fds[child_fd].connected = 1;
    ctx->fds[child_fd].has_peer = 1;
    memcpy(ctx->fds[child_fd].peer.ip, item.remote_ip, 4U);
    ctx->fds[child_fd].peer.port = item.remote_port;
    ctx->fds[child_fd].local = e->local;
    if (is_zero_ip(ctx->fds[child_fd].local.ip)) {
        uint8_t dummy[4];
        fsa_host_get_if_config(ctx->st, ctx->fds[child_fd].local.ip, dummy, dummy, dummy);
    }
    if (peer_out) *peer_out = ctx->fds[child_fd].peer;
    return child_fd;
}

int tcpip_connect(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *peer,
                  int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t local_ip[4];
    uint8_t dummy[4];
    uint16_t local_port;
    uint32_t tmo;
    if (!e || !peer) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (is_loopback_ip4(peer->ip)) e->is_loopback = 1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->local.port == 0U) {
            tcpip_sockaddr_t autob;
            memset(&autob, 0, sizeof(autob));
            autob.port = (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
            if (tcpip_bind(ctx, fd, &autob, now_ms) != 0) return -1;
        }
        if (fsa_host_udp_connect(ctx->st, now_ms, e->slot, peer->ip, peer->port) != FSA_OK) {
            return set_err(ctx, TCPIP_EINVAL);
        }
        e->peer = *peer;
        e->has_peer = 1;
        e->connected = 1;
        return 0;
    }
    if (is_zero_ip(e->local.ip)) {
        if (is_loopback_ip4(peer->ip)) {
            memcpy(local_ip, peer->ip, 4U);
        } else {
            fsa_host_get_if_config(ctx->st, local_ip, dummy, dummy, dummy);
        }
    } else {
        memcpy(local_ip, e->local.ip, 4U);
    }
    local_port = e->local.port ? e->local.port : (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
    memcpy(e->local.ip, local_ip, 4U);
    e->local.port = local_port;
    ctx->next_iss += UINT32_C(64000);
    if (fsa_host_tcp_connect(ctx->st, now_ms, e->slot, local_ip, local_port,
                             peer->ip, peer->port, ctx->next_iss) != FSA_OK) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    e->peer = *peer;
    e->has_peer = 1;
    tmo = e->nonblock ? 0U : timeout_ms;
    if (tmo > 0U && fsa_host_tcp_wait_connected(ctx->st, e->slot, tmo) != 0) {
        return set_err(ctx, TCPIP_ETIMEDOUT);
    }
    e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    if (e->nonblock && !e->connected) {
        return set_err(ctx, TCPIP_EINPROGRESS);
    }
    return 0;
}

int tcpip_accept6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *peer_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_accept_item_t item;
    uint32_t tmo;
    int child_fd;
    if (!e || e->type != TCPIP_SOCK_STREAM || !e->listening || e->family != TCPIP_AF_INET6) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    tmo = eff_timeout_ms(e, timeout_ms);
    if (fsa_host_tcp_accept(ctx->st, e->slot, &item, tmo) < 0) {
        return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
    }
    child_fd = alloc_fd(ctx, TCPIP_SOCK_STREAM, item.child_slot);
    if (child_fd < 0) return set_err(ctx, TCPIP_EAGAIN);
    ctx->fds[child_fd].family = TCPIP_AF_INET6;
    ctx->fds[child_fd].v6only = e->v6only;
    ctx->fds[child_fd].nodelay = e->nodelay;
    ctx->fds[child_fd].keepalive = e->keepalive;
    ctx->fds[child_fd].keepidle_ms = e->keepidle_ms;
    ctx->fds[child_fd].keepintvl_ms = e->keepintvl_ms;
    ctx->fds[child_fd].keepcnt = e->keepcnt;
    ctx->fds[child_fd].rcvbuf = e->rcvbuf;
    ctx->fds[child_fd].sndbuf = e->sndbuf;
    ctx->fds[child_fd].delack_ms = e->delack_ms;
    ctx->fds[child_fd].is_loopback = e->is_loopback;
    ctx->fds[child_fd].connected = 1;
    ctx->fds[child_fd].has_peer = 1;
    if (item.ip_len == 4U) {
        encode_v4mapped_ip6(item.remote_ip, ctx->fds[child_fd].peer6.ip);
        memcpy(ctx->fds[child_fd].peer.ip, item.remote_ip, 4U);
        ctx->fds[child_fd].peer.port = item.remote_port;
    } else {
        memcpy(ctx->fds[child_fd].peer6.ip, item.remote_ip6, 16U);
    }
    ctx->fds[child_fd].peer6.port = item.remote_port;
    ctx->fds[child_fd].local6 = e->local6;
    if (peer_out) *peer_out = ctx->fds[child_fd].peer6;
    return child_fd;
}

int tcpip_connect6(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr6_t *peer,
                   int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t local_ip[16];
    uint16_t local_port;
    uint32_t tmo;
    if (!e || e->family != TCPIP_AF_INET6 || !peer || peer->port == 0U) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    if (is_loopback_ip6(peer->ip)) e->is_loopback = 1;
    if (is_v4mapped_ip6(peer->ip)) {
        const uint8_t *peer4 = peer->ip + 12;
        uint8_t local4[4], dummy[4];
        if (e->v6only) return set_err(ctx, TCPIP_EINVAL);
        if (is_loopback_ip4(peer4)) e->is_loopback = 1;
        if (e->type == TCPIP_SOCK_DGRAM) {
            if (fsa_host_udp_connect(ctx->st, now_ms, e->slot, peer4, peer->port) != FSA_OK) {
                return set_err(ctx, TCPIP_EINVAL);
            }
            memcpy(e->peer.ip, peer4, 4U);
            e->peer.port = peer->port;
            e->peer6 = *peer;
            e->has_peer = 1;
            e->connected = 1;
            return 0;
        }
        if (e->mapped_v4_bind && !is_zero_ip(e->local.ip)) {
            memcpy(local4, e->local.ip, 4U);
        } else if (is_loopback_ip4(peer4)) {
            memcpy(local4, peer4, 4U);
        } else {
            fsa_host_get_if_config(ctx->st, local4, dummy, dummy, dummy);
        }
        local_port = e->local6.port ? e->local6.port : (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
        memcpy(e->local.ip, local4, 4U);
        e->local.port = local_port;
        encode_v4mapped_ip6(local4, e->local6.ip);
        e->local6.port = local_port;
        ctx->next_iss += UINT32_C(64000);
        if (fsa_host_tcp_connect(ctx->st, now_ms, e->slot, local4, local_port,
                                 peer4, peer->port, ctx->next_iss) != FSA_OK) {
            return set_err(ctx, TCPIP_EINVAL);
        }
        memcpy(e->peer.ip, peer4, 4U);
        e->peer.port = peer->port;
        e->peer6 = *peer;
        e->has_peer = 1;
        tmo = e->nonblock ? 0U : timeout_ms;
        if (tmo > 0U && fsa_host_tcp_wait_connected(ctx->st, e->slot, tmo) != 0) {
            return set_err(ctx, TCPIP_ETIMEDOUT);
        }
        e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
        if (e->nonblock && !e->connected) {
            return set_err(ctx, TCPIP_EINPROGRESS);
        }
        return 0;
    }
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->local6.port == 0U) {
            tcpip_sockaddr6_t autob6;
            memset(&autob6, 0, sizeof(autob6));
            autob6.port = (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
            if (tcpip_bind6(ctx, fd, &autob6, now_ms) != 0) return -1;
        }
        if (fsa_host_udp6_connect(ctx->st, now_ms, e->slot, peer->ip, peer->port) != FSA_OK) {
            return set_err(ctx, TCPIP_EINVAL);
        }
        e->peer6 = *peer;
        e->has_peer = 1;
        e->connected = 1;
        return 0;
    }
    if (is_loopback_ip6(peer->ip)) {
        memcpy(local_ip, peer->ip, 16U);
    } else {
        pick_local_ip6(ctx, e, peer->ip, local_ip);
    }
    local_port = e->local6.port ? e->local6.port : (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
    memcpy(e->local6.ip, local_ip, 16U);
    e->local6.port = local_port;
    ctx->next_iss += UINT32_C(64000);
    if (fsa_host_tcp6_connect(ctx->st, now_ms, e->slot, local_ip, local_port,
                              peer->ip, peer->port, ctx->next_iss) != FSA_OK) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    e->peer6 = *peer;
    e->has_peer = 1;
    tmo = e->nonblock ? 0U : timeout_ms;
    if (tmo > 0U && fsa_host_tcp_wait_connected(ctx->st, e->slot, tmo) != 0) {
        return set_err(ctx, TCPIP_ETIMEDOUT);
    }
    e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    if (e->nonblock && !e->connected) {
        return set_err(ctx, TCPIP_EINPROGRESS);
    }
    return 0;
}

int tcpip_send(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int n;
    if (!e || (!buf && len > 0U)) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_wr) return set_err(ctx, TCPIP_EPIPE);
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_sendto6(ctx, fd, buf, len, e->has_peer ? &e->peer6 : NULL, now_ms);
        }
        return tcpip_sendto(ctx, fd, buf, len, e->has_peer ? &e->peer : NULL, now_ms);
    }
    if (!e->connected) e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    n = fsa_host_tcp_write(ctx->st, now_ms, e->slot, (const uint8_t *)buf, (uint32_t)len);
    if (n < 0) return set_err(ctx, TCPIP_ENOTCONN);
    if (n == 0 && len > 0U && e->nonblock) return set_err(ctx, TCPIP_EAGAIN);
    return n;
}

int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint32_t tmo;
    int eof = 0;
    int n;
    if (!e || !buf || cap == 0U) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_rd) return 0;
    tmo = eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_recvfrom6(ctx, fd, buf, cap, NULL, tmo);
        }
        return tcpip_recvfrom(ctx, fd, buf, cap, NULL, tmo);
    }
    n = fsa_host_tcp_recv(ctx->st, now_ms, e->slot, (uint8_t *)buf, (uint32_t)cap, &eof, tmo);
    if (n > 0) return n;
    if (eof) return 0;
    return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
}

int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t src_ip[4];
    uint8_t dummy[4];
    const tcpip_sockaddr_t *target;
    int rc;
    if (!e || (!buf && len > 0U) || len > 65535U) return -1;
    if (e->type == TCPIP_SOCK_RAW) {
        if (e->family != TCPIP_AF_INET || !dst || len > 1500U) return -1;
        return fsa_host_raw_sendto4(ctx->st, now_ms, e->slot, dst->ip, (const uint8_t *)buf, (uint16_t)len);
    }
    if (e->type != TCPIP_SOCK_DGRAM) return -1;
    target = dst ? dst : (e->has_peer ? &e->peer : NULL);
    if (!target) return -1;
    if (e->local.port == 0U) {
        tcpip_sockaddr_t autob;
        memset(&autob, 0, sizeof(autob));
        autob.port = (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
        if (tcpip_bind(ctx, fd, &autob, now_ms) != 0) return -1;
    }
    if (is_zero_ip(e->local.ip)) {
        fsa_host_get_if_config(ctx->st, src_ip, dummy, dummy, dummy);
    } else {
        memcpy(src_ip, e->local.ip, 4U);
    }
    if (e->connected && !dst) {
        rc = fsa_host_udp_send(ctx->st, now_ms, e->slot, src_ip, (const uint8_t *)buf, (uint16_t)len);
    } else {
        rc = fsa_host_udp_sendto(ctx->st, now_ms, e->slot, src_ip, target->ip, target->port,
                                 (const uint8_t *)buf, (uint16_t)len);
    }
    return rc == FSA_OK ? (int)len : -1;
}

int tcpip_recvfrom(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                   tcpip_sockaddr_t *src_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_udp_dgram_t dg;
    uint32_t tmo;
    int n;
    if (!e || !buf || cap == 0U) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_rd) return 0;
    tmo = eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_RAW) {
        uint8_t src_ip[16];
        uint8_t src_len = 0U;
        uint8_t proto = 0U;
        uint16_t c16 = (cap > 65535U) ? 65535U : (uint16_t)cap;
        if (e->family != TCPIP_AF_INET) return set_err(ctx, TCPIP_EINVAL);
        n = fsa_host_raw_recv_wait(ctx->st, e->slot, src_ip, &src_len, &proto, (uint8_t *)buf, c16, tmo);
        if (n < 0) return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
        if (src_out) {
            if (src_len >= 4U) memcpy(src_out->ip, src_ip, 4U);
            else memset(src_out->ip, 0, 4U);
            src_out->port = (uint16_t)proto;
        }
        return n;
    }
    if (e->type != TCPIP_SOCK_DGRAM) return set_err(ctx, TCPIP_EINVAL);
    n = fsa_host_udp_recv(ctx->st, e->slot, &dg, tmo);
    if (n < 0) return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
    size_t copy_n = (size_t)n < cap ? (size_t)n : cap;
    if (copy_n > 0U) memcpy(buf, dg.data, copy_n);
    if (src_out) {
        memcpy(src_out->ip, dg.src_ip, 4U);
        src_out->port = dg.src_port;
    }
    return (int)copy_n;
}

int tcpip_sendto6(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                  const tcpip_sockaddr6_t *dst, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t src_ip[16];
    const tcpip_sockaddr6_t *target;
    int rc;
    if (!e || e->family != TCPIP_AF_INET6 || (!buf && len > 0U) || len > 65535U) {
        return -1;
    }
    if (e->type == TCPIP_SOCK_RAW) {
        if (!dst || len > 1500U) return -1;
        return fsa_host_raw_sendto6(ctx->st, now_ms, e->slot, dst->ip, (const uint8_t *)buf, (uint16_t)len);
    }
    if (e->type != TCPIP_SOCK_DGRAM) {
        return -1;
    }
    target = dst ? dst : (e->has_peer ? &e->peer6 : NULL);
    if (!target) return -1;
    if (is_v4mapped_ip6(target->ip)) {
        uint8_t src4[4], dummy[4];
        if (e->v6only) return -1;
        if (e->local6.port == 0U) {
            tcpip_sockaddr6_t autob6;
            memset(&autob6, 0, sizeof(autob6));
            autob6.port = (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
            if (tcpip_bind6(ctx, fd, &autob6, now_ms) != 0) return -1;
        }
        if (e->mapped_v4_bind && !is_zero_ip(e->local.ip)) {
            memcpy(src4, e->local.ip, 4U);
        } else {
            fsa_host_get_if_config(ctx->st, src4, dummy, dummy, dummy);
        }
        if (e->connected && !dst) {
            rc = fsa_host_udp_send(ctx->st, now_ms, e->slot, src4, (const uint8_t *)buf, (uint16_t)len);
        } else {
            rc = fsa_host_udp_sendto(ctx->st, now_ms, e->slot, src4, target->ip + 12, target->port,
                                     (const uint8_t *)buf, (uint16_t)len);
        }
        return rc == FSA_OK ? (int)len : -1;
    }
    if (e->local6.port == 0U) {
        tcpip_sockaddr6_t autob6;
        memset(&autob6, 0, sizeof(autob6));
        autob6.port = (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
        if (tcpip_bind6(ctx, fd, &autob6, now_ms) != 0) return -1;
    }
    pick_local_ip6(ctx, e, target->ip, src_ip);
    if (e->connected && !dst) {
        rc = fsa_host_udp6_send(ctx->st, now_ms, e->slot, src_ip, (const uint8_t *)buf, (uint16_t)len);
    } else {
        rc = fsa_host_udp6_sendto(ctx->st, now_ms, e->slot, src_ip, target->ip, target->port,
                                  (const uint8_t *)buf, (uint16_t)len);
    }
    return rc == FSA_OK ? (int)len : -1;
}

int tcpip_recvfrom6(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                    tcpip_sockaddr6_t *src_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_udp_dgram_t dg;
    uint32_t tmo;
    int n;
    if (!e || e->family != TCPIP_AF_INET6 || !buf || cap == 0U) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    if (e->shut_rd) return 0;
    tmo = eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_RAW) {
        uint8_t src_ip[16];
        uint8_t src_len = 0U;
        uint8_t proto = 0U;
        uint16_t c16 = (cap > 65535U) ? 65535U : (uint16_t)cap;
        n = fsa_host_raw_recv_wait(ctx->st, e->slot, src_ip, &src_len, &proto, (uint8_t *)buf, c16, tmo);
        if (n < 0) return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
        if (src_out) {
            if (src_len == 4U) encode_v4mapped_ip6(src_ip, src_out->ip);
            else if (src_len >= 16U) memcpy(src_out->ip, src_ip, 16U);
            else memset(src_out->ip, 0, 16U);
            src_out->port = (uint16_t)proto;
        }
        return n;
    }
    if (e->type != TCPIP_SOCK_DGRAM) return set_err(ctx, TCPIP_EINVAL);
    n = fsa_host_udp_recv(ctx->st, e->slot, &dg, tmo);
    if (n < 0) return set_err(ctx, (tmo > 0U && !e->nonblock) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
    size_t copy_n = (size_t)n < cap ? (size_t)n : cap;
    if (copy_n > 0U) memcpy(buf, dg.data, copy_n);
    if (src_out) {
        if (dg.ip_len == 4U) {
            encode_v4mapped_ip6(dg.src_ip, src_out->ip);
        } else {
            memcpy(src_out->ip, dg.src_ip6, 16U);
        }
        src_out->port = dg.src_port;
    }
    return (int)copy_n;
}

int tcpip_close(tcpip_sock_ctx_t *ctx, int fd, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int rc;
    if (!e) return -1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        rc = fsa_host_udp_close(ctx->st, now_ms, e->slot);
    } else if (e->type == TCPIP_SOCK_RAW) {
        rc = fsa_host_raw_close(ctx->st, now_ms, e->slot);
    } else {
        rc = fsa_host_tcp_close(ctx->st, now_ms, e->slot);
    }
    memset(e, 0, sizeof(*e));
    return rc == FSA_OK ? 0 : -1;
}

int tcpip_setsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     const void *optval, size_t optlen, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int val = 0;
    if (!e || !optval || optlen < sizeof(int)) return -1;
    memcpy(&val, optval, sizeof(int));
    if (level == TCPIP_SOL_SOCKET && optname == TCPIP_SO_KEEPALIVE) {
        if (e->type != TCPIP_SOCK_STREAM) return set_err(ctx, TCPIP_EINVAL);
        e->keepalive = val ? 1 : 0;
        return fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, 1, (int64_t)e->keepalive) == FSA_OK ? 0 : -1;
    }
    if (level == TCPIP_SOL_SOCKET && (optname == TCPIP_SO_RCVTIMEO || optname == TCPIP_SO_SNDTIMEO)) {
        if (val < 0) return set_err(ctx, TCPIP_EINVAL);
        if (optname == TCPIP_SO_RCVTIMEO) e->rcvtimeo_ms = val;
        else e->sndtimeo_ms = val;
        return 0;
    }
    if (level == TCPIP_SOL_SOCKET && (optname == TCPIP_SO_RCVBUF || optname == TCPIP_SO_SNDBUF)) {
        int64_t m_val = (int64_t)val;
        if (e->type != TCPIP_SOCK_STREAM) return set_err(ctx, TCPIP_EINVAL);
        if (m_val < 1460) m_val = 1460;
        if (m_val > 32768) m_val = 32768;
        if (optname == TCPIP_SO_RCVBUF) {
            e->rcvbuf = (int)m_val;
            return fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, 8, m_val) == FSA_OK ? 0 : -1;
        } else {
            int64_t cap = (int64_t)fsa_tcp_bvar_cap(FSA_TCP_BVAR_SND_BUF);
            if (m_val > cap) m_val = cap;
            e->sndbuf = (int)m_val;
            return fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, 9, m_val) == FSA_OK ? 0 : -1;
        }
    }
    if (level == TCPIP_IPPROTO_TCP) {
        int m_opt = 0;
        int64_t m_val = (int64_t)val;
        if (e->type != TCPIP_SOCK_STREAM) return -1;
        switch (optname) {
            case TCPIP_TCP_NODELAY:
                e->nodelay = val ? 1 : 0; m_opt = 2; m_val = (int64_t)e->nodelay; break;
            case TCPIP_TCP_KEEPIDLE:
                m_val = (int64_t)val * 1000;
                if (m_val < 100) m_val = 100;
                if (m_val > 86400000) m_val = 86400000;
                e->keepidle_ms = (int)m_val; m_opt = 5; break;
            case TCPIP_TCP_KEEPIDLE_MS:
                if (m_val < 100) m_val = 100;
                if (m_val > 86400000) m_val = 86400000;
                e->keepidle_ms = (int)m_val; m_opt = 5; break;
            case TCPIP_TCP_KEEPINTVL:
                m_val = (int64_t)val * 1000;
                if (m_val < 50) m_val = 50;
                if (m_val > 3600000) m_val = 3600000;
                e->keepintvl_ms = (int)m_val; m_opt = 6; break;
            case TCPIP_TCP_KEEPINTVL_MS:
                if (m_val < 50) m_val = 50;
                if (m_val > 3600000) m_val = 3600000;
                e->keepintvl_ms = (int)m_val; m_opt = 6; break;
            case TCPIP_TCP_KEEPCNT:
                if (m_val < 1) m_val = 1;
                if (m_val > 20) m_val = 20;
                e->keepcnt = (int)m_val; m_opt = 7; break;
            case TCPIP_TCP_DELACK_MS:
                if (m_val < 0) m_val = 0;
                if (m_val > 500) m_val = 500;
                e->delack_ms = (int)m_val; m_opt = 10; break;
            default:
                return -1;
        }
        return fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, m_opt, m_val) == FSA_OK ? 0 : -1;
    }
    if (level == TCPIP_IPPROTO_IPV6 && optname == TCPIP_IPV6_V6ONLY) {
        if (e->family != TCPIP_AF_INET6) return -1;
        e->v6only = val ? 1 : 0;
        if (e->type == TCPIP_SOCK_DGRAM) {
            return fsa_host_udp_setopt(ctx->st, now_ms, e->slot, 4, (int64_t)e->v6only) == FSA_OK ? 0 : -1;
        }
        return fsa_host_tcp_setopt(ctx->st, now_ms, e->slot, 4, (int64_t)e->v6only) == FSA_OK ? 0 : -1;
    }
    return -1;
}

int tcpip_getsockopt(tcpip_sock_ctx_t *ctx, int fd, int level, int optname,
                     void *optval, size_t *optlen) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int out = 0;
    if (!e || !optval || !optlen || *optlen < sizeof(int)) return -1;
    if (level == TCPIP_SOL_SOCKET) {
        if (optname == TCPIP_SO_KEEPALIVE) out = e->keepalive;
        else if (optname == TCPIP_SO_TYPE) out = e->type;
        else if (optname == TCPIP_SO_ERROR) out = 0;
        else if (optname == TCPIP_SO_RCVTIMEO) out = e->rcvtimeo_ms;
        else if (optname == TCPIP_SO_SNDTIMEO) out = e->sndtimeo_ms;
        else if (optname == TCPIP_SO_RCVBUF) out = e->rcvbuf;
        else if (optname == TCPIP_SO_SNDBUF) out = e->sndbuf;
        else return -1;
    } else if (level == TCPIP_IPPROTO_TCP && e->type == TCPIP_SOCK_STREAM) {
        if (optname == TCPIP_TCP_NODELAY) out = e->nodelay;
        else if (optname == TCPIP_TCP_KEEPIDLE) out = e->keepidle_ms / 1000;
        else if (optname == TCPIP_TCP_KEEPIDLE_MS) out = e->keepidle_ms;
        else if (optname == TCPIP_TCP_KEEPINTVL) out = e->keepintvl_ms / 1000;
        else if (optname == TCPIP_TCP_KEEPINTVL_MS) out = e->keepintvl_ms;
        else if (optname == TCPIP_TCP_KEEPCNT) out = e->keepcnt;
        else if (optname == TCPIP_TCP_DELACK_MS) out = e->delack_ms;
        else return -1;
    } else if (level == TCPIP_IPPROTO_IPV6 && optname == TCPIP_IPV6_V6ONLY && e->family == TCPIP_AF_INET6) {
        out = e->v6only;
    } else {
        return -1;
    }
    memcpy(optval, &out, sizeof(int));
    *optlen = sizeof(int);
    return 0;
}

int tcpip_sock_errno(const tcpip_sock_ctx_t *ctx) {
    return ctx ? ctx->last_errno : TCPIP_EINVAL;
}

int tcpip_fcntl(tcpip_sock_ctx_t *ctx, int fd, int cmd, int arg) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e) return set_err(ctx, TCPIP_EBADF);
    if (cmd == TCPIP_F_GETFL) {
        return e->nonblock ? TCPIP_O_NONBLOCK : 0;
    }
    if (cmd == TCPIP_F_SETFL) {
        e->nonblock = (arg & TCPIP_O_NONBLOCK) ? 1 : 0;
        return 0;
    }
    return set_err(ctx, TCPIP_EINVAL);
}

int tcpip_shutdown(tcpip_sock_ctx_t *ctx, int fd, int how, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int rc = 0;
    if (!e) return set_err(ctx, TCPIP_EBADF);
    if (how != TCPIP_SHUT_RD && how != TCPIP_SHUT_WR && how != TCPIP_SHUT_RDWR) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    if (how == TCPIP_SHUT_RD || how == TCPIP_SHUT_RDWR) {
        e->shut_rd = 1;
    }
    if (how == TCPIP_SHUT_WR || how == TCPIP_SHUT_RDWR) {
        if (e->type == TCPIP_SOCK_STREAM && !e->shut_wr) {
            if (!e->connected) e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
            if (!e->connected && !e->listening) {
                return set_err(ctx, TCPIP_ENOTCONN);
            }
            if (fsa_host_tcp_close(ctx->st, now_ms, e->slot) != FSA_OK) {
                rc = set_err(ctx, TCPIP_ENOTCONN);
            }
        }
        e->shut_wr = 1;
    }
    return rc;
}

int tcpip_getsockname(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *addr_out) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || !addr_out) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->family == TCPIP_AF_INET6 && !e->mapped_v4_bind) return set_err(ctx, TCPIP_EINVAL);
    *addr_out = e->local;
    return 0;
}

int tcpip_getsockname6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *addr_out) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || !addr_out || e->family != TCPIP_AF_INET6) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    *addr_out = e->local6;
    return 0;
}

int tcpip_getpeername(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *addr_out) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || !addr_out) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (!e->has_peer) return set_err(ctx, TCPIP_ENOTCONN);
    if (e->family == TCPIP_AF_INET6 && !e->mapped_v4_bind && !is_v4mapped_ip6(e->peer6.ip)) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    *addr_out = e->peer;
    return 0;
}

int tcpip_getpeername6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *addr_out) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || !addr_out || e->family != TCPIP_AF_INET6) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    if (!e->has_peer) return set_err(ctx, TCPIP_ENOTCONN);
    *addr_out = e->peer6;
    return 0;
}

static short eval_fd_revents(tcpip_sock_ctx_t *ctx, const tcpip_pollfd_t *pfd) {
    const tcpip_sock_entry_t *e;
    short rev = 0;
    int ev;
    if (!ctx || !pfd || pfd->fd < 0) return 0;
    if (pfd->fd >= TCPIP_SOCK_MAX_FDS || !ctx->fds[pfd->fd].used) {
        return TCPIP_POLLNVAL;
    }
    e = &ctx->fds[pfd->fd];
    if (e->type == TCPIP_SOCK_STREAM) {
        ev = fsa_host_tcp_poll_events(ctx->st, e->slot, e->listening);
        if ((ev & 0x01) != 0 && ((pfd->events & TCPIP_POLLIN) != 0 || e->listening)) {
            if (pfd->events & TCPIP_POLLIN) rev |= TCPIP_POLLIN;
        }
        if (e->shut_rd && (pfd->events & TCPIP_POLLIN) != 0) rev |= TCPIP_POLLIN;
        if ((ev & 0x04) != 0 && !e->shut_wr && (pfd->events & TCPIP_POLLOUT) != 0) rev |= TCPIP_POLLOUT;
        if ((ev & 0x10) != 0) rev |= TCPIP_POLLHUP;
    } else if (e->type == TCPIP_SOCK_DGRAM) {
        ev = fsa_host_udp_poll_events(ctx->st, e->slot);
        if (((ev & 0x01) != 0 || e->shut_rd) && (pfd->events & TCPIP_POLLIN) != 0) rev |= TCPIP_POLLIN;
        if ((ev & 0x04) != 0 && !e->shut_wr && (pfd->events & TCPIP_POLLOUT) != 0) rev |= TCPIP_POLLOUT;
    } else if (e->type == TCPIP_SOCK_RAW) {
        ev = fsa_host_raw_poll_events(ctx->st, e->slot);
        if (((ev & 0x01) != 0 || e->shut_rd) && (pfd->events & TCPIP_POLLIN) != 0) rev |= TCPIP_POLLIN;
        if ((ev & 0x04) != 0 && !e->shut_wr && (pfd->events & TCPIP_POLLOUT) != 0) rev |= TCPIP_POLLOUT;
    }
    return rev;
}

int tcpip_poll(tcpip_sock_ctx_t *ctx, tcpip_pollfd_t *fds, size_t nfds, int timeout_ms) {
    int64_t deadline_ms = 0;
    size_t i;
    int ready = 0;
    if (!ctx || !ctx->st || (!fds && nfds > 0U)) return set_err(ctx, TCPIP_EINVAL);
    if (timeout_ms > 0) {
        deadline_ms = fsa_host_monotonic_ms() + (int64_t)timeout_ms;
    }
    for (;;) {
        ready = 0;
        for (i = 0U; i < nfds; i++) {
            fds[i].revents = eval_fd_revents(ctx, &fds[i]);
            if (fds[i].revents != 0) ready++;
        }
        if (ready > 0 || timeout_ms <= 0 || !fsa_host_is_actor_running(ctx->st)) {
            break;
        }
        {
            int64_t now_ms = fsa_host_monotonic_ms();
            int64_t rem = deadline_ms - now_ms;
            if (rem <= 0) break;
            (void)fsa_host_wait_event(ctx->st, (uint32_t)(rem > 10 ? 10 : rem));
        }
    }
    return ready;
}

int tcpip_select(tcpip_sock_ctx_t *ctx, int nfds, tcpip_fd_set_t *readfds,
                 tcpip_fd_set_t *writefds, tcpip_fd_set_t *exceptfds, int timeout_ms) {
    tcpip_pollfd_t pfds[TCPIP_SOCK_MAX_FDS];
    size_t cnt = 0U;
    int limit, fd, rc, bits_set = 0;
    if (!ctx || !ctx->st || nfds < 0 || nfds > TCPIP_SOCK_MAX_FDS) {
        return set_err(ctx, TCPIP_EINVAL);
    }
    limit = nfds;
    for (fd = 0; fd < limit; fd++) {
        short ev = 0;
        if (readfds && TCPIP_FD_ISSET(fd, readfds)) ev |= TCPIP_POLLIN;
        if (writefds && TCPIP_FD_ISSET(fd, writefds)) ev |= TCPIP_POLLOUT;
        if (exceptfds && TCPIP_FD_ISSET(fd, exceptfds)) ev |= TCPIP_POLLERR;
        if (ev != 0) {
            pfds[cnt].fd = fd;
            pfds[cnt].events = ev;
            pfds[cnt].revents = 0;
            cnt++;
        }
    }
    rc = tcpip_poll(ctx, pfds, cnt, timeout_ms);
    if (readfds) TCPIP_FD_ZERO(readfds);
    if (writefds) TCPIP_FD_ZERO(writefds);
    if (exceptfds) TCPIP_FD_ZERO(exceptfds);
    if (rc < 0) return -1;
    for (size_t i = 0U; i < cnt; i++) {
        int sfd = pfds[i].fd;
        if (pfds[i].revents & TCPIP_POLLNVAL) return set_err(ctx, TCPIP_EBADF);
        if (readfds && (pfds[i].revents & (TCPIP_POLLIN | TCPIP_POLLHUP))) {
            TCPIP_FD_SET(sfd, readfds);
            bits_set++;
        }
        if (writefds && (pfds[i].revents & TCPIP_POLLOUT)) {
            TCPIP_FD_SET(sfd, writefds);
            bits_set++;
        }
        if (exceptfds && (pfds[i].revents & (TCPIP_POLLERR | TCPIP_POLLHUP))) {
            TCPIP_FD_SET(sfd, exceptfds);
            bits_set++;
        }
    }
    return bits_set;
}

int tcpip_resolve(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[4],
                  const char *hostname, uint16_t txid, uint8_t ip_out[4]) {
    uint8_t src_ip[4];
    uint8_t dummy[4];
    fsa_host_dns_slot_t res;
    int slot;
    if (!ctx || !ctx->st || !server_ip || !hostname || !ip_out) return -1;
    fsa_host_get_if_config(ctx->st, src_ip, dummy, dummy, dummy);
    slot = fsa_host_dns_query(ctx->st, now_ms, src_ip, server_ip, hostname, txid);
    if (slot < 0) return -1;
    if (fsa_host_dns_poll(ctx->st, slot, &res) == 1) {
        memcpy(ip_out, res.ip, 4U);
        return 0;
    }
    return slot;
}

int tcpip_resolve6(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t server_ip[16],
                   const char *hostname, uint16_t txid, uint8_t ip_out[16]) {
    uint8_t src_ip[16];
    fsa_host_dns_slot_t res;
    int slot;
    if (!ctx || !ctx->st || !server_ip || !hostname || !ip_out) return -1;
    pick_local_ip6(ctx, NULL, server_ip, src_ip);
    slot = fsa_host_dns_query6(ctx->st, now_ms, src_ip, 16U, server_ip, 16U, hostname, txid, 28U);
    if (slot < 0) return -1;
    if (fsa_host_dns_poll(ctx->st, slot, &res) == 1) {
        memcpy(ip_out, res.ip6, 16U);
        return 0;
    }
    return slot;
}
