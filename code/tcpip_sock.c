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

static void pick_local_ip6(tcpip_sock_ctx_t *ctx, const tcpip_sock_entry_t *e,
                           const uint8_t peer_ip[16], uint8_t out[16]) {
    uint8_t ll[16], gua[16], gw[16], dns[16];
    int peer_is_ll;
    if (e && !is_zero_ip16(e->local6.ip)) {
        memcpy(out, e->local6.ip, 16U);
        return;
    }
    fsa_host_get_if6_config(ctx->st, ll, gua, gw, dns, NULL, NULL);
    peer_is_ll = peer_ip && (peer_ip[0] == 0xFEU && (peer_ip[1] & 0xC0U) == 0x80U);
    if (peer_is_ll || is_zero_ip16(gua)) {
        memcpy(out, ll, 16U);
    } else {
        memcpy(out, gua, 16U);
    }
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

int tcpip_socket_af(tcpip_sock_ctx_t *ctx, int family, int type) {
    int slot;
    int fd;
    if (!ctx || !ctx->st) return -1;
    if (family != TCPIP_AF_INET && family != TCPIP_AF_INET6) return -1;
    if (type == TCPIP_SOCK_STREAM) {
        slot = fsa_host_tcp_open(ctx->st);
    } else if (type == TCPIP_SOCK_DGRAM) {
        slot = fsa_host_udp_open(ctx->st);
    } else {
        return -1;
    }
    if (slot < 0) return -1;
    fd = alloc_fd(ctx, type, slot);
    if (fd < 0) return -1;
    ctx->fds[fd].family = family;
    return fd;
}

int tcpip_socket(tcpip_sock_ctx_t *ctx, int type) {
    return tcpip_socket_af(ctx, TCPIP_AF_INET, type);
}

int tcpip_bind(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *addr, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    const uint8_t *ip_or_null;
    if (!e || !addr) return -1;
    ip_or_null = is_zero_ip(addr->ip) ? NULL : addr->ip;
    if (e->type == TCPIP_SOCK_STREAM) {
        e->local = *addr;
        /* TCP IR performs explicit bind at listen() or connect() time. */
        return 0;
    }
    if (fsa_host_udp_bind(ctx->st, now_ms, e->slot, ip_or_null, addr->port) != FSA_OK) {
        return -1;
    }
    e->local = *addr;
    return 0;
}

int tcpip_bind6(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr6_t *addr, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    const uint8_t *ip_or_null;
    if (!e || e->family != TCPIP_AF_INET6 || !addr) return -1;
    ip_or_null = is_zero_ip16(addr->ip) ? NULL : addr->ip;
    if (e->type == TCPIP_SOCK_STREAM) {
        e->local6 = *addr;
        return 0;
    }
    if (fsa_host_udp6_bind(ctx->st, now_ms, e->slot, ip_or_null, addr->port) != FSA_OK) {
        return -1;
    }
    e->local6 = *addr;
    return 0;
}

int tcpip_listen(tcpip_sock_ctx_t *ctx, int fd, int backlog, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    const uint8_t *ip_or_null;
    (void)backlog;
    if (!e || e->type != TCPIP_SOCK_STREAM) return -1;
    if (e->family == TCPIP_AF_INET6) {
        ip_or_null = is_zero_ip16(e->local6.ip) ? NULL : e->local6.ip;
        if (fsa_host_tcp6_listen(ctx->st, now_ms, e->slot, ip_or_null, e->local6.port) != FSA_OK) {
            return -1;
        }
    } else {
        ip_or_null = is_zero_ip(e->local.ip) ? NULL : e->local.ip;
        if (fsa_host_tcp_listen(ctx->st, now_ms, e->slot, ip_or_null, e->local.port) != FSA_OK) {
            return -1;
        }
    }
    e->listening = 1;
    return 0;
}

int tcpip_accept(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr_t *peer_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_accept_item_t item;
    int child_fd;
    if (!e || e->type != TCPIP_SOCK_STREAM || !e->listening) return -1;
    if (fsa_host_tcp_accept(ctx->st, e->slot, &item, timeout_ms) < 0) return -1;
    child_fd = alloc_fd(ctx, TCPIP_SOCK_STREAM, item.child_slot);
    if (child_fd < 0) return -1;
    ctx->fds[child_fd].connected = 1;
    ctx->fds[child_fd].has_peer = 1;
    memcpy(ctx->fds[child_fd].peer.ip, item.remote_ip, 4U);
    ctx->fds[child_fd].peer.port = item.remote_port;
    ctx->fds[child_fd].local = e->local;
    if (peer_out) *peer_out = ctx->fds[child_fd].peer;
    return child_fd;
}

int tcpip_connect(tcpip_sock_ctx_t *ctx, int fd, const tcpip_sockaddr_t *peer,
                  int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t local_ip[4];
    uint8_t dummy[4];
    uint16_t local_port;
    if (!e || !peer) return -1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (fsa_host_udp_connect(ctx->st, now_ms, e->slot, peer->ip, peer->port) != FSA_OK) {
            return -1;
        }
        e->peer = *peer;
        e->has_peer = 1;
        e->connected = 1;
        return 0;
    }
    if (is_zero_ip(e->local.ip)) {
        fsa_host_get_if_config(ctx->st, local_ip, dummy, dummy, dummy);
    } else {
        memcpy(local_ip, e->local.ip, 4U);
    }
    local_port = e->local.port ? e->local.port : (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
    ctx->next_iss += UINT32_C(64000);
    if (fsa_host_tcp_connect(ctx->st, now_ms, e->slot, local_ip, local_port,
                             peer->ip, peer->port, ctx->next_iss) != FSA_OK) {
        return -1;
    }
    if (timeout_ms > 0U && fsa_host_tcp_wait_connected(ctx->st, e->slot, timeout_ms) != 0) {
        return -1;
    }
    e->peer = *peer;
    e->has_peer = 1;
    e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    return 0;
}

int tcpip_accept6(tcpip_sock_ctx_t *ctx, int fd, tcpip_sockaddr6_t *peer_out, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_accept_item_t item;
    int child_fd;
    if (!e || e->type != TCPIP_SOCK_STREAM || !e->listening || e->family != TCPIP_AF_INET6) return -1;
    if (fsa_host_tcp_accept(ctx->st, e->slot, &item, timeout_ms) < 0) return -1;
    child_fd = alloc_fd(ctx, TCPIP_SOCK_STREAM, item.child_slot);
    if (child_fd < 0) return -1;
    ctx->fds[child_fd].family = TCPIP_AF_INET6;
    ctx->fds[child_fd].connected = 1;
    ctx->fds[child_fd].has_peer = 1;
    memcpy(ctx->fds[child_fd].peer6.ip, item.remote_ip6, 16U);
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
    if (!e || e->family != TCPIP_AF_INET6 || !peer || peer->port == 0U) return -1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (fsa_host_udp6_connect(ctx->st, now_ms, e->slot, peer->ip, peer->port) != FSA_OK) {
            return -1;
        }
        e->peer6 = *peer;
        e->has_peer = 1;
        e->connected = 1;
        return 0;
    }
    pick_local_ip6(ctx, e, peer->ip, local_ip);
    local_port = e->local6.port ? e->local6.port : (uint16_t)(49152U + (uint16_t)(e->slot & 0xFF));
    ctx->next_iss += UINT32_C(64000);
    if (fsa_host_tcp6_connect(ctx->st, now_ms, e->slot, local_ip, local_port,
                              peer->ip, peer->port, ctx->next_iss) != FSA_OK) {
        return -1;
    }
    if (timeout_ms > 0U && fsa_host_tcp_wait_connected(ctx->st, e->slot, timeout_ms) != 0) {
        return -1;
    }
    e->peer6 = *peer;
    e->has_peer = 1;
    e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    return 0;
}

int tcpip_send(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    if (!e || (!buf && len > 0U)) return -1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_sendto6(ctx, fd, buf, len, e->has_peer ? &e->peer6 : NULL, now_ms);
        }
        return tcpip_sendto(ctx, fd, buf, len, e->has_peer ? &e->peer : NULL, now_ms);
    }
    return fsa_host_tcp_write(ctx->st, now_ms, e->slot, (const uint8_t *)buf, (uint32_t)len);
}

int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int eof = 0;
    int n;
    if (!e || !buf || cap == 0U) return -1;
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_recvfrom6(ctx, fd, buf, cap, NULL, timeout_ms);
        }
        return tcpip_recvfrom(ctx, fd, buf, cap, NULL, timeout_ms);
    }
    n = fsa_host_tcp_recv(ctx->st, now_ms, e->slot, (uint8_t *)buf, (uint32_t)cap, &eof, timeout_ms);
    if (n > 0) return n;
    if (eof) return 0;
    return -1;
}

int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t src_ip[4];
    uint8_t dummy[4];
    const tcpip_sockaddr_t *target;
    int rc;
    if (!e || e->type != TCPIP_SOCK_DGRAM || (!buf && len > 0U) || len > 65535U) return -1;
    target = dst ? dst : (e->has_peer ? &e->peer : NULL);
    if (!target) return -1;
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
    int n;
    if (!e || e->type != TCPIP_SOCK_DGRAM || !buf || cap == 0U) return -1;
    n = fsa_host_udp_recv(ctx->st, e->slot, &dg, timeout_ms);
    if (n < 0) return -1;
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
    if (!e || e->type != TCPIP_SOCK_DGRAM || e->family != TCPIP_AF_INET6 || (!buf && len > 0U) || len > 65535U) {
        return -1;
    }
    target = dst ? dst : (e->has_peer ? &e->peer6 : NULL);
    if (!target) return -1;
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
    int n;
    if (!e || e->type != TCPIP_SOCK_DGRAM || e->family != TCPIP_AF_INET6 || !buf || cap == 0U) return -1;
    n = fsa_host_udp_recv(ctx->st, e->slot, &dg, timeout_ms);
    if (n < 0) return -1;
    size_t copy_n = (size_t)n < cap ? (size_t)n : cap;
    if (copy_n > 0U) memcpy(buf, dg.data, copy_n);
    if (src_out) {
        memcpy(src_out->ip, dg.src_ip6, 16U);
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
    } else {
        rc = fsa_host_tcp_close(ctx->st, now_ms, e->slot);
    }
    memset(e, 0, sizeof(*e));
    return rc == FSA_OK ? 0 : -1;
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
