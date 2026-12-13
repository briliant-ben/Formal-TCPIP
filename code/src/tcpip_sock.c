#include "tcpip_sock.h"
#include "tcpip_mdns.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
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
            int m;
            memset(&ctx->fds[i], 0, sizeof(ctx->fds[i]));
            ctx->fds[i].used = 1;
            ctx->fds[i].type = type;
            ctx->fds[i].slot = slot;
            ctx->fds[i].ip_ttl = 64;
            ctx->fds[i].ip_mcast_ttl = 1;
            ctx->fds[i].ip6_unicast_hops = 64;
            ctx->fds[i].ip6_mcast_hops = 1;
            for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
                ctx->fds[i].mcast4_slots[m] = -1;
                ctx->fds[i].mcast6_slots[m] = -1;
            }
            return i;
        }
    }
    return -1;
}

static int is_mcast_ip4(const uint8_t ip[4]) {
    return ip && ((ip[0] & 0xF0U) == 0xE0U);
}

static int is_mcast_ip6(const uint8_t ip[16]) {
    return ip && ip[0] == 0xFFU;
}

static int is_bcast_ip4(fsa_host_stack_t *st, const uint8_t dst[4]) {
    uint8_t local4[4], mask4[4], dummy[4];
    uint32_t lu, mu, du;
    if (!dst) return 0;
    if (dst[0] == 255U && dst[1] == 255U && dst[2] == 255U && dst[3] == 255U) return 1;
    if (!st) return 0;
    fsa_host_get_if_config(st, local4, mask4, dummy, dummy);
    if (is_zero_ip(mask4) || is_zero_ip(local4)) return 0;
    mu = ((uint32_t)mask4[0] << 24) | ((uint32_t)mask4[1] << 16) | ((uint32_t)mask4[2] << 8) | mask4[3];
    lu = ((uint32_t)local4[0] << 24) | ((uint32_t)local4[1] << 16) | ((uint32_t)local4[2] << 8) | local4[3];
    du = ((uint32_t)dst[0] << 24) | ((uint32_t)dst[1] << 16) | ((uint32_t)dst[2] << 8) | dst[3];
    if (~mu == 0U) return 0;
    return (du & mu) == (lu & mu) && (du & ~mu) == ~mu;
}

static int check_bind_conflict(const tcpip_sock_ctx_t *ctx, int fd, const tcpip_sock_entry_t *e,
                               int bind_v6, const uint8_t *ip4, const uint8_t *ip6, uint16_t port) {
    int i;
    if (!ctx || port == 0U) return 0;
    for (i = 0; i < TCPIP_SOCK_MAX_FDS; i++) {
        const tcpip_sock_entry_t *o = &ctx->fds[i];
        int o_v6;
        uint16_t oport;
        if (i == fd || !o->used || o->type != e->type) continue;
        o_v6 = (o->family == TCPIP_AF_INET6 && !o->mapped_v4_bind) ? 1 : 0;
        oport = o_v6 ? o->local6.port : o->local.port;
        if (oport != port) continue;
        if (bind_v6 != o_v6) {
            if (bind_v6 && e->v6only) continue;
            if (o_v6 && o->v6only) continue;
            if (bind_v6 && ip6 && !is_zero_ip16(ip6)) continue;
            if (!bind_v6 && !is_zero_ip16(o->local6.ip)) continue;
        } else if (!bind_v6 && ip4) {
            if (!is_zero_ip(ip4) && !is_zero_ip(o->local.ip) && memcmp(ip4, o->local.ip, 4U) != 0) {
                continue;
            }
        } else if (bind_v6 && ip6) {
            if (!is_zero_ip16(ip6) && !is_zero_ip16(o->local6.ip) && memcmp(ip6, o->local6.ip, 16U) != 0) {
                continue;
            }
        }
        if (e->reuseaddr && o->reuseaddr) continue;
        return -1;
    }
    return 0;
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
    if (check_bind_conflict(ctx, fd, e, 0, addr->ip, NULL, addr->port) != 0) {
        return set_err(ctx, TCPIP_EADDRINUSE);
    }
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
        if (check_bind_conflict(ctx, fd, e, 0, addr->ip + 12, NULL, addr->port) != 0) {
            return set_err(ctx, TCPIP_EADDRINUSE);
        }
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
    if (check_bind_conflict(ctx, fd, e, 1, NULL, addr->ip, addr->port) != 0) {
        return set_err(ctx, TCPIP_EADDRINUSE);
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
    ctx->fds[child_fd].reuseaddr = e->reuseaddr;
    ctx->fds[child_fd].ip_ttl = e->ip_ttl;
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
    ctx->fds[child_fd].reuseaddr = e->reuseaddr;
    ctx->fds[child_fd].ip_ttl = e->ip_ttl;
    ctx->fds[child_fd].ip6_unicast_hops = e->ip6_unicast_hops;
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

int tcpip_send_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int flags, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int n;
    int nonblk;
    if (!e || (!buf && len > 0U)) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_wr) return set_err(ctx, TCPIP_EPIPE);
    nonblk = e->nonblock || ((flags & TCPIP_MSG_DONTWAIT) != 0);
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_sendto6_flags(ctx, fd, buf, len, e->has_peer ? &e->peer6 : NULL, flags, now_ms);
        }
        return tcpip_sendto_flags(ctx, fd, buf, len, e->has_peer ? &e->peer : NULL, flags, now_ms);
    }
    if (!e->connected) e->connected = fsa_host_tcp_is_connected(ctx->st, e->slot);
    if (e->family == TCPIP_AF_INET && e->ip_ttl != 64) {
        (void)fsa_host_set_ip_ttl(ctx->st, (uint8_t)e->ip_ttl);
    } else if (e->family == TCPIP_AF_INET6 && e->ip6_unicast_hops != 64) {
        (void)fsa_host_set_ipv6_hlim(ctx->st, (uint8_t)e->ip6_unicast_hops);
    }
    n = fsa_host_tcp_write(ctx->st, now_ms, e->slot, (const uint8_t *)buf, (uint32_t)len);
    if (e->family == TCPIP_AF_INET && e->ip_ttl != 64) {
        (void)fsa_host_set_ip_ttl(ctx->st, 64U);
    } else if (e->family == TCPIP_AF_INET6 && e->ip6_unicast_hops != 64) {
        (void)fsa_host_set_ipv6_hlim(ctx->st, 64U);
    }
    if (n < 0) return set_err(ctx, TCPIP_ENOTCONN);
    if (n == 0 && len > 0U && nonblk) return set_err(ctx, TCPIP_EAGAIN);
    return n;
}

int tcpip_send(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len, int64_t now_ms) {
    return tcpip_send_flags(ctx, fd, buf, len, 0, now_ms);
}

int tcpip_recv_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                     int flags, int64_t now_ms, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint32_t tmo;
    int eof = 0;
    int n;
    int peek = (flags & TCPIP_MSG_PEEK) ? 1 : 0;
    int nonblk;
    if (!e || !buf || cap == 0U) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_rd) return 0;
    nonblk = e->nonblock || ((flags & TCPIP_MSG_DONTWAIT) != 0);
    tmo = nonblk ? 0U : eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_DGRAM) {
        if (e->family == TCPIP_AF_INET6) {
            return tcpip_recvfrom6_flags(ctx, fd, buf, cap, NULL, flags, tmo);
        }
        return tcpip_recvfrom_flags(ctx, fd, buf, cap, NULL, flags, tmo);
    }
    n = fsa_host_tcp_recv_flags(ctx->st, now_ms, e->slot, (uint8_t *)buf, (uint32_t)cap, &eof, tmo, peek);
    if (n > 0) return n;
    if (eof) return 0;
    return set_err(ctx, (tmo > 0U && !nonblk) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
}

int tcpip_recv(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
               int64_t now_ms, uint32_t timeout_ms) {
    return tcpip_recv_flags(ctx, fd, buf, cap, 0, now_ms, timeout_ms);
}

int tcpip_sendto_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                       const tcpip_sockaddr_t *dst, int flags, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    uint8_t src_ip[4];
    uint8_t dummy[4];
    const tcpip_sockaddr_t *target;
    uint8_t want_ttl;
    int rc;
    (void)flags;
    if (!e || (!buf && len > 0U) || len > 65535U) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->type == TCPIP_SOCK_RAW) {
        if (e->family != TCPIP_AF_INET || !dst || len > 1500U) return set_err(ctx, TCPIP_EINVAL);
        want_ttl = is_mcast_ip4(dst->ip) ? (uint8_t)e->ip_mcast_ttl : (uint8_t)e->ip_ttl;
        if (want_ttl != 64U) (void)fsa_host_set_ip_ttl(ctx->st, want_ttl);
        rc = fsa_host_raw_sendto4(ctx->st, now_ms, e->slot, dst->ip, (const uint8_t *)buf, (uint16_t)len);
        if (want_ttl != 64U) (void)fsa_host_set_ip_ttl(ctx->st, 64U);
        return rc;
    }
    if (e->type != TCPIP_SOCK_DGRAM) return set_err(ctx, TCPIP_EINVAL);
    target = dst ? dst : (e->has_peer ? &e->peer : NULL);
    if (!target) return set_err(ctx, TCPIP_ENOTCONN);
    if (is_bcast_ip4(ctx->st, target->ip) && !e->broadcast) {
        return set_err(ctx, TCPIP_EACCES);
    }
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
    want_ttl = is_mcast_ip4(target->ip) ? (uint8_t)e->ip_mcast_ttl : (uint8_t)e->ip_ttl;
    if (want_ttl != 64U) (void)fsa_host_set_ip_ttl(ctx->st, want_ttl);
    if (e->connected && !dst) {
        rc = fsa_host_udp_send(ctx->st, now_ms, e->slot, src_ip, (const uint8_t *)buf, (uint16_t)len);
    } else {
        rc = fsa_host_udp_sendto(ctx->st, now_ms, e->slot, src_ip, target->ip, target->port,
                                 (const uint8_t *)buf, (uint16_t)len);
    }
    if (want_ttl != 64U) (void)fsa_host_set_ip_ttl(ctx->st, 64U);
    return rc == FSA_OK ? (int)len : set_err(ctx, TCPIP_EINVAL);
}

int tcpip_sendto(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                 const tcpip_sockaddr_t *dst, int64_t now_ms) {
    return tcpip_sendto_flags(ctx, fd, buf, len, dst, 0, now_ms);
}

int tcpip_recvfrom_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                         tcpip_sockaddr_t *src_out, int flags, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_udp_dgram_t dg;
    uint32_t tmo;
    int n;
    int peek = (flags & TCPIP_MSG_PEEK) ? 1 : 0;
    int nonblk;
    if (!e || !buf || cap == 0U) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (e->shut_rd) return 0;
    nonblk = e->nonblock || ((flags & TCPIP_MSG_DONTWAIT) != 0);
    tmo = nonblk ? 0U : eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_RAW) {
        uint8_t src_ip[16];
        uint8_t src_len = 0U;
        uint8_t proto = 0U;
        uint16_t c16 = (cap > 65535U) ? 65535U : (uint16_t)cap;
        if (e->family != TCPIP_AF_INET) return set_err(ctx, TCPIP_EINVAL);
        n = fsa_host_raw_recv_flags(ctx->st, e->slot, src_ip, &src_len, &proto, (uint8_t *)buf, c16, tmo, peek);
        if (n < 0) return set_err(ctx, (tmo > 0U && !nonblk) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
        if (src_out) {
            if (src_len >= 4U) memcpy(src_out->ip, src_ip, 4U);
            else memset(src_out->ip, 0, 4U);
            src_out->port = (uint16_t)proto;
        }
        return n;
    }
    if (e->type != TCPIP_SOCK_DGRAM) return set_err(ctx, TCPIP_EINVAL);
    n = fsa_host_udp_recv_flags(ctx->st, e->slot, &dg, tmo, peek);
    if (n < 0) return set_err(ctx, (tmo > 0U && !nonblk) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
    size_t copy_n = (size_t)n < cap ? (size_t)n : cap;
    if (copy_n > 0U) memcpy(buf, dg.data, copy_n);
    if (src_out) {
        memcpy(src_out->ip, dg.src_ip, 4U);
        src_out->port = dg.src_port;
    }
    return (int)copy_n;
}

int tcpip_recvfrom(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                   tcpip_sockaddr_t *src_out, uint32_t timeout_ms) {
    return tcpip_recvfrom_flags(ctx, fd, buf, cap, src_out, 0, timeout_ms);
}

static int tcpip_sendto6_inner(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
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

int tcpip_sendto6_flags(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                        const tcpip_sockaddr6_t *dst, int flags, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    const tcpip_sockaddr6_t *target;
    uint8_t want4 = 64U, want6 = 64U;
    int is_v4m = 0;
    int rc;
    (void)flags;
    if (!e || e->family != TCPIP_AF_INET6) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    target = dst ? dst : (e->has_peer ? &e->peer6 : NULL);
    if (target && is_v4mapped_ip6(target->ip)) {
        is_v4m = 1;
        if (e->type == TCPIP_SOCK_DGRAM && is_bcast_ip4(ctx->st, target->ip + 12) && !e->broadcast) {
            return set_err(ctx, TCPIP_EACCES);
        }
        want4 = is_mcast_ip4(target->ip + 12) ? (uint8_t)e->ip_mcast_ttl : (uint8_t)e->ip_ttl;
        if (want4 != 64U) (void)fsa_host_set_ip_ttl(ctx->st, want4);
    } else if (target) {
        want6 = is_mcast_ip6(target->ip) ? (uint8_t)e->ip6_mcast_hops : (uint8_t)e->ip6_unicast_hops;
        if (want6 != 64U) (void)fsa_host_set_ipv6_hlim(ctx->st, want6);
    }
    rc = tcpip_sendto6_inner(ctx, fd, buf, len, dst, now_ms);
    if (is_v4m && want4 != 64U) (void)fsa_host_set_ip_ttl(ctx->st, 64U);
    else if (!is_v4m && want6 != 64U) (void)fsa_host_set_ipv6_hlim(ctx->st, 64U);
    return rc;
}

int tcpip_sendto6(tcpip_sock_ctx_t *ctx, int fd, const void *buf, size_t len,
                  const tcpip_sockaddr6_t *dst, int64_t now_ms) {
    return tcpip_sendto6_flags(ctx, fd, buf, len, dst, 0, now_ms);
}

int tcpip_recvfrom6_flags(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                          tcpip_sockaddr6_t *src_out, int flags, uint32_t timeout_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    fsa_host_udp_dgram_t dg;
    uint32_t tmo;
    int n;
    int peek = (flags & TCPIP_MSG_PEEK) ? 1 : 0;
    int nonblk;
    if (!e || e->family != TCPIP_AF_INET6 || !buf || cap == 0U) {
        return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    }
    if (e->shut_rd) return 0;
    nonblk = e->nonblock || ((flags & TCPIP_MSG_DONTWAIT) != 0);
    tmo = nonblk ? 0U : eff_timeout_ms(e, timeout_ms);
    if (e->type == TCPIP_SOCK_RAW) {
        uint8_t src_ip[16];
        uint8_t src_len = 0U;
        uint8_t proto = 0U;
        uint16_t c16 = (cap > 65535U) ? 65535U : (uint16_t)cap;
        n = fsa_host_raw_recv_flags(ctx->st, e->slot, src_ip, &src_len, &proto, (uint8_t *)buf, c16, tmo, peek);
        if (n < 0) return set_err(ctx, (tmo > 0U && !nonblk) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
        if (src_out) {
            if (src_len == 4U) encode_v4mapped_ip6(src_ip, src_out->ip);
            else if (src_len >= 16U) memcpy(src_out->ip, src_ip, 16U);
            else memset(src_out->ip, 0, 16U);
            src_out->port = (uint16_t)proto;
        }
        return n;
    }
    if (e->type != TCPIP_SOCK_DGRAM) return set_err(ctx, TCPIP_EINVAL);
    n = fsa_host_udp_recv_flags(ctx->st, e->slot, &dg, tmo, peek);
    if (n < 0) return set_err(ctx, (tmo > 0U && !nonblk) ? TCPIP_ETIMEDOUT : TCPIP_EAGAIN);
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

int tcpip_recvfrom6(tcpip_sock_ctx_t *ctx, int fd, void *buf, size_t cap,
                    tcpip_sockaddr6_t *src_out, uint32_t timeout_ms) {
    return tcpip_recvfrom6_flags(ctx, fd, buf, cap, src_out, 0, timeout_ms);
}

int tcpip_close(tcpip_sock_ctx_t *ctx, int fd, int64_t now_ms) {
    tcpip_sock_entry_t *e = get_entry(ctx, fd);
    int rc, m;
    if (!e) return -1;
    for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
        if (e->mcast4_slots[m] >= 0) {
            (void)fsa_host_mcast_leave(ctx->st, now_ms, e->mcast4_slots[m]);
            e->mcast4_slots[m] = -1;
        }
        if (e->mcast6_slots[m] >= 0) {
            (void)fsa_host_mcast6_leave(ctx->st, now_ms, e->mcast6_slots[m]);
            e->mcast6_slots[m] = -1;
        }
    }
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
    if (!e || !optval) return set_err(ctx, e ? TCPIP_EINVAL : TCPIP_EBADF);
    if (level == TCPIP_IPPROTO_IP && (optname == TCPIP_IP_ADD_MEMBERSHIP || optname == TCPIP_IP_DROP_MEMBERSHIP)) {
        tcpip_ip_mreq_t mreq;
        int m;
        if (optlen < sizeof(tcpip_ip_mreq_t)) return set_err(ctx, TCPIP_EINVAL);
        memcpy(&mreq, optval, sizeof(mreq));
        if (!is_mcast_ip4(mreq.multiaddr)) return set_err(ctx, TCPIP_EINVAL);
        if (optname == TCPIP_IP_ADD_MEMBERSHIP) {
            int free_idx = -1, s;
            for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
                if (e->mcast4_slots[m] >= 0) {
                    if (memcmp(e->mcast4_groups[m], mreq.multiaddr, 4U) == 0) return 0;
                } else if (free_idx < 0) {
                    free_idx = m;
                }
            }
            if (free_idx < 0) return set_err(ctx, TCPIP_EINVAL);
            s = fsa_host_mcast_join(ctx->st, now_ms, mreq.multiaddr);
            if (s < 0) return set_err(ctx, TCPIP_EINVAL);
            e->mcast4_slots[free_idx] = s;
            memcpy(e->mcast4_groups[free_idx], mreq.multiaddr, 4U);
            return 0;
        }
        for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
            if (e->mcast4_slots[m] >= 0 && memcmp(e->mcast4_groups[m], mreq.multiaddr, 4U) == 0) {
                (void)fsa_host_mcast_leave(ctx->st, now_ms, e->mcast4_slots[m]);
                e->mcast4_slots[m] = -1;
                memset(e->mcast4_groups[m], 0, 4U);
                return 0;
            }
        }
        return set_err(ctx, TCPIP_EINVAL);
    }
    if (level == TCPIP_IPPROTO_IPV6 && (optname == TCPIP_IPV6_JOIN_GROUP || optname == TCPIP_IPV6_LEAVE_GROUP)) {
        tcpip_ipv6_mreq_t mreq6;
        int m;
        if (e->family != TCPIP_AF_INET6 || optlen < sizeof(tcpip_ipv6_mreq_t)) return set_err(ctx, TCPIP_EINVAL);
        memcpy(&mreq6, optval, sizeof(mreq6));
        if (!is_mcast_ip6(mreq6.multiaddr)) return set_err(ctx, TCPIP_EINVAL);
        if (optname == TCPIP_IPV6_JOIN_GROUP) {
            int free_idx = -1, s;
            for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
                if (e->mcast6_slots[m] >= 0) {
                    if (memcmp(e->mcast6_groups[m], mreq6.multiaddr, 16U) == 0) return 0;
                } else if (free_idx < 0) {
                    free_idx = m;
                }
            }
            if (free_idx < 0) return set_err(ctx, TCPIP_EINVAL);
            s = fsa_host_mcast6_join(ctx->st, now_ms, mreq6.multiaddr);
            if (s < 0) return set_err(ctx, TCPIP_EINVAL);
            e->mcast6_slots[free_idx] = s;
            memcpy(e->mcast6_groups[free_idx], mreq6.multiaddr, 16U);
            return 0;
        }
        for (m = 0; m < TCPIP_SOCK_MAX_MCAST; m++) {
            if (e->mcast6_slots[m] >= 0 && memcmp(e->mcast6_groups[m], mreq6.multiaddr, 16U) == 0) {
                (void)fsa_host_mcast6_leave(ctx->st, now_ms, e->mcast6_slots[m]);
                e->mcast6_slots[m] = -1;
                memset(e->mcast6_groups[m], 0, 16U);
                return 0;
            }
        }
        return set_err(ctx, TCPIP_EINVAL);
    }
    if (optlen < sizeof(int)) return set_err(ctx, TCPIP_EINVAL);
    memcpy(&val, optval, sizeof(int));
    if (level == TCPIP_SOL_SOCKET && optname == TCPIP_SO_REUSEADDR) {
        e->reuseaddr = val ? 1 : 0;
        return 0;
    }
    if (level == TCPIP_SOL_SOCKET && optname == TCPIP_SO_BROADCAST) {
        e->broadcast = val ? 1 : 0;
        return 0;
    }
    if (level == TCPIP_IPPROTO_IP && (optname == TCPIP_IP_TTL || optname == TCPIP_IP_MULTICAST_TTL)) {
        int ttl = (val == -1) ? (optname == TCPIP_IP_MULTICAST_TTL ? 1 : 64) : val;
        if (ttl < 1 || ttl > 255) return set_err(ctx, TCPIP_EINVAL);
        if (optname == TCPIP_IP_TTL) e->ip_ttl = ttl;
        else e->ip_mcast_ttl = ttl;
        return 0;
    }
    if (level == TCPIP_IPPROTO_IPV6 &&
        (optname == TCPIP_IPV6_UNICAST_HOPS || optname == TCPIP_IPV6_MULTICAST_HOPS)) {
        int hops;
        if (e->family != TCPIP_AF_INET6) return set_err(ctx, TCPIP_EINVAL);
        hops = (val == -1) ? (optname == TCPIP_IPV6_MULTICAST_HOPS ? 1 : 64) : val;
        if (hops < 1 || hops > 255) return set_err(ctx, TCPIP_EINVAL);
        if (optname == TCPIP_IPV6_UNICAST_HOPS) e->ip6_unicast_hops = hops;
        else e->ip6_mcast_hops = hops;
        return 0;
    }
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
        else if (optname == TCPIP_SO_REUSEADDR) out = e->reuseaddr;
        else if (optname == TCPIP_SO_BROADCAST) out = e->broadcast;
        else return -1;
    } else if (level == TCPIP_IPPROTO_IP) {
        if (optname == TCPIP_IP_TTL) out = e->ip_ttl;
        else if (optname == TCPIP_IP_MULTICAST_TTL) out = e->ip_mcast_ttl;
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
    } else if (level == TCPIP_IPPROTO_IPV6 && e->family == TCPIP_AF_INET6) {
        if (optname == TCPIP_IPV6_V6ONLY) out = e->v6only;
        else if (optname == TCPIP_IPV6_UNICAST_HOPS) out = e->ip6_unicast_hops;
        else if (optname == TCPIP_IPV6_MULTICAST_HOPS) out = e->ip6_mcast_hops;
        else return -1;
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

void tcpip_sock_set_mdns(tcpip_sock_ctx_t *ctx, void *mdns_ctx) {
    if (ctx) ctx->mdns_ctx = mdns_ctx;
}

int tcpip_resolve_rr(tcpip_sock_ctx_t *ctx, int64_t now_ms, const uint8_t *server_ip, uint8_t server_ip_len,
                     const char *hostname, uint16_t qtype, uint16_t txid, fsa_host_dns_rr_t *out) {
    int slot;
    if (!ctx || !ctx->st || !server_ip || !hostname || !out) return -1;
    slot = fsa_host_dns_query_rr(ctx->st, now_ms, hostname, qtype, server_ip, server_ip_len, txid);
    if (slot < 0) return -1;
    if (fsa_host_dns_poll_rr(ctx->st, slot, out) == 1) return 0;
    return 1;
}

static int parse_ipv4_text(const char *src, uint8_t out[4]) {
    int part = 0;
    const char *p = src;
    if (!src || !*src) return 0;
    for (part = 0; part < 4; part++) {
        uint32_t val = 0U;
        int digits = 0;
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') return 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (uint32_t)(*p - '0');
            if (val > 255U) return 0;
            digits++;
            p++;
        }
        if (digits == 0) return 0;
        out[part] = (uint8_t)val;
        if (part < 3) {
            if (*p != '.') return 0;
            p++;
        }
    }
    return *p == '\0' ? 1 : 0;
}

static int parse_ipv6_text(const char *src, uint8_t out[16]) {
    uint16_t words[8];
    int nwords = 0, colon_pos = -1, saw_xdigit = 0, digits = 0;
    uint32_t cur = 0U;
    const char *p = src, *tok = src;
    int i, tail;
    if (!src || *src == '\0') return 0;
    memset(words, 0, sizeof(words));
    if (*p == ':') {
        if (*++p != ':') return 0;
        colon_pos = 0;
        p++;
        tok = p;
    }
    while (*p != '\0') {
        char ch = *p;
        int d = -1;
        if (ch >= '0' && ch <= '9') d = ch - '0';
        else if (ch >= 'a' && ch <= 'f') d = 10 + (ch - 'a');
        else if (ch >= 'A' && ch <= 'F') d = 10 + (ch - 'A');
        if (d >= 0) {
            cur = (cur << 4) | (uint32_t)d;
            if (++digits > 4) return 0;
            saw_xdigit = 1;
            p++;
            continue;
        }
        if (ch == ':') {
            tok = p + 1;
            if (!saw_xdigit) {
                if (colon_pos >= 0) return 0;
                colon_pos = nwords;
                p++;
                continue;
            }
            if (p[1] == '\0' || nwords >= 8) return 0;
            words[nwords++] = (uint16_t)cur;
            saw_xdigit = 0;
            digits = 0;
            cur = 0U;
            p++;
            continue;
        }
        if (ch == '.') {
            uint8_t v4[4];
            if (nwords + 2 > 8) return 0;
            if (!parse_ipv4_text(tok, v4)) return 0;
            words[nwords++] = (uint16_t)(((uint16_t)v4[0] << 8) | v4[1]);
            words[nwords++] = (uint16_t)(((uint16_t)v4[2] << 8) | v4[3]);
            saw_xdigit = 0;
            p += strlen(tok);
            break;
        }
        return 0;
    }
    if (saw_xdigit) {
        if (nwords >= 8) return 0;
        words[nwords++] = (uint16_t)cur;
    }
    if (colon_pos >= 0) {
        int n_after = nwords - colon_pos;
        if (nwords == 8) return 0;
        for (i = 1; i <= n_after; i++) {
            words[8 - i] = words[nwords - i];
        }
        tail = 8 - n_after;
        for (i = colon_pos; i < tail; i++) words[i] = 0U;
        nwords = 8;
    }
    if (nwords != 8) return 0;
    for (i = 0; i < 8; i++) {
        out[i * 2] = (uint8_t)((words[i] >> 8) & 0xFFU);
        out[i * 2 + 1] = (uint8_t)(words[i] & 0xFFU);
    }
    return 1;
}

int tcpip_inet_pton(int af, const char *src, void *dst) {
    if (!src || !dst) return 0;
    if (af == TCPIP_AF_INET) return parse_ipv4_text(src, (uint8_t *)dst);
    if (af == TCPIP_AF_INET6) return parse_ipv6_text(src, (uint8_t *)dst);
    return -1;
}

const char *tcpip_inet_ntop(int af, const void *src, char *dst, size_t size) {
    if (!src || !dst || size == 0U) return NULL;
    if (af == TCPIP_AF_INET) {
        const uint8_t *b = (const uint8_t *)src;
        int n = snprintf(dst, size, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        return (n > 0 && (size_t)n < size) ? dst : NULL;
    }
    if (af == TCPIP_AF_INET6) {
        const uint8_t *b = (const uint8_t *)src;
        uint16_t w[8];
        char tmp[64];
        size_t off = 0U;
        int best_base = -1, best_len = 0, cur_base = -1, cur_len = 0, i;
        for (i = 0; i < 8; i++) {
            w[i] = (uint16_t)(((uint16_t)b[i * 2] << 8) | b[i * 2 + 1]);
            if (w[i] == 0U) {
                if (cur_base < 0) {
                    cur_base = i;
                    cur_len = 1;
                } else {
                    cur_len++;
                }
                if (cur_len > best_len) {
                    best_base = cur_base;
                    best_len = cur_len;
                }
            } else {
                cur_base = -1;
                cur_len = 0;
            }
        }
        if (best_len < 2) best_base = -1;
        for (i = 0; i < 8; i++) {
            if (best_base >= 0 && i == best_base) {
                if (off + 2U >= sizeof(tmp)) return NULL;
                tmp[off++] = ':';
                tmp[off++] = ':';
                i += best_len - 1;
                continue;
            }
            if (i > 0 && !(best_base >= 0 && i == best_base + best_len)) {
                if (off + 1U >= sizeof(tmp)) return NULL;
                tmp[off++] = ':';
            }
            {
                int n = snprintf(tmp + off, sizeof(tmp) - off, "%x", (unsigned)w[i]);
                if (n <= 0 || off + (size_t)n >= sizeof(tmp)) return NULL;
                off += (size_t)n;
            }
        }
        tmp[off] = '\0';
        if (off + 1U > size) return NULL;
        memcpy(dst, tmp, off + 1U);
        return dst;
    }
    return NULL;
}

static int ai_streq_ci(const char *a, const char *b) {
    size_t i = 0U;
    if (!a || !b) return 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static int ai_ends_with_local(const char *s) {
    size_t len = s ? strlen(s) : 0U;
    if (len > 0U && s[len - 1U] == '.') len--;
    if (len < 6U) return 0;
    return tolower((unsigned char)s[len - 6U]) == '.' &&
           tolower((unsigned char)s[len - 5U]) == 'l' &&
           tolower((unsigned char)s[len - 4U]) == 'o' &&
           tolower((unsigned char)s[len - 3U]) == 'c' &&
           tolower((unsigned char)s[len - 2U]) == 'a' &&
           tolower((unsigned char)s[len - 1U]) == 'l';
}

static int ai_parse_service(const char *service, uint16_t *port_out) {
    unsigned long v = 0UL;
    const char *p;
    if (!service || *service == '\0') {
        *port_out = 0U;
        return 0;
    }
    if (ai_streq_ci(service, "http")) { *port_out = 80U; return 0; }
    if (ai_streq_ci(service, "https")) { *port_out = 443U; return 0; }
    if (ai_streq_ci(service, "domain") || ai_streq_ci(service, "dns")) { *port_out = 53U; return 0; }
    if (ai_streq_ci(service, "mdns")) { *port_out = 5353U; return 0; }
    if (ai_streq_ci(service, "ntp")) { *port_out = 123U; return 0; }
    for (p = service; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10UL + (unsigned long)(*p - '0');
        if (v > 65535UL) return -1;
    }
    *port_out = (uint16_t)v;
    return 0;
}

static tcpip_addrinfo_t *ai_alloc_node(int family, int socktype, int proto,
                                       const void *ip_bytes, uint16_t port, const char *canon) {
    tcpip_addrinfo_t *n = (tcpip_addrinfo_t *)calloc(1, sizeof(tcpip_addrinfo_t));
    if (!n) return NULL;
    n->ai_family = family;
    n->ai_socktype = socktype ? socktype : TCPIP_SOCK_STREAM;
    n->ai_protocol = proto;
    if (family == TCPIP_AF_INET) {
        n->ai_addrlen = sizeof(tcpip_sockaddr_t);
        if (ip_bytes) memcpy(n->addr4.ip, ip_bytes, 4U);
        n->addr4.port = port;
    } else {
        n->ai_addrlen = sizeof(tcpip_sockaddr6_t);
        if (ip_bytes) memcpy(n->addr6.ip, ip_bytes, 16U);
        n->addr6.port = port;
    }
    if (canon) {
        size_t clen = strlen(canon);
        if (clen >= sizeof(n->ai_canonname)) clen = sizeof(n->ai_canonname) - 1U;
        if (clen > 0U) memcpy(n->ai_canonname, canon, clen);
        n->ai_canonname[clen] = '\0';
    }
    return n;
}

static void ai_append(tcpip_addrinfo_t **head, tcpip_addrinfo_t **tail, tcpip_addrinfo_t *node) {
    if (!*head) {
        *head = node;
        *tail = node;
    } else {
        (*tail)->ai_next = node;
        *tail = node;
    }
}

int tcpip_getaddrinfo(tcpip_sock_ctx_t *ctx, const char *node, const char *service,
                      const tcpip_addrinfo_t *hints, tcpip_addrinfo_t **res) {
    int fam = hints ? hints->ai_family : 0;
    int flags = hints ? hints->ai_flags : 0;
    int stype = hints ? hints->ai_socktype : 0;
    int proto = hints ? hints->ai_protocol : 0;
    uint16_t port = 0U;
    tcpip_addrinfo_t *head = NULL, *tail = NULL;
    uint8_t ip4[4], ip6[16];
    if (!res) return TCPIP_EAI_NONAME;
    *res = NULL;
    if (!node && !service) return TCPIP_EAI_NONAME;
    if (fam != 0 && fam != TCPIP_AF_INET && fam != TCPIP_AF_INET6) return TCPIP_EAI_FAMILY;
    if (ai_parse_service(service, &port) != 0) return TCPIP_EAI_NONAME;

    if (!node) {
        static const uint8_t z4[4] = {0};
        static const uint8_t lo4[4] = {127U, 0U, 0U, 1U};
        static const uint8_t z6[16] = {0};
        static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1U};
        if (fam == 0 || fam == TCPIP_AF_INET) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET, stype, proto,
                                                (flags & TCPIP_AI_PASSIVE) ? z4 : lo4, port, NULL);
            if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
            ai_append(&head, &tail, n);
        }
        if (fam == 0 || fam == TCPIP_AF_INET6) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET6, stype, proto,
                                                (flags & TCPIP_AI_PASSIVE) ? z6 : lo6, port, NULL);
            if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
            ai_append(&head, &tail, n);
        }
        *res = head;
        return 0;
    }

    if (parse_ipv4_text(node, ip4)) {
        if (fam == 0 || fam == TCPIP_AF_INET) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET, stype, proto, ip4, port, node);
            if (!n) return TCPIP_EAI_MEMORY;
            *res = n;
            return 0;
        }
        return TCPIP_EAI_FAMILY;
    }
    if (parse_ipv6_text(node, ip6)) {
        if (fam == 0 || fam == TCPIP_AF_INET6) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET6, stype, proto, ip6, port, node);
            if (!n) return TCPIP_EAI_MEMORY;
            *res = n;
            return 0;
        }
        return TCPIP_EAI_FAMILY;
    }
    if (flags & TCPIP_AI_NUMERICHOST) return TCPIP_EAI_NONAME;

    if (ai_streq_ci(node, "localhost") || ai_streq_ci(node, "localhost.")) {
        static const uint8_t lo4[4] = {127U, 0U, 0U, 1U};
        static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1U};
        if (fam == 0 || fam == TCPIP_AF_INET) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET, stype, proto, lo4, port, "localhost");
            if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
            ai_append(&head, &tail, n);
        }
        if (fam == 0 || fam == TCPIP_AF_INET6) {
            tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET6, stype, proto, lo6, port, "localhost");
            if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
            ai_append(&head, &tail, n);
        }
        *res = head;
        return 0;
    }

    if (ai_ends_with_local(node) && ctx && ctx->mdns_ctx) {
        int h4 = 0, h6 = 0;
        if (tcpip_mdns_lookup_host((tcpip_mdns_ctx_t *)ctx->mdns_ctx, node,
                                   ip4, &h4, ip6, &h6, -1) == 0) {
            if (h4 && (fam == 0 || fam == TCPIP_AF_INET)) {
                tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET, stype, proto, ip4, port, node);
                if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
                ai_append(&head, &tail, n);
            }
            if (h6 && (fam == 0 || fam == TCPIP_AF_INET6)) {
                tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET6, stype, proto, ip6, port, node);
                if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
                ai_append(&head, &tail, n);
            }
            if (head) {
                *res = head;
                return 0;
            }
        }
    }

#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    if (ctx && ctx->st) {
        uint8_t ip4_if[4], m4[4], gw4[4], dns4[4];
        fsa_host_get_if_config(ctx->st, ip4_if, m4, gw4, dns4);
        if ((fam == 0 || fam == TCPIP_AF_INET) && !is_zero_ip(dns4)) {
            if (tcpip_resolve(ctx, 0, dns4, node, 0xA101U, ip4) == 0) {
                tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET, stype, proto, ip4, port, node);
                if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
                ai_append(&head, &tail, n);
            }
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        if (fam == 0 || fam == TCPIP_AF_INET6) {
            uint8_t ll6[16], gua6[16], gw6[16], dns6[16];
            fsa_host_get_if6_config(ctx->st, ll6, gua6, gw6, dns6, NULL, NULL);
            if (!is_zero_ip16(dns6) && tcpip_resolve6(ctx, 0, dns6, node, 0xA102U, ip6) == 0) {
                tcpip_addrinfo_t *n = ai_alloc_node(TCPIP_AF_INET6, stype, proto, ip6, port, node);
                if (!n) { tcpip_freeaddrinfo(head); return TCPIP_EAI_MEMORY; }
                ai_append(&head, &tail, n);
            }
        }
#endif
        if (head) {
            *res = head;
            return 0;
        }
    }
#endif
    return TCPIP_EAI_NONAME;
}

void tcpip_freeaddrinfo(tcpip_addrinfo_t *res) {
    while (res) {
        tcpip_addrinfo_t *next = res->ai_next;
        free(res);
        res = next;
    }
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
