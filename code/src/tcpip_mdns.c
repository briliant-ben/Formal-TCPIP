#include "tcpip_mdns.h"

#include <ctype.h>
#include <string.h>

static const uint8_t MDNS_MCAST_V4[4] = {224U, 0U, 0U, 251U};
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
static const uint8_t MDNS_MCAST_V6[16] = {
    0xFFU, 0x02U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xFBU
};
#endif

static int mdns_is_zero4(const uint8_t ip[4]) {
    return (ip[0] | ip[1] | ip[2] | ip[3]) == 0U;
}

#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
static int mdns_is_zero16(const uint8_t ip[16]) {
    uint8_t acc = 0U;
    int i;
    for (i = 0; i < 16; i++) acc |= ip[i];
    return acc == 0U;
}
#endif

static int mdns_streq_ci(const char *a, const char *b) {
    size_t i = 0U;
    if (!a || !b) return 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static void mdns_copy_str(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= cap) n = cap - 1U;
    if (n > 0U) memcpy(dst, src, n);
    dst[n] = '\0';
}

static void mdns_norm_name(const char *in, char *out, size_t cap) {
    size_t len;
    int has_dot;
    if (!in || !out || cap == 0U) return;
    mdns_copy_str(out, cap, in);
    len = strlen(out);
    while (len > 0U && out[len - 1U] == '.') {
        out[--len] = '\0';
    }
    has_dot = (strchr(out, '.') != NULL);
    if (!has_dot && len > 0U && len + 6U < cap) {
        memcpy(out + len, ".local", 7U);
    }
}

static void mdns_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void mdns_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint16_t mdns_get16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t mdns_get32(const uint8_t *p) {
    return (((uint32_t)p[0]) << 24) | (((uint32_t)p[1]) << 16) |
           (((uint32_t)p[2]) << 8) | (uint32_t)p[3];
}

static int mdns_append_name(uint8_t *buf, size_t cap, size_t *off, const char *name) {
    uint16_t qlen;
    if (!buf || !off || !name || *off >= cap) return -1;
    qlen = fsa_host_dns_encode_qname(name, buf + *off, (uint16_t)(cap - *off));
    if (qlen == 0U) return -1;
    *off += (size_t)qlen;
    return 0;
}

static int mdns_append_rr_hdr(uint8_t *buf, size_t cap, size_t *off, const char *owner,
                              uint16_t rtype, uint16_t rclass, uint32_t ttl_s,
                              const uint8_t *rdata, uint16_t rdlen) {
    if (mdns_append_name(buf, cap, off, owner) != 0) return -1;
    if (*off + 10U + (size_t)rdlen > cap) return -1;
    mdns_put16(buf + *off, rtype);
    mdns_put16(buf + *off + 2U, rclass);
    mdns_put32(buf + *off + 4U, ttl_s);
    mdns_put16(buf + *off + 8U, rdlen);
    *off += 10U;
    if (rdlen > 0U && rdata) {
        memcpy(buf + *off, rdata, rdlen);
        *off += (size_t)rdlen;
    }
    return 0;
}

static int mdns_append_rr_ptr(uint8_t *buf, size_t cap, size_t *off, const char *owner,
                              uint16_t rtype, uint16_t rclass, uint32_t ttl_s, const char *target) {
    uint8_t rdata[256];
    uint16_t rlen = fsa_host_dns_encode_qname(target, rdata, sizeof(rdata));
    if (rlen == 0U) return -1;
    return mdns_append_rr_hdr(buf, cap, off, owner, rtype, rclass, ttl_s, rdata, rlen);
}

static int mdns_append_rr_srv(uint8_t *buf, size_t cap, size_t *off, const char *owner,
                              uint16_t rclass, uint32_t ttl_s,
                              uint16_t prio, uint16_t weight, uint16_t port, const char *target) {
    uint8_t rdata[264];
    uint16_t tlen;
    mdns_put16(rdata, prio);
    mdns_put16(rdata + 2U, weight);
    mdns_put16(rdata + 4U, port);
    tlen = fsa_host_dns_encode_qname(target, rdata + 6U, (uint16_t)(sizeof(rdata) - 6U));
    if (tlen == 0U) return -1;
    return mdns_append_rr_hdr(buf, cap, off, owner, TCPIP_MDNS_RR_SRV, rclass, ttl_s,
                              rdata, (uint16_t)(6U + tlen));
}

static void mdns_send_pkt(tcpip_mdns_ctx_t *ctx, int is_ipv6, const uint8_t *dst_ip,
                          uint16_t dst_port, const uint8_t *pkt, uint16_t len, int64_t now_ms) {
    if (!ctx || !ctx->st || ctx->udp_slot < 0 || !pkt || len == 0U) return;
    if (!is_ipv6) {
        uint8_t local4[4], dummy[4];
        const uint8_t *dst4 = dst_ip ? dst_ip : MDNS_MCAST_V4;
        fsa_host_get_if_config(ctx->st, local4, dummy, dummy, dummy);
        if (!mdns_is_zero4(local4)) {
            (void)fsa_host_set_ip_ttl(ctx->st, 255U);
            (void)fsa_host_udp_sendto(ctx->st, now_ms, ctx->udp_slot, local4, dst4,
                                      dst_port ? dst_port : (uint16_t)TCPIP_MDNS_PORT, pkt, len);
            (void)fsa_host_set_ip_ttl(ctx->st, 64U);
        }
        return;
    }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    {
        uint8_t ll6[16], gua6[16], gw6[16], dns6[16];
        const uint8_t *dst6 = dst_ip ? dst_ip : MDNS_MCAST_V6;
        const uint8_t *src6 = ll6;
        fsa_host_get_if6_config(ctx->st, ll6, gua6, gw6, dns6, NULL, NULL);
        if (mdns_is_zero16(ll6)) src6 = gua6;
        if (!mdns_is_zero16(src6)) {
            (void)fsa_host_set_ipv6_hlim(ctx->st, 255U);
            (void)fsa_host_udp6_sendto(ctx->st, now_ms, ctx->udp_slot, src6, dst6,
                                       dst_port ? dst_port : (uint16_t)TCPIP_MDNS_PORT, pkt, len);
            (void)fsa_host_set_ipv6_hlim(ctx->st, 64U);
        }
    }
#else
    (void)dst_ip;
    (void)dst_port;
    (void)now_ms;
#endif
}

static void mdns_prune_expired(tcpip_mdns_ctx_t *ctx, int64_t now_ms) {
    size_t i;
    if (!ctx || now_ms < 0) return;
    for (i = 0U; i < TCPIP_MDNS_MAX_CACHE; i++) {
        if (ctx->cache[i].valid && ctx->cache[i].expires_ms >= 0 && now_ms >= ctx->cache[i].expires_ms) {
            memset(&ctx->cache[i], 0, sizeof(ctx->cache[i]));
        }
    }
}

static tcpip_mdns_record_t *mdns_find_or_alloc_cache(tcpip_mdns_ctx_t *ctx, const char *name, int alloc) {
    size_t i;
    int free_idx = -1;
    for (i = 0U; i < TCPIP_MDNS_MAX_CACHE; i++) {
        if (ctx->cache[i].valid) {
            if (mdns_streq_ci(ctx->cache[i].name, name)) return &ctx->cache[i];
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (!alloc) return NULL;
    if (free_idx < 0) free_idx = 0;
    memset(&ctx->cache[free_idx], 0, sizeof(ctx->cache[free_idx]));
    ctx->cache[free_idx].valid = 1;
    mdns_copy_str(ctx->cache[free_idx].name, sizeof(ctx->cache[free_idx].name), name);
    return &ctx->cache[free_idx];
}

static void mdns_sync_host_addrs(tcpip_mdns_ctx_t *ctx, const char *host_name) {
    tcpip_mdns_record_t *hrec = mdns_find_or_alloc_cache(ctx, host_name, 0);
    size_t i;
    if (!hrec) return;
    for (i = 0U; i < TCPIP_MDNS_MAX_CACHE; i++) {
        if (ctx->cache[i].valid && ctx->cache[i].target[0] != '\0' &&
            mdns_streq_ci(ctx->cache[i].target, host_name)) {
            if (hrec->has_ip4) {
                memcpy(ctx->cache[i].ip4, hrec->ip4, 4U);
                ctx->cache[i].has_ip4 = 1U;
            }
            if (hrec->has_ip6) {
                memcpy(ctx->cache[i].ip6, hrec->ip6, 16U);
                ctx->cache[i].has_ip6 = 1U;
            }
        }
    }
}

static void mdns_build_service_fqdn(const tcpip_mdns_service_t *svc, char *out, size_t cap) {
    size_t n1, n2, pos = 0U;
    if (!out || cap == 0U) return;
    n1 = strlen(svc->instance);
    if (n1 >= cap) n1 = cap - 1U;
    if (n1 > 0U) {
        memcpy(out, svc->instance, n1);
        pos = n1;
    }
    if (pos + 1U < cap) {
        out[pos++] = '.';
    }
    n2 = strlen(svc->service_type);
    if (pos + n2 >= cap) n2 = (cap - 1U) - pos;
    if (n2 > 0U) {
        memcpy(out + pos, svc->service_type, n2);
        pos += n2;
    }
    out[pos] = '\0';
}

static void mdns_send_host_and_services(tcpip_mdns_ctx_t *ctx, uint32_t override_ttl, int use_override,
                                        int send_v4, int send_v6,
                                        const uint8_t *dst4, const uint8_t *dst6, uint16_t dst_port,
                                        int64_t now_ms) {
    uint8_t pkt[1400];
    size_t off = 12U;
    uint16_t ancount = 0U;
    uint8_t ip4[4], dummy[4];
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    uint8_t ll6[16], gua6[16], gw6[16], dns6[16];
    const uint8_t *ip6 = NULL;
#endif
    uint32_t host_ttl = use_override ? override_ttl : 120U;
    size_t i;

    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84U; /* QR=1, AA=1 */

    fsa_host_get_if_config(ctx->st, ip4, dummy, dummy, dummy);
    if (!mdns_is_zero4(ip4)) {
        if (mdns_append_rr_hdr(pkt, sizeof(pkt), &off, ctx->hostname, TCPIP_MDNS_RR_A,
                               (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), host_ttl, ip4, 4U) == 0) {
            ancount++;
        }
    }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    fsa_host_get_if6_config(ctx->st, ll6, gua6, gw6, dns6, NULL, NULL);
    ip6 = !mdns_is_zero16(gua6) ? gua6 : (!mdns_is_zero16(ll6) ? ll6 : NULL);
    if (ip6) {
        if (mdns_append_rr_hdr(pkt, sizeof(pkt), &off, ctx->hostname, TCPIP_MDNS_RR_AAAA,
                               (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), host_ttl, ip6, 16U) == 0) {
            ancount++;
        }
    }
#endif

    for (i = 0U; i < TCPIP_MDNS_MAX_SERVICES; i++) {
        const tcpip_mdns_service_t *svc = &ctx->services[i];
        char fqdn[192];
        uint32_t sttl;
        if (!svc->active) continue;
        sttl = use_override ? override_ttl : (svc->ttl_s ? svc->ttl_s : 4500U);
        mdns_build_service_fqdn(svc, fqdn, sizeof(fqdn));
        if (mdns_append_rr_ptr(pkt, sizeof(pkt), &off, "_services._dns-sd._udp.local",
                               TCPIP_MDNS_RR_PTR, 1U, sttl, svc->service_type) == 0) {
            ancount++;
        }
        if (mdns_append_rr_ptr(pkt, sizeof(pkt), &off, svc->service_type,
                               TCPIP_MDNS_RR_PTR, 1U, sttl, fqdn) == 0) {
            ancount++;
        }
        if (mdns_append_rr_srv(pkt, sizeof(pkt), &off, fqdn, (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH),
                               sttl, 0U, 0U, svc->port, ctx->hostname) == 0) {
            ancount++;
        }
        if (svc->txt_len > 0U) {
            if (mdns_append_rr_hdr(pkt, sizeof(pkt), &off, fqdn, TCPIP_MDNS_RR_TXT,
                                   (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                   svc->txt, svc->txt_len) == 0) {
                ancount++;
            }
        } else {
            static const uint8_t empty_txt[1] = {0U};
            if (mdns_append_rr_hdr(pkt, sizeof(pkt), &off, fqdn, TCPIP_MDNS_RR_TXT,
                                   (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                   empty_txt, 1U) == 0) {
                ancount++;
            }
        }
    }

    if (ancount == 0U) return;
    mdns_put16(pkt + 6U, ancount);
    if (send_v4) mdns_send_pkt(ctx, 0, dst4, dst_port, pkt, (uint16_t)off, now_ms);
    if (send_v6) mdns_send_pkt(ctx, 1, dst6, dst_port, pkt, (uint16_t)off, now_ms);
}

int tcpip_mdns_init(tcpip_mdns_ctx_t *ctx, fsa_host_stack_t *st, const char *hostname_local, int64_t now_ms) {
    if (!ctx || !st || !hostname_local || hostname_local[0] == '\0') return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->st = st;
    ctx->udp_slot = fsa_host_udp_open(st);
    ctx->mcast4_slot = -1;
    ctx->mcast6_slot = -1;
    if (ctx->udp_slot < 0) return -1;
    if (fsa_host_udp_bind(st, now_ms, ctx->udp_slot, NULL, (uint16_t)TCPIP_MDNS_PORT) != FSA_OK) {
        (void)fsa_host_udp_close(st, now_ms, ctx->udp_slot);
        ctx->udp_slot = -1;
        return -1;
    }
    mdns_norm_name(hostname_local, ctx->hostname, sizeof(ctx->hostname));
#if TCPIP_STACK_ENABLE_IGMPV2_HOST
    ctx->mcast4_slot = fsa_host_mcast_join(st, now_ms, MDNS_MCAST_V4);
#endif
#if TCPIP_STACK_ENABLE_MLDV2_HOST && TCPIP_STACK_ENABLE_IPV6_ICMPV6
    ctx->mcast6_slot = fsa_host_mcast6_join(st, now_ms, MDNS_MCAST_V6);
#endif
    ctx->initialized = 1;
    return 0;
}

void tcpip_mdns_deinit(tcpip_mdns_ctx_t *ctx, int64_t now_ms) {
    if (!ctx || !ctx->initialized) return;
#if TCPIP_STACK_ENABLE_IGMPV2_HOST
    if (ctx->mcast4_slot >= 0) (void)fsa_host_mcast_leave(ctx->st, now_ms, ctx->mcast4_slot);
#endif
#if TCPIP_STACK_ENABLE_MLDV2_HOST && TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (ctx->mcast6_slot >= 0) (void)fsa_host_mcast6_leave(ctx->st, now_ms, ctx->mcast6_slot);
#endif
    if (ctx->udp_slot >= 0) (void)fsa_host_udp_close(ctx->st, now_ms, ctx->udp_slot);
    memset(ctx, 0, sizeof(*ctx));
    ctx->udp_slot = -1;
    ctx->mcast4_slot = -1;
    ctx->mcast6_slot = -1;
}

int tcpip_mdns_register_service(tcpip_mdns_ctx_t *ctx, const char *instance, const char *service_type,
                                uint16_t port, const uint8_t *txt, uint16_t txt_len, uint32_t ttl_s) {
    size_t i;
    int free_idx = -1;
    char norm_stype[64];
    if (!ctx || !ctx->initialized || !instance || !service_type || port == 0U || txt_len > 256U) return -1;
    mdns_norm_name(service_type, norm_stype, sizeof(norm_stype));
    for (i = 0U; i < TCPIP_MDNS_MAX_SERVICES; i++) {
        if (ctx->services[i].active) {
            if (mdns_streq_ci(ctx->services[i].instance, instance) &&
                mdns_streq_ci(ctx->services[i].service_type, norm_stype)) {
                free_idx = (int)i;
                break;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) return -1;
    memset(&ctx->services[free_idx], 0, sizeof(ctx->services[free_idx]));
    ctx->services[free_idx].active = 1;
    mdns_copy_str(ctx->services[free_idx].instance, sizeof(ctx->services[free_idx].instance), instance);
    mdns_copy_str(ctx->services[free_idx].service_type, sizeof(ctx->services[free_idx].service_type), norm_stype);
    ctx->services[free_idx].port = port;
    if (txt && txt_len > 0U) {
        memcpy(ctx->services[free_idx].txt, txt, txt_len);
        ctx->services[free_idx].txt_len = txt_len;
    }
    ctx->services[free_idx].ttl_s = ttl_s ? ttl_s : 4500U;
    return 0;
}

int tcpip_mdns_announce(tcpip_mdns_ctx_t *ctx, int64_t now_ms) {
    if (!ctx || !ctx->initialized) return -1;
    mdns_send_host_and_services(ctx, 0U, 0, 1, 1, MDNS_MCAST_V4, NULL, (uint16_t)TCPIP_MDNS_PORT, now_ms);
    return 0;
}

int tcpip_mdns_goodbye(tcpip_mdns_ctx_t *ctx, int64_t now_ms) {
    if (!ctx || !ctx->initialized) return -1;
    mdns_send_host_and_services(ctx, 0U, 1, 1, 1, MDNS_MCAST_V4, NULL, (uint16_t)TCPIP_MDNS_PORT, now_ms);
    return 0;
}

int tcpip_mdns_query_host(tcpip_mdns_ctx_t *ctx, const char *hostname_local, uint16_t qtype,
                          int unicast_response_qu, int64_t now_ms) {
    uint8_t pkt[300];
    size_t off = 12U;
    char norm[256];
    uint16_t qclass;
    if (!ctx || !ctx->initialized || !hostname_local || hostname_local[0] == '\0') return -1;
    mdns_norm_name(hostname_local, norm, sizeof(norm));
    memset(pkt, 0, sizeof(pkt));
    pkt[5] = 1U; /* QDCOUNT=1 */
    if (mdns_append_name(pkt, sizeof(pkt), &off, norm) != 0) return -1;
    if (off + 4U > sizeof(pkt)) return -1;
    qclass = (uint16_t)(1U | (unicast_response_qu ? TCPIP_MDNS_FLAG_QU : 0U));
    mdns_put16(pkt + off, qtype);
    mdns_put16(pkt + off + 2U, qclass);
    off += 4U;
    mdns_send_pkt(ctx, 0, MDNS_MCAST_V4, (uint16_t)TCPIP_MDNS_PORT, pkt, (uint16_t)off, now_ms);
    mdns_send_pkt(ctx, 1, NULL, (uint16_t)TCPIP_MDNS_PORT, pkt, (uint16_t)off, now_ms);
    return 0;
}

int tcpip_mdns_browse(tcpip_mdns_ctx_t *ctx, const char *service_type_local,
                      int unicast_response_qu, int64_t now_ms) {
    return tcpip_mdns_query_host(ctx, service_type_local, TCPIP_MDNS_RR_PTR, unicast_response_qu, now_ms);
}

static void mdns_handle_query(tcpip_mdns_ctx_t *ctx, const fsa_host_udp_dgram_t *dg, int64_t now_ms) {
    const uint8_t *msg = dg->data;
    size_t len = dg->len;
    uint16_t qdcount = mdns_get16(msg + 4U);
    size_t off = 12U;
    uint8_t resp[1400];
    size_t roff = 12U;
    uint16_t ancount = 0U;
    uint16_t qi;
    int unicast_reply = (dg->src_port != (uint16_t)TCPIP_MDNS_PORT) ? 1 : 0;

    memset(resp, 0, sizeof(resp));
    resp[0] = msg[0];
    resp[1] = msg[1];
    resp[2] = 0x84U; /* QR=1, AA=1 */

    for (qi = 0U; qi < qdcount && off < len; qi++) {
        char qname[256];
        size_t next_off = 0U;
        uint16_t qtype, qclass;
        int match_host;
        size_t si;
        if (fsa_host_dns_decode_name(msg, len, off, qname, sizeof(qname), &next_off) != 0) break;
        if (next_off + 4U > len) break;
        qtype = mdns_get16(msg + next_off);
        qclass = mdns_get16(msg + next_off + 2U);
        off = next_off + 4U;
        if ((qclass & TCPIP_MDNS_FLAG_QU) != 0U) unicast_reply = 1;

        match_host = mdns_streq_ci(qname, ctx->hostname);
        if (match_host && (qtype == TCPIP_MDNS_RR_A || qtype == TCPIP_MDNS_RR_AAAA || qtype == 255U)) {
            if (qtype == TCPIP_MDNS_RR_A || qtype == 255U) {
                uint8_t ip4[4], dummy[4];
                fsa_host_get_if_config(ctx->st, ip4, dummy, dummy, dummy);
                if (!mdns_is_zero4(ip4)) {
                    if (mdns_append_rr_hdr(resp, sizeof(resp), &roff, ctx->hostname, TCPIP_MDNS_RR_A,
                                           (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), 120U, ip4, 4U) == 0) {
                        ancount++;
                    }
                }
            }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
            if (qtype == TCPIP_MDNS_RR_AAAA || qtype == 255U) {
                uint8_t ll6[16], gua6[16], gw6[16], dns6[16];
                const uint8_t *ip6;
                fsa_host_get_if6_config(ctx->st, ll6, gua6, gw6, dns6, NULL, NULL);
                ip6 = !mdns_is_zero16(gua6) ? gua6 : (!mdns_is_zero16(ll6) ? ll6 : NULL);
                if (ip6) {
                    if (mdns_append_rr_hdr(resp, sizeof(resp), &roff, ctx->hostname, TCPIP_MDNS_RR_AAAA,
                                           (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), 120U, ip6, 16U) == 0) {
                        ancount++;
                    }
                }
            }
#endif
        }

        for (si = 0U; si < TCPIP_MDNS_MAX_SERVICES; si++) {
            const tcpip_mdns_service_t *svc = &ctx->services[si];
            char fqdn[192];
            uint32_t sttl;
            if (!svc->active) continue;
            sttl = svc->ttl_s ? svc->ttl_s : 4500U;
            mdns_build_service_fqdn(svc, fqdn, sizeof(fqdn));
            if (mdns_streq_ci(qname, "_services._dns-sd._udp.local") &&
                (qtype == TCPIP_MDNS_RR_PTR || qtype == 255U)) {
                if (mdns_append_rr_ptr(resp, sizeof(resp), &roff, "_services._dns-sd._udp.local",
                                       TCPIP_MDNS_RR_PTR, 1U, sttl, svc->service_type) == 0) {
                    ancount++;
                }
            }
            if (mdns_streq_ci(qname, svc->service_type) &&
                (qtype == TCPIP_MDNS_RR_PTR || qtype == 255U)) {
                if (mdns_append_rr_ptr(resp, sizeof(resp), &roff, svc->service_type,
                                       TCPIP_MDNS_RR_PTR, 1U, sttl, fqdn) == 0) {
                    ancount++;
                }
                if (mdns_append_rr_srv(resp, sizeof(resp), &roff, fqdn,
                                       (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                       0U, 0U, svc->port, ctx->hostname) == 0) {
                    ancount++;
                }
                if (svc->txt_len > 0U &&
                    mdns_append_rr_hdr(resp, sizeof(resp), &roff, fqdn, TCPIP_MDNS_RR_TXT,
                                       (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                       svc->txt, svc->txt_len) == 0) {
                    ancount++;
                }
                {
                    uint8_t ip4[4], dummy[4];
                    fsa_host_get_if_config(ctx->st, ip4, dummy, dummy, dummy);
                    if (!mdns_is_zero4(ip4) &&
                        mdns_append_rr_hdr(resp, sizeof(resp), &roff, ctx->hostname, TCPIP_MDNS_RR_A,
                                           (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), 120U, ip4, 4U) == 0) {
                        ancount++;
                    }
                }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
                {
                    uint8_t ll6[16], gua6[16], gw6[16], dns6[16];
                    const uint8_t *ip6;
                    fsa_host_get_if6_config(ctx->st, ll6, gua6, gw6, dns6, NULL, NULL);
                    ip6 = !mdns_is_zero16(gua6) ? gua6 : (!mdns_is_zero16(ll6) ? ll6 : NULL);
                    if (ip6 &&
                        mdns_append_rr_hdr(resp, sizeof(resp), &roff, ctx->hostname, TCPIP_MDNS_RR_AAAA,
                                           (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), 120U, ip6, 16U) == 0) {
                        ancount++;
                    }
                }
#endif
            } else if (mdns_streq_ci(qname, fqdn)) {
                if ((qtype == TCPIP_MDNS_RR_SRV || qtype == 255U) &&
                    mdns_append_rr_srv(resp, sizeof(resp), &roff, fqdn,
                                       (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                       0U, 0U, svc->port, ctx->hostname) == 0) {
                    ancount++;
                }
                if ((qtype == TCPIP_MDNS_RR_TXT || qtype == 255U) && svc->txt_len > 0U &&
                    mdns_append_rr_hdr(resp, sizeof(resp), &roff, fqdn, TCPIP_MDNS_RR_TXT,
                                       (uint16_t)(1U | TCPIP_MDNS_CACHE_FLUSH), sttl,
                                       svc->txt, svc->txt_len) == 0) {
                    ancount++;
                }
            }
        }
    }

    if (ancount > 0U) {
        mdns_put16(resp + 6U, ancount);
        if (dg->ip_len == 16U) {
            mdns_send_pkt(ctx, 1, unicast_reply ? dg->src_ip6 : NULL,
                          unicast_reply ? dg->src_port : (uint16_t)TCPIP_MDNS_PORT,
                          resp, (uint16_t)roff, now_ms);
        } else {
            mdns_send_pkt(ctx, 0, unicast_reply ? dg->src_ip : MDNS_MCAST_V4,
                          unicast_reply ? dg->src_port : (uint16_t)TCPIP_MDNS_PORT,
                          resp, (uint16_t)roff, now_ms);
        }
    }
}

static void mdns_handle_response(tcpip_mdns_ctx_t *ctx, const fsa_host_udp_dgram_t *dg, int64_t now_ms) {
    const uint8_t *msg = dg->data;
    size_t len = dg->len;
    uint16_t qdcount = mdns_get16(msg + 4U);
    uint16_t ancount = mdns_get16(msg + 6U);
    uint16_t nscount = mdns_get16(msg + 8U);
    uint16_t arcount = mdns_get16(msg + 10U);
    uint32_t total_rr = (uint32_t)ancount + (uint32_t)nscount + (uint32_t)arcount;
    size_t off = 12U;
    uint16_t qi;
    uint32_t ri;

    for (qi = 0U; qi < qdcount && off < len; qi++) {
        char qname[256];
        size_t next_off = 0U;
        if (fsa_host_dns_decode_name(msg, len, off, qname, sizeof(qname), &next_off) != 0) return;
        if (next_off + 4U > len) return;
        off = next_off + 4U;
    }

    for (ri = 0U; ri < total_rr && off < len; ri++) {
        char rrname[256];
        size_t next_off = 0U;
        uint16_t rtype, rdlen;
        uint32_t ttl_s;
        size_t rdata_off;
        if (fsa_host_dns_decode_name(msg, len, off, rrname, sizeof(rrname), &next_off) != 0) break;
        if (next_off + 10U > len) break;
        rtype = mdns_get16(msg + next_off);
        ttl_s = mdns_get32(msg + next_off + 4U);
        rdlen = mdns_get16(msg + next_off + 8U);
        rdata_off = next_off + 10U;
        if (rdata_off + (size_t)rdlen > len) break;

        if (ttl_s == 0U) {
            if (rtype == TCPIP_MDNS_RR_PTR) {
                char target[256];
                if (fsa_host_dns_decode_name(msg, len, rdata_off, target, sizeof(target), NULL) == 0) {
                    tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, target, 0);
                    if (rec) memset(rec, 0, sizeof(*rec));
                }
            } else {
                tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, rrname, 0);
                if (rec) {
                    if (rtype == TCPIP_MDNS_RR_A) rec->has_ip4 = 0U;
                    else if (rtype == TCPIP_MDNS_RR_AAAA) rec->has_ip6 = 0U;
                    else memset(rec, 0, sizeof(*rec));
                    if (!rec->has_ip4 && !rec->has_ip6 && rec->port == 0U) memset(rec, 0, sizeof(*rec));
                }
            }
        } else {
            int64_t exp = (now_ms >= 0) ? (now_ms + (int64_t)ttl_s * 1000) : -1;
            if (rtype == TCPIP_MDNS_RR_A && rdlen == 4U) {
                tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, rrname, 1);
                if (rec) {
                    memcpy(rec->ip4, msg + rdata_off, 4U);
                    rec->has_ip4 = 1U;
                    rec->expires_ms = exp;
                    mdns_sync_host_addrs(ctx, rrname);
                }
            } else if (rtype == TCPIP_MDNS_RR_AAAA && rdlen == 16U) {
                tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, rrname, 1);
                if (rec) {
                    memcpy(rec->ip6, msg + rdata_off, 16U);
                    rec->has_ip6 = 1U;
                    rec->expires_ms = exp;
                    mdns_sync_host_addrs(ctx, rrname);
                }
            } else if (rtype == TCPIP_MDNS_RR_PTR) {
                char target[256];
                if (fsa_host_dns_decode_name(msg, len, rdata_off, target, sizeof(target), NULL) == 0) {
                    tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, target, 1);
                    if (rec) {
                        mdns_copy_str(rec->service_type, sizeof(rec->service_type), rrname);
                        rec->expires_ms = exp;
                    }
                }
            } else if (rtype == TCPIP_MDNS_RR_SRV && rdlen > 6U) {
                char target[128];
                uint16_t srv_port = mdns_get16(msg + rdata_off + 4U);
                if (fsa_host_dns_decode_name(msg, len, rdata_off + 6U, target, sizeof(target), NULL) == 0) {
                    tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, rrname, 1);
                    if (rec) {
                        rec->port = srv_port;
                        mdns_copy_str(rec->target, sizeof(rec->target), target);
                        rec->expires_ms = exp;
                        mdns_sync_host_addrs(ctx, target);
                    }
                }
            } else if (rtype == TCPIP_MDNS_RR_TXT) {
                tcpip_mdns_record_t *rec = mdns_find_or_alloc_cache(ctx, rrname, 1);
                if (rec) {
                    uint16_t tlen = rdlen <= (uint16_t)sizeof(rec->txt) ? rdlen : (uint16_t)sizeof(rec->txt);
                    if (tlen > 0U) memcpy(rec->txt, msg + rdata_off, tlen);
                    rec->txt_len = tlen;
                    rec->expires_ms = exp;
                }
            }
        }
        off = rdata_off + (size_t)rdlen;
    }
}

int tcpip_mdns_poll(tcpip_mdns_ctx_t *ctx, int64_t now_ms) {
    int processed = 0;
    fsa_host_udp_dgram_t dg;
    if (!ctx || !ctx->initialized || ctx->udp_slot < 0) return -1;
    mdns_prune_expired(ctx, now_ms);
    while (fsa_host_udp_recv(ctx->st, ctx->udp_slot, &dg, 0U) >= 0) {
        if (dg.len < 12U) continue;
        if ((dg.data[2] & 0x80U) == 0U) {
            mdns_handle_query(ctx, &dg, now_ms);
        } else {
            mdns_handle_response(ctx, &dg, now_ms);
        }
        processed++;
    }
    return processed;
}

int tcpip_mdns_lookup_host(tcpip_mdns_ctx_t *ctx, const char *hostname_local,
                           uint8_t ip4_out[4], int *has_ip4,
                           uint8_t ip6_out[16], int *has_ip6, int64_t now_ms) {
    char norm[256];
    tcpip_mdns_record_t *rec;
    if (!ctx || !ctx->initialized || !hostname_local) return -1;
    mdns_prune_expired(ctx, now_ms);
    mdns_norm_name(hostname_local, norm, sizeof(norm));
    rec = mdns_find_or_alloc_cache(ctx, norm, 0);
    if (!rec) return -1;
    if (has_ip4) *has_ip4 = rec->has_ip4 ? 1 : 0;
    if (ip4_out && rec->has_ip4) memcpy(ip4_out, rec->ip4, 4U);
    if (has_ip6) *has_ip6 = rec->has_ip6 ? 1 : 0;
    if (ip6_out && rec->has_ip6) memcpy(ip6_out, rec->ip6, 16U);
    return (rec->has_ip4 || rec->has_ip6) ? 0 : -1;
}

int tcpip_mdns_get_discovered(tcpip_mdns_ctx_t *ctx, tcpip_mdns_record_t *out,
                              size_t max_records, int64_t now_ms) {
    size_t i;
    size_t cnt = 0U;
    if (!ctx || !ctx->initialized) return -1;
    mdns_prune_expired(ctx, now_ms);
    for (i = 0U; i < TCPIP_MDNS_MAX_CACHE; i++) {
        if (ctx->cache[i].valid) {
            if (out && cnt < max_records) out[cnt] = ctx->cache[i];
            cnt++;
        }
    }
    return (int)cnt;
}
