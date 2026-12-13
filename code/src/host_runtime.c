#include "host_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef FSA_HOST_TRACK_FRAME_POOL
#define FSA_HOST_TRACK_FRAME_POOL 1
#endif

typedef struct {
    uint16_t len;
    int64_t ts_ms;
    uint8_t data[FSA_HOST_MAX_FRAME_LEN];
} fsa_host_frame_item_t;

struct fsa_host_stack {
    tcpip_stack_system_t sys;
    fsa_host_wire_tx_fn tx_fn;
    void *tx_ctx;
    fsa_host_pcap_t *pcap;

    fsa_host_frame_item_t tx_out_q[FSA_HOST_TX_STAGING_CAP];
    uint16_t tx_out_head;
    uint16_t tx_out_count;

    fsa_host_frame_item_t rx_in_q[FSA_HOST_RX_MBOX_CAP];
    uint16_t rx_in_head;
    uint16_t rx_in_count;

    fsa_host_tcp_slot_t tcp_slots[TCPIP_STACK_CAP_TCP_CONNECTION];
    fsa_host_udp_slot_t udp_slots[TCPIP_STACK_CAP_UDP_ENDPOINT];
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    fsa_host_dns_slot_t dns_slots[TCPIP_STACK_CAP_DNS_RESOLVER];
#endif
    fsa_host_dhcp_info_t dhcp;
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    fsa_host_ipv6_info_t ipv6;
#endif
#if TCPIP_STACK_ENABLE_DHCPV6_CLIENT
    fsa_host_dhcp6_info_t dhcp6;
#endif
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
    fsa_host_autoip_info_t autoip;
#endif
#if TCPIP_STACK_ENABLE_SNTP_CLIENT
    fsa_host_sntp_info_t sntp;
#endif
    uint16_t vlan_tci;
    fsa_host_raw_slot_t raw_slots[FSA_HOST_RAW_CAP];
    uint16_t raw4_open_cnt;
    uint16_t raw6_open_cnt;
    fsa_host_stats_t stats;

    int loopback_enabled;
    uint8_t has_multi_netif;
    uint8_t tx_fast_direct;
    int lo_arp_seeded;
    uint8_t lo_arp_ip[4];
    int lo_ndp_seeded;
    uint8_t lo_ndp_ip[16];
    int lo_draining;
    fsa_host_frame_item_t lo_q[FSA_HOST_LO_QUEUE_CAP];
    uint16_t lo_head;
    uint16_t lo_count;
    uint64_t loopback_frames;

    fsa_host_netif_t netifs[FSA_HOST_MAX_NETIFS];
    int default_netif;

    int actor_running;
    int actor_stop_req;
    int64_t last_now_ms;
    uint8_t dns_tcp_pumping;
    uint8_t dns4_override[4];

    fsa_os_sync_t os;
    uint8_t os_sems;
    uint8_t os_mboxes;
};

/* ---- Monotonic clock ---- */

int64_t fsa_host_monotonic_ms(void) {
    return fsa_os_monotonic_ms();
}

static int64_t resolve_now_ms(fsa_host_stack_t *st, int64_t now_ms) {
    if (now_ms < 0) {
        now_ms = fsa_host_monotonic_ms();
    }
    if (now_ms < st->last_now_ms) {
        now_ms = st->last_now_ms;
    } else {
        st->last_now_ms = now_ms;
    }
    return now_ms;
}

/* ---- Lock helpers ---- */

static void host_lock(fsa_host_stack_t *st) {
    fsa_os_lock(&st->os);
}

static void host_unlock(fsa_host_stack_t *st) {
    fsa_os_unlock(&st->os);
}

static void host_notify_app(fsa_host_stack_t *st) {
    fsa_os_notify_app(&st->os);
}

static void host_notify_actor(fsa_host_stack_t *st) {
    fsa_os_notify_actor(&st->os);
}

/* ---- PCAP writer (DLT_EN10MB = 1) ---- */

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

int fsa_host_pcap_open(fsa_host_pcap_t *pcap, const char *path) {
    uint8_t ghdr[24];
    FILE *fp;
    if (!pcap || !path) return -1;
    memset(pcap, 0, sizeof(*pcap));
    fp = fopen(path, "wb");
    if (!fp) return -1;
    put_le32(&ghdr[0], 0xA1B2C3D4U);
    put_le16(&ghdr[4], 2U);
    put_le16(&ghdr[6], 4U);
    put_le32(&ghdr[8], 0U);
    put_le32(&ghdr[12], 0U);
    put_le32(&ghdr[16], 65535U);
    put_le32(&ghdr[20], 1U); /* LINKTYPE_ETHERNET */
    if (fwrite(ghdr, 1, sizeof(ghdr), fp) != sizeof(ghdr)) {
        fclose(fp);
        return -1;
    }
    fflush(fp);
    pcap->fp = fp;
    return 0;
}

int fsa_host_pcap_write(fsa_host_pcap_t *pcap, const uint8_t *frame, uint16_t len, int64_t ts_ms) {
    uint8_t phdr[16];
    uint32_t sec, usec;
    FILE *fp;
    if (!pcap || !pcap->fp || !frame || len == 0U) return -1;
    fp = (FILE *)pcap->fp;
    sec = ts_ms > 0 ? (uint32_t)(ts_ms / 1000) : 0U;
    usec = ts_ms > 0 ? (uint32_t)((ts_ms % 1000) * 1000) : 0U;
    put_le32(&phdr[0], sec);
    put_le32(&phdr[4], usec);
    put_le32(&phdr[8], (uint32_t)len);
    put_le32(&phdr[12], (uint32_t)len);
    if (fwrite(phdr, 1, sizeof(phdr), fp) != sizeof(phdr)) return -1;
    if (fwrite(frame, 1, len, fp) != (size_t)len) return -1;
    fflush(fp);
    pcap->packets_written++;
    pcap->bytes_written += (uint64_t)len;
    return 0;
}

void fsa_host_pcap_close(fsa_host_pcap_t *pcap) {
    if (!pcap) return;
    if (pcap->fp) {
        fclose((FILE *)pcap->fp);
        pcap->fp = NULL;
    }
}

int fsa_host_dns_decode_name(const uint8_t *msg, size_t msg_len, size_t offset,
                             char *out, size_t out_cap, size_t *next_off_out) {
    size_t pos = offset;
    size_t out_len = 0U;
    int jumped = 0;
    int jumps = 0;
    if (!msg || !out || out_cap == 0U || offset >= msg_len) return -1;
    out[0] = '\0';
    while (pos < msg_len) {
        uint8_t lab_len = msg[pos];
        if (lab_len == 0U) {
            if (!jumped && next_off_out) {
                *next_off_out = pos + 1U;
            }
            out[out_len] = '\0';
            return 0;
        }
        if ((lab_len & 0xC0U) == 0xC0U) {
            uint16_t ptr;
            if (pos + 1U >= msg_len) return -1;
            ptr = (uint16_t)((((uint16_t)(lab_len & 0x3FU)) << 8) | (uint16_t)msg[pos + 1U]);
            if ((size_t)ptr >= msg_len || ++jumps > 16) return -1;
            if (!jumped) {
                if (next_off_out) *next_off_out = pos + 2U;
                jumped = 1;
            }
            pos = (size_t)ptr;
            continue;
        }
        if ((lab_len & 0xC0U) != 0U) return -1;
        if (pos + 1U + (size_t)lab_len > msg_len) return -1;
        if (out_len > 0U) {
            if (out_len + 1U >= out_cap) return -1;
            out[out_len++] = '.';
        }
        if (out_len + (size_t)lab_len >= out_cap) return -1;
        memcpy(out + out_len, msg + pos + 1U, (size_t)lab_len);
        out_len += (size_t)lab_len;
        pos += 1U + (size_t)lab_len;
    }
    return -1;
}

#if TCPIP_STACK_ENABLE_DNS_RESOLVER
static void dns_tcp_fallback_pump_locked(fsa_host_stack_t *st, int64_t now_ms);
#endif

/* ---- Host output callback from generated system ---- */

static void copy_ipn(uint8_t *dst, size_t n, const fsa_val_t *v) {
    memset(dst, 0, n);
    if (v && v->kind == FSA_KIND_BYTES && v->bytes.ptr && v->bytes.len >= n) {
        memcpy(dst, v->bytes.ptr, n);
    }
}

static void copy_ip4(uint8_t dst[4], const fsa_val_t *v) {
    copy_ipn(dst, 4U, v);
}

static void copy_ip_flex(uint8_t dst4[4], uint8_t dst16[16], uint8_t *len_out, const fsa_val_t *v) {
    memset(dst4, 0, 4);
    memset(dst16, 0, 16);
    if (len_out) *len_out = 0U;
    if (!v || v->kind != FSA_KIND_BYTES || !v->bytes.ptr) return;
    if (v->bytes.len >= 16U) {
        memcpy(dst16, v->bytes.ptr, 16);
        if (len_out) *len_out = 16U;
    } else if (v->bytes.len >= 4U) {
        memcpy(dst4, v->bytes.ptr, 4);
        memcpy(dst16, v->bytes.ptr, 4);
        if (len_out) *len_out = 4U;
    }
}

#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
static void copy_ip16(uint8_t dst[16], const fsa_val_t *v) {
    copy_ipn(dst, 16U, v);
}
#endif

static void on_stack_output(void *raw_ctx, int out_id, uint16_t src_slot,
                            const fsa_val_t *fields, int nfields) {
    fsa_host_stack_t *st = (fsa_host_stack_t *)raw_ctx;
    if (!st) return;

    switch (out_id) {
        case TCPIP_STACK_OUT_WIRE_TX: {
            uint16_t flen;
            if (nfields < 1 || fields[0].kind != FSA_KIND_BYTES || !fields[0].bytes.ptr) break;
            flen = fields[0].bytes.len;
            if (flen == 0U || flen > FSA_HOST_MAX_FRAME_LEN) break;
            if (st->tx_fast_direct) {
                st->stats.wire_tx_frames++;
                st->stats.wire_tx_bytes += (uint64_t)flen;
                if (st->netifs[0].used) st->netifs[0].tx_frames++;
                st->tx_fn(st->tx_ctx, fields[0].bytes.ptr, flen, st->last_now_ms);
                break;
            }
            if (st->tx_out_count >= FSA_HOST_TX_STAGING_CAP) break;
            {
                uint16_t tail = (uint16_t)((st->tx_out_head + st->tx_out_count) % FSA_HOST_TX_STAGING_CAP);
                fsa_host_frame_item_t *it = &st->tx_out_q[tail];
                it->len = flen;
                it->ts_ms = st->last_now_ms;
                memcpy(it->data, fields[0].bytes.ptr, flen);
                st->tx_out_count++;
            }
            break;
        }
        case TCPIP_STACK_OUT_TCP_ACCEPTED: {
            int parent_slot;
            if (nfields < 3 || src_slot >= (uint16_t)TCPIP_STACK_CAP_TCP_CONNECTION) break;
            parent_slot = (int)fields[0].i64;
            if (parent_slot < 0 || parent_slot >= TCPIP_STACK_CAP_TCP_CONNECTION) break;
            memset(&st->tcp_slots[src_slot], 0, sizeof(st->tcp_slots[src_slot]));
            st->tcp_slots[src_slot].reserved = 1;
            st->tcp_slots[src_slot].connected = 1;
            st->tcp_slots[src_slot].mss = 1460U;
            if (st->tcp_slots[parent_slot].accept_count < FSA_HOST_ACCEPT_CAP) {
                fsa_host_tcp_slot_t *ps = &st->tcp_slots[parent_slot];
                uint16_t tail = (uint16_t)((ps->accept_head + ps->accept_count) % FSA_HOST_ACCEPT_CAP);
                ps->accept_q[tail].child_slot = (int)src_slot;
                copy_ip_flex(ps->accept_q[tail].remote_ip, ps->accept_q[tail].remote_ip6,
                             &ps->accept_q[tail].ip_len, &fields[1]);
                ps->accept_q[tail].remote_port = (uint16_t)(fields[2].i64 & 0xFFFF);
                ps->accept_count++;
            }
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_TCP_CONNECTED: {
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_TCP_CONNECTION) break;
            st->tcp_slots[src_slot].connected = 1;
            st->tcp_slots[src_slot].mss = (nfields >= 1 && fields[0].i64 > 0)
                ? (uint16_t)fields[0].i64 : (uint16_t)1460;
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_TCP_RX_DATA: {
            uint16_t dlen;
            fsa_host_tcp_slot_t *ts;
            uint32_t space, take, pos, first;
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_TCP_CONNECTION || nfields < 1 || fields[0].kind != FSA_KIND_BYTES) break;
            dlen = fields[0].bytes.len;
            if (dlen == 0U || !fields[0].bytes.ptr) break;
            ts = &st->tcp_slots[src_slot];
            space = (uint32_t)FSA_HOST_TCP_RX_BUF_CAP - ts->rx_len;
            take = (uint32_t)dlen < space ? (uint32_t)dlen : space;
            if (take > 0U) {
                pos = (ts->rx_head + ts->rx_len) % (uint32_t)FSA_HOST_TCP_RX_BUF_CAP;
                first = (uint32_t)FSA_HOST_TCP_RX_BUF_CAP - pos;
                if (first > take) first = take;
                memcpy(ts->rx_buf + pos, fields[0].bytes.ptr, first);
                if (take > first) {
                    memcpy(ts->rx_buf, fields[0].bytes.ptr + first, take - first);
                }
                ts->rx_len += take;
                ts->total_rx_bytes += (uint64_t)take;
            }
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_TCP_PEER_EOF: {
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_TCP_CONNECTION) break;
            st->tcp_slots[src_slot].peer_eof = 1;
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_TCP_CLOSED: {
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_TCP_CONNECTION) break;
            st->tcp_slots[src_slot].closed = 1;
            st->tcp_slots[src_slot].connected = 0;
            st->tcp_slots[src_slot].close_reason = (nfields >= 1) ? (int)fields[0].i64 : 0;
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_UDP_RX: {
            fsa_host_udp_slot_t *us;
            uint16_t tail, pay_len;
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_UDP_ENDPOINT || nfields < 4 || fields[3].kind != FSA_KIND_BYTES) break;
            us = &st->udp_slots[src_slot];
            if (us->count >= FSA_HOST_UDP_QUEUE_CAP) break;
            tail = (uint16_t)((us->head + us->count) % FSA_HOST_UDP_QUEUE_CAP);
            copy_ip_flex(us->q[tail].src_ip, us->q[tail].src_ip6, &us->q[tail].ip_len, &fields[0]);
            us->q[tail].src_port = (uint16_t)(fields[1].i64 & 0xFFFF);
            us->q[tail].dst_port = (uint16_t)(fields[2].i64 & 0xFFFF);
            pay_len = fields[3].bytes.len;
            if (pay_len > FSA_HOST_UDP_MAX_PAYLOAD) pay_len = FSA_HOST_UDP_MAX_PAYLOAD;
            us->q[tail].len = pay_len;
            if (pay_len > 0U && fields[3].bytes.ptr) {
                memcpy(us->q[tail].data, fields[3].bytes.ptr, pay_len);
            }
            us->count++;
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_DHCP_BOUND: {
            if (nfields < 4) break;
            st->dhcp.bound = 1;
            copy_ip4(st->dhcp.ip, &fields[0]);
            copy_ip4(st->dhcp.mask, &fields[1]);
            copy_ip4(st->dhcp.gw, &fields[2]);
            copy_ip4(st->dhcp.dns_ip, &fields[3]);
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_DHCP_EXPIRED: {
            memset(&st->dhcp, 0, sizeof(st->dhcp));
            host_notify_app(st);
            break;
        }
        case TCPIP_STACK_OUT_DNS_RESOLVED: {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
            fsa_host_dns_slot_t *ds;
            uint16_t rlen = 0U, mlen = 0U;
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_DNS_RESOLVER || nfields < 3) break;
            ds = &st->dns_slots[src_slot];
            ds->status = 1;
            ds->ttl_s = fields[2].i64;
            if (nfields >= 4) ds->qtype = (uint16_t)fields[3].i64;
            ds->rdata_len = 0U;
            memset(ds->rdata, 0, sizeof(ds->rdata));
            if (fields[1].kind == FSA_KIND_BYTES && fields[1].bytes.ptr && fields[1].bytes.len > 0U) {
                rlen = fields[1].bytes.len;
                if (rlen > (uint16_t)sizeof(ds->rdata)) rlen = (uint16_t)sizeof(ds->rdata);
                memcpy(ds->rdata, fields[1].bytes.ptr, rlen);
                ds->rdata_len = rlen;
            }
            if (ds->qtype == 1U || ds->qtype == 28U) {
                copy_ip_flex(ds->ip, ds->ip6, &ds->ip_len, &fields[1]);
            } else {
                memset(ds->ip, 0, sizeof(ds->ip));
                memset(ds->ip6, 0, sizeof(ds->ip6));
                ds->ip_len = 0U;
            }
            if (nfields >= 6 && fields[5].kind == FSA_KIND_BYTES && fields[5].bytes.ptr && fields[5].bytes.len > 0U) {
                if (nfields >= 5 && fields[4].i64 >= 0) ds->rdata_off = (uint16_t)fields[4].i64;
                mlen = fields[5].bytes.len;
                if (mlen > (uint16_t)sizeof(ds->raw_msg)) mlen = (uint16_t)sizeof(ds->raw_msg);
                memcpy(ds->raw_msg, fields[5].bytes.ptr, mlen);
                ds->raw_msg_len = mlen;
                ds->srv_priority = 0U;
                ds->srv_weight = 0U;
                ds->srv_port = 0U;
                ds->target_name[0] = '\0';
                if (ds->qtype == 12U && ds->rdata_off < ds->raw_msg_len) {
                    (void)fsa_host_dns_decode_name(ds->raw_msg, ds->raw_msg_len, ds->rdata_off,
                                                   ds->target_name, sizeof(ds->target_name), NULL);
                } else if (ds->qtype == 33U && (size_t)ds->rdata_off + 6U < (size_t)ds->raw_msg_len) {
                    (void)fsa_host_dns_decode_name(ds->raw_msg, ds->raw_msg_len,
                                                   (size_t)ds->rdata_off + 6U,
                                                   ds->target_name, sizeof(ds->target_name), NULL);
                }
            }
            if (ds->qtype == 33U && ds->rdata_len >= 6U) {
                ds->srv_priority = (uint16_t)(((uint16_t)ds->rdata[0] << 8) | ds->rdata[1]);
                ds->srv_weight = (uint16_t)(((uint16_t)ds->rdata[2] << 8) | ds->rdata[3]);
                ds->srv_port = (uint16_t)(((uint16_t)ds->rdata[4] << 8) | ds->rdata[5]);
            }
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_DNS_TRUNCATED: {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
            fsa_host_dns_slot_t *ds;
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_DNS_RESOLVER || nfields < 5) break;
            ds = &st->dns_slots[src_slot];
            ds->truncated = 1U;
            if (fields[0].kind == FSA_KIND_BYTES && fields[0].bytes.ptr && fields[0].bytes.len > 0U) {
                uint16_t ql = fields[0].bytes.len;
                if (ql > (uint16_t)sizeof(ds->qname_wire)) ql = (uint16_t)sizeof(ds->qname_wire);
                memcpy(ds->qname_wire, fields[0].bytes.ptr, ql);
                ds->qname_len = ql;
            }
            copy_ip_flex(ds->tcp_server_ip, ds->tcp_server_ip, &ds->tcp_server_ip_len, &fields[1]);
            if (fields[1].kind == FSA_KIND_BYTES && fields[1].bytes.ptr && fields[1].bytes.len >= 16U) {
                memcpy(ds->tcp_server_ip, fields[1].bytes.ptr, 16U);
                ds->tcp_server_ip_len = 16U;
            }
            copy_ip_flex(ds->tcp_src_ip, ds->tcp_src_ip, &ds->tcp_src_ip_len, &fields[2]);
            if (fields[2].kind == FSA_KIND_BYTES && fields[2].bytes.ptr && fields[2].bytes.len >= 16U) {
                memcpy(ds->tcp_src_ip, fields[2].bytes.ptr, 16U);
                ds->tcp_src_ip_len = 16U;
            }
            ds->tcp_txid = (uint16_t)(fields[3].i64 & 0xFFFF);
            ds->qtype = (uint16_t)(fields[4].i64 & 0xFFFF);
            if (ds->tcp_state == 0U) {
                ds->tcp_slot = -1;
                ds->tcp_rxlen = 0U;
                ds->tcp_state = 1U;
            }
#endif
            break;
        }
        case TCPIP_STACK_OUT_DNS_FAILED: {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
            if (src_slot >= (uint16_t)TCPIP_STACK_CAP_DNS_RESOLVER) break;
            st->dns_slots[src_slot].status = -1;
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_IPV6_SLAAC_BOUND: {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
            if (nfields < 3) break;
            st->ipv6.bound = 1;
            copy_ip16(st->ipv6.ll_ip, &fields[0]);
            copy_ip16(st->ipv6.gua_ip, &fields[1]);
            copy_ip16(st->ipv6.gw_ip, &fields[2]);
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_DHCP6_BOUND: {
#if TCPIP_STACK_ENABLE_DHCPV6_CLIENT
            if (nfields < 5) break;
            st->dhcp6.bound = 1;
            st->dhcp6.stateful = (fields[4].i64 != 0) ? 1 : 0;
            copy_ipn(st->dhcp6.gua_ip, 16U, &fields[0]);
            copy_ipn(st->dhcp6.dns_ip, 16U, &fields[1]);
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_AUTOIP_BOUND: {
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
            if (nfields < 4) break;
            st->autoip.bound = 1;
            st->autoip.stopped = 0;
            copy_ip4(st->autoip.ip, &fields[0]);
            copy_ip4(st->autoip.mask, &fields[1]);
            copy_ip4(st->autoip.gw, &fields[2]);
            copy_ip4(st->autoip.dns_ip, &fields[3]);
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_AUTOIP_STOPPED: {
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
            st->autoip.bound = 0;
            st->autoip.stopped = 1;
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_SNTP_SYNCED: {
#if TCPIP_STACK_ENABLE_SNTP_CLIENT
            if (nfields < 3) break;
            st->sntp.synced = 1;
            st->sntp.failed = 0;
            st->sntp.unix_sec = (uint64_t)fields[0].i64;
            st->sntp.ntp_frac = (uint32_t)fields[1].i64;
            st->sntp.stratum = (uint8_t)fields[2].i64;
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_SNTP_FAILED: {
#if TCPIP_STACK_ENABLE_SNTP_CLIENT
            st->sntp.synced = 0;
            st->sntp.failed = 1;
            host_notify_app(st);
#endif
            break;
        }
        case TCPIP_STACK_OUT_RAW4_RX:
        case TCPIP_STACK_OUT_RAW6_RX: {
            uint8_t is_v6 = (out_id == TCPIP_STACK_OUT_RAW6_RX) ? 1U : 0U;
            uint8_t ip_len = is_v6 ? 16U : 4U;
            uint8_t pkt_proto;
            uint16_t pay_len;
            uint16_t i;
            if (nfields < 4) break;
            pkt_proto = (uint8_t)(fields[2].i64 & 0xFF);
            pay_len = fields[3].bytes.len;
            if (pay_len > FSA_HOST_MAX_FRAME_LEN) pay_len = FSA_HOST_MAX_FRAME_LEN;
            for (i = 0U; i < (uint16_t)FSA_HOST_RAW_CAP; i++) {
                fsa_host_raw_slot_t *rs = &st->raw_slots[i];
                uint16_t tail;
                if (!rs->used || rs->is_ipv6 != is_v6) continue;
                if (rs->proto != 0U && rs->proto != pkt_proto) continue;
                if (rs->count >= FSA_HOST_RAW_QUEUE_CAP) continue;
                tail = (uint16_t)((rs->head + rs->count) % FSA_HOST_RAW_QUEUE_CAP);
                copy_ipn(rs->q[tail].src_ip, ip_len, &fields[0]);
                if (ip_len < 16U) memset(rs->q[tail].src_ip + ip_len, 0, 16U - ip_len);
                rs->q[tail].src_ip_len = ip_len;
                rs->q[tail].proto = pkt_proto;
                rs->q[tail].len = pay_len;
                if (pay_len > 0U && fields[3].bytes.ptr) {
                    memcpy(rs->q[tail].data, fields[3].bytes.ptr, pay_len);
                }
                rs->count++;
            }
            host_notify_app(st);
            break;
        }
        default:
            break;
    }
}

static int hr_is_zero_4(const uint8_t ip[4]) {
    return (ip[0] | ip[1] | ip[2] | ip[3]) == 0U;
}

static int hr_is_zero_6(const uint8_t mac[6]) {
    return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0U;
}

static int hr_is_loopback_ip4(const uint8_t ip[4]) {
    return ip && ip[0] == 127U;
}

static uint8_t hr_prefix_len_from_mask4(const uint8_t mask[4]) {
    uint32_t m = ((uint32_t)mask[0] << 24) | ((uint32_t)mask[1] << 16) |
                 ((uint32_t)mask[2] << 8) | (uint32_t)mask[3];
    uint8_t plen = 0U;
    while (plen < 32U && ((m & UINT32_C(0x80000000)) != 0U)) {
        plen++;
        m <<= 1;
    }
    return plen;
}

static int hr_ip4_prefix_match(const uint8_t a[4], const uint8_t b[4], const uint8_t mask[4]) {
    int i;
    for (i = 0; i < 4; i++) {
        if ((a[i] & mask[i]) != (b[i] & mask[i])) return 0;
    }
    return 1;
}

#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
static int hr_is_zero_16(const uint8_t ip[16]) {
    uint8_t acc = 0U;
    int i;
    for (i = 0; i < 16; i++) acc |= ip[i];
    return acc == 0U;
}

static int hr_is_loopback_ip6(const uint8_t ip[16]) {
    int i;
    if (!ip || ip[15] != 1U) return 0;
    for (i = 0; i < 15; i++) {
        if (ip[i] != 0U) return 0;
    }
    return 1;
}

static int hr_ip6_prefix_match(const uint8_t a[16], const uint8_t b[16], uint8_t plen) {
    uint8_t full = (uint8_t)(plen / 8U);
    uint8_t rem = (uint8_t)(plen % 8U);
    if (plen == 0U || plen > 128U) return 0;
    if (full > 0U && memcmp(a, b, full) != 0) return 0;
    if (rem > 0U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem));
        if ((a[full] & mask) != (b[full] & mask)) return 0;
    }
    return 1;
}
#endif

static int lo_resolve_ip4_locked(fsa_host_stack_t *st, const uint8_t ip_in[4], uint8_t ip_out[4]) {
    uint8_t local_ip[4];
    if (!ip_in || !hr_is_loopback_ip4(ip_in)) {
        if (ip_in) memcpy(ip_out, ip_in, 4U);
        else memset(ip_out, 0, 4U);
        return 0;
    }
    memset(local_ip, 0, sizeof(local_ip));
    (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local_ip, 4U);
    if (!hr_is_zero_4(local_ip)) {
        memcpy(ip_out, local_ip, 4U);
    } else {
        ip_out[0] = 127U; ip_out[1] = 0U; ip_out[2] = 0U; ip_out[3] = 1U;
    }
    return 1;
}

static void lo_ensure_neigh4_locked(fsa_host_stack_t *st, int64_t now_ms, const uint8_t target_ip[4]) {
    uint8_t local_mac[6];
    uint8_t f[48];
    uint16_t off = 12U;
    uint16_t arp_b;
    if (!target_ip || hr_is_zero_4(target_ip)) return;
    if (st->lo_arp_seeded && memcmp(st->lo_arp_ip, target_ip, 4U) == 0) return;
    memset(local_mac, 0, sizeof(local_mac));
    (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_MAC, local_mac, 6U);
    if (hr_is_zero_6(local_mac)) {
        local_mac[0] = 2U; local_mac[5] = 1U;
    }
    memset(f, 0, sizeof(f));
    memcpy(f + 0, local_mac, 6U);
    memcpy(f + 6, local_mac, 6U);
    if (st->vlan_tci != 0U) {
        f[off++] = 0x81U; f[off++] = 0x00U;
        f[off++] = (uint8_t)(st->vlan_tci >> 8);
        f[off++] = (uint8_t)(st->vlan_tci & 0xFFU);
    }
    f[off++] = 0x08U; f[off++] = 0x06U;
    arp_b = off;
    f[arp_b + 0] = 0U; f[arp_b + 1] = 1U;
    f[arp_b + 2] = 0x08U; f[arp_b + 3] = 0x00U;
    f[arp_b + 4] = 6U; f[arp_b + 5] = 4U;
    f[arp_b + 6] = 0U; f[arp_b + 7] = 2U; /* ARP Reply */
    memcpy(f + arp_b + 8, local_mac, 6U);
    memcpy(f + arp_b + 14, target_ip, 4U);
    memcpy(f + arp_b + 18, local_mac, 6U);
    memcpy(f + arp_b + 24, target_ip, 4U);
    (void)tcpip_stack_rx_frame(&st->sys, now_ms, f, (uint16_t)(arp_b + 28U));
    st->lo_arp_seeded = 1;
    memcpy(st->lo_arp_ip, target_ip, 4U);
}

#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
static void lo_ensure_if6_locked(fsa_host_stack_t *st, int64_t now_ms) {
    static const uint8_t zeros16[16] = {0};
    uint8_t ll[16], gua[16], mac[6];
    int64_t dad = tcpip_stack_get_ipv6_icmpv6_var_int(&st->sys, 0, FSA_IP6_SVAR_DAD_STATE);
    memset(ll, 0, sizeof(ll));
    memset(gua, 0, sizeof(gua));
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
    if (dad == 2 && (!hr_is_zero_16(ll) || !hr_is_zero_16(gua))) return;
    memset(mac, 0, sizeof(mac));
    (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_MAC, mac, 6U);
    if (hr_is_zero_6(mac)) {
        mac[0] = 2U; mac[5] = 1U;
    }
    (void)tcpip_stack_init_if6(&st->sys, now_ms, zeros16, 16U, 0, zeros16, 16U, mac, 6U, 1500);
}

static int lo_resolve_ip6_locked(fsa_host_stack_t *st, int64_t now_ms, const uint8_t ip_in[16], uint8_t ip_out[16]) {
    uint8_t ll[16], gua[16];
    if (!ip_in || !hr_is_loopback_ip6(ip_in)) {
        if (ip_in) memcpy(ip_out, ip_in, 16U);
        else memset(ip_out, 0, 16U);
        return 0;
    }
    lo_ensure_if6_locked(st, now_ms);
    memset(ll, 0, sizeof(ll));
    memset(gua, 0, sizeof(gua));
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
    if (!hr_is_zero_16(ll)) memcpy(ip_out, ll, 16U);
    else memcpy(ip_out, gua, 16U);
    return 1;
}

static uint16_t hr_icmp6_csum(const uint8_t src[16], const uint8_t dst[16],
                              uint8_t nh, const uint8_t *pay, uint16_t plen) {
    uint32_t sum = (uint32_t)nh + (uint32_t)plen;
    uint16_t i;
    for (i = 0U; i < 16U; i += 2U) {
        sum += ((uint32_t)src[i] << 8) | (uint32_t)src[i + 1U];
        sum += ((uint32_t)dst[i] << 8) | (uint32_t)dst[i + 1U];
    }
    for (i = 0U; i + 1U < plen; i += 2U) {
        sum += ((uint32_t)pay[i] << 8) | (uint32_t)pay[i + 1U];
    }
    if ((plen & 1U) != 0U) {
        sum += ((uint32_t)pay[plen - 1U] << 8);
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static void lo_ensure_neigh6_locked(fsa_host_stack_t *st, int64_t now_ms, const uint8_t target_ip[16]) {
    uint8_t local_mac[6];
    uint8_t f[96];
    uint16_t off = 12U;
    uint16_t chk;
    if (!target_ip || hr_is_zero_16(target_ip)) return;
    if (st->lo_ndp_seeded && memcmp(st->lo_ndp_ip, target_ip, 16U) == 0) return;
    memset(local_mac, 0, sizeof(local_mac));
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LOCAL_MAC, local_mac, 6U);
    if (hr_is_zero_6(local_mac)) {
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_MAC, local_mac, 6U);
    }
    if (hr_is_zero_6(local_mac)) {
        local_mac[0] = 2U; local_mac[5] = 1U;
    }
    memset(f, 0, sizeof(f));
    memcpy(f + 0, local_mac, 6U);
    memcpy(f + 6, local_mac, 6U);
    if (st->vlan_tci != 0U) {
        f[off++] = 0x81U; f[off++] = 0x00U;
        f[off++] = (uint8_t)(st->vlan_tci >> 8);
        f[off++] = (uint8_t)(st->vlan_tci & 0xFFU);
    }
    f[off++] = 0x86U; f[off++] = 0xDDU;
    f[off + 0] = 0x60U;
    f[off + 4] = 0U; f[off + 5] = 32U;
    f[off + 6] = 58U; f[off + 7] = 255U;
    memcpy(f + off + 8, target_ip, 16U);
    memcpy(f + off + 24, target_ip, 16U);
    f[off + 40] = 136U; f[off + 41] = 0U; /* NA */
    f[off + 44] = 0x60U; /* Solicited + Override */
    memcpy(f + off + 48, target_ip, 16U);
    f[off + 64] = 2U; f[off + 65] = 1U;
    memcpy(f + off + 66, local_mac, 6U);
    chk = hr_icmp6_csum(target_ip, target_ip, 58U, f + off + 40U, 32U);
    f[off + 42] = (uint8_t)(chk >> 8);
    f[off + 43] = (uint8_t)(chk & 0xFFU);
    (void)tcpip_stack_rx_frame(&st->sys, now_ms, f, (uint16_t)(off + 72U));
    (void)tcpip_stack_rx_frame(&st->sys, now_ms, f, (uint16_t)(off + 72U));
    st->lo_ndp_seeded = 1;
    memcpy(st->lo_ndp_ip, target_ip, 16U);
}
#endif

static int is_self_loopback_frame_locked(fsa_host_stack_t *st, const uint8_t *frame, uint16_t len) {
    uint16_t off = 12U;
    uint16_t et;
    uint16_t ipb;
    if (!st || !frame || len < 34U) return 0;
    et = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
    if (et == 0x8100U) {
        if (len < 38U) return 0;
        off = 16U;
        et = (uint16_t)(((uint16_t)frame[16] << 8) | (uint16_t)frame[17]);
    }
    ipb = (uint16_t)(off + 2U);
    if (et == 0x0800U && len >= (uint16_t)(ipb + 20U)) {
        const uint8_t *sip = frame + ipb + 12U;
        const uint8_t *dip = frame + ipb + 16U;
        uint8_t local_ip[4];
        if (memcmp(sip, dip, 4U) != 0) return 0;
        if (hr_is_loopback_ip4(dip)) return 1;
        memset(local_ip, 0, sizeof(local_ip));
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local_ip, 4U);
        if (!hr_is_zero_4(local_ip) && memcmp(dip, local_ip, 4U) == 0) return 1;
        return 0;
    }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (et == 0x86DDU && len >= (uint16_t)(ipb + 40U)) {
        const uint8_t *sip6 = frame + ipb + 8U;
        const uint8_t *dip6 = frame + ipb + 24U;
        uint8_t ll[16], gua[16], gua2[16];
        if (memcmp(sip6, dip6, 16U) != 0) return 0;
        if (hr_is_loopback_ip6(dip6)) return 1;
        memset(ll, 0, sizeof(ll));
        memset(gua, 0, sizeof(gua));
        memset(gua2, 0, sizeof(gua2));
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA2_IP, gua2, 16U);
        if ((!hr_is_zero_16(ll) && memcmp(dip6, ll, 16U) == 0) ||
            (!hr_is_zero_16(gua) && memcmp(dip6, gua, 16U) == 0) ||
            (!hr_is_zero_16(gua2) && memcmp(dip6, gua2, 16U) == 0)) {
            return 1;
        }
        return 0;
    }
#endif
    return 0;
}

static int select_egress_netif_locked(const fsa_host_stack_t *st, const uint8_t *frame, uint16_t len) {
    uint16_t off = 12U;
    uint16_t et, ipb;
    int best = -1;
    uint8_t best_plen = 0U;
    int i;
    int any_used = 0;
    for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
        if (st->netifs[i].used) {
            any_used = 1;
            break;
        }
    }
    if (!any_used) return -1;
    if (len >= 18U) {
        et = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
        if (et == 0x8100U && len >= 22U) {
            off = 16U;
            et = (uint16_t)(((uint16_t)frame[16] << 8) | (uint16_t)frame[17]);
        }
        ipb = (uint16_t)(off + 2U);
        if ((et == 0x0800U && len >= (uint16_t)(ipb + 20U)) ||
            (et == 0x0806U && len >= (uint16_t)(ipb + 28U))) {
            const uint8_t *t4 = (et == 0x0800U) ? (frame + ipb + 16U) : (frame + ipb + 24U);
            for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
                const fsa_host_netif_t *nf = &st->netifs[i];
                if (!nf->used || hr_is_zero_4(nf->ip4)) continue;
                if (hr_ip4_prefix_match(t4, nf->ip4, nf->mask4)) {
                    if (best < 0 || nf->prefix_len4 > best_plen) {
                        best = i;
                        best_plen = nf->prefix_len4;
                    }
                }
            }
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (et == 0x86DDU && len >= (uint16_t)(ipb + 40U)) {
            const uint8_t *t6 = frame + ipb + 24U;
            if (frame[ipb + 6U] == 58U && t6[0] == 0xFFU &&
                len >= (uint16_t)(ipb + 64U) && frame[ipb + 40U] == 135U) {
                t6 = frame + ipb + 48U; /* ICMPv6 NS target address */
            }
            for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
                const fsa_host_netif_t *nf = &st->netifs[i];
                if (!nf->used || nf->plen6 == 0U || hr_is_zero_16(nf->ip6)) continue;
                if (hr_ip6_prefix_match(t6, nf->ip6, nf->plen6)) {
                    if (best < 0 || nf->plen6 > best_plen) {
                        best = i;
                        best_plen = nf->plen6;
                    }
                }
            }
        }
#endif
    }
    if (best >= 0) return best;
    if (st->default_netif >= 0 && st->default_netif < (int)FSA_HOST_MAX_NETIFS &&
        st->netifs[st->default_netif].used) {
        return st->default_netif;
    }
    for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
        if (st->netifs[i].used) return i;
    }
    return -1;
}

static int process_one_rx_locked(fsa_host_stack_t *st, int64_t now_ms, const uint8_t *frame, uint16_t len);

static void update_tx_fast_direct(fsa_host_stack_t *st) {
#if !FSA_HOST_TRACK_FRAME_POOL
    st->tx_fast_direct = (!st->pcap && !st->loopback_enabled && st->tx_fn != NULL && !st->has_multi_netif) ? 1U : 0U;
#else
    (void)st;
    st->tx_fast_direct = 0U;
#endif
}

/* Flush staged outgoing wire frames outside drain_bus and exercise frame_pool accounting. */
static void flush_tx_locked(fsa_host_stack_t *st, int64_t now_ms) {
    while (st->tx_out_count > 0U) {
        const fsa_host_frame_item_t *qit = &st->tx_out_q[st->tx_out_head];
        uint16_t local_len = qit->len;
        int64_t local_ts = qit->ts_ms;
        uint8_t local_data[FSA_HOST_MAX_FRAME_LEN];
#if FSA_HOST_TRACK_FRAME_POOL
        int pool_ok = 0;
#endif
        if (local_len > FSA_HOST_MAX_FRAME_LEN) local_len = FSA_HOST_MAX_FRAME_LEN;
        if (local_len > 0U) memcpy(local_data, qit->data, local_len);
        st->tx_out_head = (uint16_t)((st->tx_out_head + 1U) % FSA_HOST_TX_STAGING_CAP);
        st->tx_out_count--;
#if FSA_HOST_TRACK_FRAME_POOL
        if (tcpip_stack_pool_alloc(&st->sys, now_ms) == FSA_OK) {
            pool_ok = 1;
            st->stats.pool_alloc_ops++;
        }
#endif
        if (st->pcap) {
            (void)fsa_host_pcap_write(st->pcap, local_data, local_len, now_ms);
        }
        if (st->loopback_enabled && is_self_loopback_frame_locked(st, local_data, local_len)) {
            if (st->lo_count < FSA_HOST_LO_QUEUE_CAP) {
                uint16_t tail = (uint16_t)((st->lo_head + st->lo_count) % FSA_HOST_LO_QUEUE_CAP);
                st->lo_q[tail].len = local_len;
                st->lo_q[tail].ts_ms = local_ts;
                if (local_len > 0U) memcpy(st->lo_q[tail].data, local_data, local_len);
                st->lo_count++;
                st->loopback_frames++;
            }
        } else {
            int nif = select_egress_netif_locked(st, local_data, local_len);
            fsa_host_wire_tx_fn out_fn = st->tx_fn;
            void *out_ctx = st->tx_ctx;
            st->stats.wire_tx_frames++;
            st->stats.wire_tx_bytes += (uint64_t)local_len;
            if (nif >= 0) {
                if (nif != 0 && local_len >= 12U && !hr_is_zero_6(st->netifs[nif].mac)) {
                    memcpy(local_data + 6, st->netifs[nif].mac, 6U);
                }
                st->netifs[nif].tx_frames++;
                if (st->netifs[nif].tx_fn) {
                    out_fn = st->netifs[nif].tx_fn;
                    out_ctx = st->netifs[nif].tx_ctx;
                }
            }
            if (out_fn) {
                out_fn(out_ctx, local_data, local_len, now_ms);
            }
        }
#if FSA_HOST_TRACK_FRAME_POOL
        if (pool_ok && tcpip_stack_pool_free(&st->sys, now_ms) == FSA_OK) {
            st->stats.pool_free_ops++;
        }
#endif
    }
    if (!st->lo_draining && st->lo_count > 0U) {
        int guard = 0;
        st->lo_draining = 1;
        while (st->lo_count > 0U && guard < 64) {
            const fsa_host_frame_item_t *loq = &st->lo_q[st->lo_head];
            uint16_t lo_len = loq->len;
            uint8_t lo_data[FSA_HOST_MAX_FRAME_LEN];
            if (lo_len > FSA_HOST_MAX_FRAME_LEN) lo_len = FSA_HOST_MAX_FRAME_LEN;
            if (lo_len > 0U) memcpy(lo_data, loq->data, lo_len);
            st->lo_head = (uint16_t)((st->lo_head + 1U) % FSA_HOST_LO_QUEUE_CAP);
            st->lo_count--;
            (void)process_one_rx_locked(st, now_ms, lo_data, lo_len);
            guard++;
        }
        st->lo_draining = 0;
    }
}

static int process_one_rx_locked(fsa_host_stack_t *st, int64_t now_ms, const uint8_t *frame, uint16_t len) {
    int rc;
#if FSA_HOST_TRACK_FRAME_POOL
    int pool_ok = 0;
    if (tcpip_stack_pool_alloc(&st->sys, now_ms) == FSA_OK) {
        pool_ok = 1;
        st->stats.pool_alloc_ops++;
    }
#endif
    st->stats.wire_rx_frames++;
    st->stats.wire_rx_bytes += (uint64_t)len;
    rc = tcpip_stack_rx_frame(&st->sys, now_ms, frame, len);
#if FSA_HOST_TRACK_FRAME_POOL
    if (pool_ok && tcpip_stack_pool_free(&st->sys, now_ms) == FSA_OK) {
        st->stats.pool_free_ops++;
    }
#endif
    flush_tx_locked(st, now_ms);
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    dns_tcp_fallback_pump_locked(st, now_ms);
#endif
    return rc;
}

/* ---- Background actor loop (threaded OS port) ---- */

static void host_actor_entry(void *arg) {
    fsa_host_stack_t *st = (fsa_host_stack_t *)arg;
    host_lock(st);
    while (!st->actor_stop_req) {
        int64_t now_ms = resolve_now_ms(st, -1);
        while (st->rx_in_count > 0U) {
            fsa_host_frame_item_t f = st->rx_in_q[st->rx_in_head];
            st->rx_in_head = (uint16_t)((st->rx_in_head + 1U) % FSA_HOST_RX_MBOX_CAP);
            st->rx_in_count--;
            (void)process_one_rx_locked(st, now_ms, f.data, f.len);
        }
        (void)tcpip_stack_tick(&st->sys, now_ms);
        flush_tx_locked(st, now_ms);
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
        dns_tcp_fallback_pump_locked(st, now_ms);
#endif
        if (st->actor_stop_req || st->rx_in_count > 0U) continue;
        {
            int64_t due_ms = tcpip_stack_next_due_ms(&st->sys);
            int64_t wait_ms = 5;
            if (due_ms >= 0) {
                int64_t d = due_ms > now_ms ? (due_ms - now_ms) : 1;
                if (d < wait_ms) wait_ms = d;
            }
            fsa_os_wait_actor_locked(&st->os, (uint32_t)wait_ms);
        }
    }
    host_unlock(st);
}

/* ---- Lifecycle ---- */

fsa_host_stack_t *fsa_host_create(fsa_host_wire_tx_fn tx_fn, void *tx_ctx, fsa_host_pcap_t *pcap) {
    int sems = 0;
    int mboxes = 0;
    int i;
    fsa_host_stack_t *st = (fsa_host_stack_t *)calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->tx_fn = tx_fn;
    st->tx_ctx = tx_ctx;
    st->pcap = pcap;
    st->loopback_enabled = 1;
    update_tx_fast_direct(st);
    if (tcpip_stack_init(&st->sys, on_stack_output, st) != FSA_OK) {
        free(st);
        return NULL;
    }
    if (fsa_os_sync_init(&st->os, FSA_HOST_RX_MBOX_CAP, &sems, &mboxes) != 0) {
        (void)tcpip_stack_shutdown(&st->sys, 0);
        free(st);
        return NULL;
    }
    for (i = 0; i < sems; i++) (void)tcpip_stack_port_sem_alloc(&st->sys, 0);
    for (i = 0; i < mboxes; i++) (void)tcpip_stack_port_mbox_alloc(&st->sys, 0);
    st->os_sems = (uint8_t)sems;
    st->os_mboxes = (uint8_t)mboxes;
    return st;
}

int fsa_host_start_actor(fsa_host_stack_t *st, int64_t now_ms) {
    if (!st) return -1;
    if (!fsa_os_has_threads()) {
        (void)now_ms;
        return 0;
    }
    host_lock(st);
    if (st->actor_running) {
        host_unlock(st);
        return 0;
    }
    now_ms = resolve_now_ms(st, now_ms);
    st->actor_stop_req = 0;
    (void)tcpip_stack_port_thread_spawn(&st->sys, now_ms);
    st->actor_running = 1;
    host_unlock(st);
    if (fsa_os_thread_start(&st->os, host_actor_entry, st) != 0) {
        host_lock(st);
        st->actor_running = 0;
        (void)tcpip_stack_port_thread_join(&st->sys, now_ms);
        host_unlock(st);
        return -1;
    }
    return 0;
}

int fsa_host_stop_actor(fsa_host_stack_t *st, int64_t now_ms) {
    if (!st) return -1;
    if (!fsa_os_has_threads()) {
        (void)now_ms;
        return 0;
    }
    host_lock(st);
    if (!st->actor_running) {
        host_unlock(st);
        return 0;
    }
    st->actor_stop_req = 1;
    fsa_os_notify_actor(&st->os);
    host_unlock(st);
    fsa_os_thread_join(&st->os);
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    st->actor_running = 0;
    (void)tcpip_stack_port_thread_join(&st->sys, now_ms);
    host_unlock(st);
    return 0;
}

void fsa_host_destroy(fsa_host_stack_t *st, int64_t now_ms) {
    int i;
    if (!st) return;
    (void)fsa_host_stop_actor(st, now_ms);
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    for (i = 0; i < (int)st->os_mboxes; i++) (void)tcpip_stack_port_mbox_free(&st->sys, now_ms);
    for (i = 0; i < (int)st->os_sems; i++) (void)tcpip_stack_port_sem_free(&st->sys, now_ms);
    (void)tcpip_stack_shutdown(&st->sys, now_ms);
    host_unlock(st);
    fsa_os_sync_deinit(&st->os);
    free(st);
}

/* ---- Inspection ---- */

const tcpip_stack_system_t *fsa_host_raw_system_unsafe(const fsa_host_stack_t *st) {
    return st ? &st->sys : NULL;
}

void fsa_host_get_stats(fsa_host_stack_t *st, fsa_host_stats_t *out) {
    if (!st || !out) return;
    host_lock(st);
    *out = st->stats;
    host_unlock(st);
}

void fsa_host_get_arch_snapshot(fsa_host_stack_t *st,
                                int *port_state, int64_t *sem_live, int64_t *mbox_live, int64_t *threads_live,
                                int *pool_state, int64_t *pool_free, int64_t *pool_used,
                                int *actor_state, int64_t *actor_q_depth, int64_t *actor_dispatched) {
    if (!st) return;
    host_lock(st);
    if (port_state) *port_state = tcpip_stack_get_sys_port_state(&st->sys, 0);
    if (sem_live) *sem_live = tcpip_stack_get_sys_port_var_int(&st->sys, 0, FSA_SYS_PORT_SVAR_SEM_LIVE);
    if (mbox_live) *mbox_live = tcpip_stack_get_sys_port_var_int(&st->sys, 0, FSA_SYS_PORT_SVAR_MBOX_LIVE);
    if (threads_live) *threads_live = tcpip_stack_get_sys_port_var_int(&st->sys, 0, FSA_SYS_PORT_SVAR_THREADS_LIVE);
    if (pool_state) *pool_state = tcpip_stack_get_frame_pool_state(&st->sys, 0);
    if (pool_free) *pool_free = tcpip_stack_get_frame_pool_var_int(&st->sys, 0, FSA_FRAME_POOL_SVAR_FREE_SLOTS);
    if (pool_used) *pool_used = tcpip_stack_get_frame_pool_var_int(&st->sys, 0, FSA_FRAME_POOL_SVAR_USED_SLOTS);
    if (actor_state) *actor_state = tcpip_stack_get_stack_actor_state(&st->sys, 0);
    if (actor_q_depth) *actor_q_depth = tcpip_stack_get_stack_actor_var_int(&st->sys, 0, FSA_STACK_ACTOR_SVAR_Q_DEPTH);
    if (actor_dispatched) *actor_dispatched = tcpip_stack_get_stack_actor_var_int(&st->sys, 0, FSA_STACK_ACTOR_SVAR_DISPATCHED_TOTAL);
    host_unlock(st);
}

void fsa_host_get_if_config(fsa_host_stack_t *st,
                            uint8_t ip_out[4], uint8_t mask_out[4], uint8_t gw_out[4], uint8_t dns_out[4]) {
    if (!st) return;
    host_lock(st);
    if (ip_out) {
        memset(ip_out, 0, 4);
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, ip_out, 4);
    }
    if (mask_out) {
        memset(mask_out, 0, 4);
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_NETMASK, mask_out, 4);
    }
    if (gw_out) {
        memset(gw_out, 0, 4);
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_GATEWAY, gw_out, 4);
    }
    if (dns_out) {
        memset(dns_out, 0, 4);
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_DNS_IP, dns_out, 4);
        if (hr_is_zero_4(dns_out) && !hr_is_zero_4(st->dns4_override)) {
            memcpy(dns_out, st->dns4_override, 4U);
        }
    }
    host_unlock(st);
}

uint16_t fsa_host_get_if_mtu(fsa_host_stack_t *st) {
    int64_t mtu;
    if (!st) return 0U;
    host_lock(st);
    mtu = tcpip_stack_get_eth_ipv4_icmp_var_int(&st->sys, 0, FSA_ETH_IP_SVAR_MTU);
    host_unlock(st);
    return (mtu > 0 && mtu <= 65535) ? (uint16_t)mtu : 0U;
}

/* ---- Interface, RX, Timers ---- */

int fsa_host_init_if(fsa_host_stack_t *st, int64_t now_ms,
                     const uint8_t ip[4], const uint8_t mask[4], const uint8_t gw[4],
                     const uint8_t mac[6], uint16_t mtu) {
    int rc;
    if (!st || !ip || !mask || !gw || !mac) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_init_if(&st->sys, now_ms, ip, 4U, mask, 4U, gw, 4U, mac, 6U, (int64_t)mtu);
    if (rc == FSA_OK) {
        fsa_host_netif_t *nf = &st->netifs[0];
        nf->used = 1;
        (void)snprintf(nf->name, sizeof(nf->name), "eth0");
        memcpy(nf->ip4, ip, 4U);
        memcpy(nf->mask4, mask, 4U);
        memcpy(nf->gw4, gw, 4U);
        nf->prefix_len4 = hr_prefix_len_from_mask4(mask);
        memcpy(nf->mac, mac, 6U);
        nf->mtu = mtu;
        nf->tx_fn = st->tx_fn;
        nf->tx_ctx = st->tx_ctx;
        st->lo_arp_seeded = 0;
    }
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_is_actor_running(fsa_host_stack_t *st) {
    int running;
    if (!st) return 0;
    host_lock(st);
    running = st->actor_running;
    host_unlock(st);
    return running;
}

int fsa_host_wait_event(fsa_host_stack_t *st, uint32_t timeout_ms) {
    if (!st) return -1;
    if (!fsa_os_has_threads() || timeout_ms == 0U) {
        return 0;
    }
    host_lock(st);
    if (st->actor_running) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        (void)fsa_os_wait_app_until(&st->os, &dl);
    }
    host_unlock(st);
    return 0;
}

int fsa_host_tcp_poll_events(fsa_host_stack_t *st, int slot, int listening) {
    int ev = 0;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return 0;
    host_lock(st);
    {
        const fsa_host_tcp_slot_t *ts = &st->tcp_slots[slot];
        if (listening) {
            if (ts->accept_count > 0U) ev |= 0x01;
        } else {
            if (ts->rx_len > 0U || ts->peer_eof || ts->closed) ev |= 0x01;
            if (ts->connected && !ts->closed) {
                uint32_t snd_cap = (uint32_t)fsa_tcp_bvar_cap(FSA_TCP_BVAR_SND_BUF);
                uint16_t cur_blen = st->sys.m_tcp_connection[slot].blen[FSA_TCP_BVAR_SND_BUF];
                if ((uint32_t)cur_blen < snd_cap) ev |= 0x04;
            }
            if (ts->peer_eof || ts->closed) ev |= 0x10;
        }
    }
    host_unlock(st);
    return ev;
}

int fsa_host_udp_poll_events(fsa_host_stack_t *st, int slot) {
    int ev = 0;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT) return 0;
    host_lock(st);
    if (st->udp_slots[slot].reserved) {
        if (st->udp_slots[slot].count > 0U) ev |= 0x01;
        ev |= 0x04;
    }
    host_unlock(st);
    return ev;
}

int fsa_host_raw_poll_events(fsa_host_stack_t *st, int handle) {
    int ev = 0;
    if (!st || handle < 0 || handle >= (int)FSA_HOST_RAW_CAP) return 0;
    host_lock(st);
    if (st->raw_slots[handle].used) {
        if (st->raw_slots[handle].count > 0U) ev |= 0x01;
        ev |= 0x04;
    }
    host_unlock(st);
    return ev;
}

int fsa_host_set_loopback(fsa_host_stack_t *st, int enabled) {
    if (!st) return -1;
    host_lock(st);
    st->loopback_enabled = enabled ? 1 : 0;
    update_tx_fast_direct(st);
    host_unlock(st);
    return 0;
}

uint64_t fsa_host_get_loopback_frames(fsa_host_stack_t *st) {
    uint64_t cnt;
    if (!st) return 0ULL;
    host_lock(st);
    cnt = st->loopback_frames;
    host_unlock(st);
    return cnt;
}

int fsa_host_netif_add(fsa_host_stack_t *st, int64_t now_ms, const char *name,
                       const uint8_t ip4[4], const uint8_t mask4[4], const uint8_t gw4[4],
                       const uint8_t ip6[16], uint8_t plen6, const uint8_t gw6[16],
                       const uint8_t mac[6], uint16_t mtu,
                       fsa_host_wire_tx_fn tx_fn, void *tx_ctx) {
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    int idx = -1;
    int i;
    if (!st || !mac || mtu < 256U) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
        if (!st->netifs[i].used) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        host_unlock(st);
        return -1;
    }
    {
        fsa_host_netif_t *nf = &st->netifs[idx];
        memset(nf, 0, sizeof(*nf));
        nf->used = 1;
        (void)snprintf(nf->name, sizeof(nf->name), "%s", (name && name[0]) ? name : "netif");
        if (ip4) memcpy(nf->ip4, ip4, 4U);
        if (mask4) {
            memcpy(nf->mask4, mask4, 4U);
            nf->prefix_len4 = hr_prefix_len_from_mask4(mask4);
        }
        if (gw4) memcpy(nf->gw4, gw4, 4U);
        if (ip6) memcpy(nf->ip6, ip6, 16U);
        nf->plen6 = plen6;
        if (gw6) memcpy(nf->gw6, gw6, 16U);
        memcpy(nf->mac, mac, 6U);
        nf->mtu = mtu;
        nf->tx_fn = tx_fn ? tx_fn : st->tx_fn;
        nf->tx_ctx = tx_fn ? tx_ctx : st->tx_ctx;
        if (idx > 0 || (tx_fn && (tx_fn != st->tx_fn || tx_ctx != st->tx_ctx))) {
            st->has_multi_netif = 1U;
            update_tx_fast_direct(st);
        }

        if (idx == 0) {
            const uint8_t def_mask[4] = {255, 255, 255, 0};
            (void)tcpip_stack_init_if(&st->sys, now_ms,
                                      ip4 ? ip4 : zero4, 4U,
                                      mask4 ? mask4 : def_mask, 4U,
                                      gw4 ? gw4 : zero4, 4U,
                                      mac, 6U, (int64_t)mtu);
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
            if (ip6 && !hr_is_zero_16(ip6)) {
                static const uint8_t z16[16] = {0};
                (void)tcpip_stack_init_if6(&st->sys, now_ms, ip6, 16U, (int64_t)plen6,
                                           gw6 ? gw6 : z16, 16U, mac, 6U, (int64_t)mtu);
            }
#endif
        } else {
            if (ip4 && mask4 && !hr_is_zero_4(ip4)) {
                uint8_t net4[4];
                for (i = 0; i < 4; i++) net4[i] = (uint8_t)(ip4[i] & mask4[i]);
                (void)tcpip_stack_add_route(&st->sys, now_ms, net4, 4U, mask4, 4U,
                                            zero4, 4U, (int64_t)nf->prefix_len4);
            }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
            if (ip6 && plen6 > 0U && !hr_is_zero_16(ip6)) {
                static const uint8_t z16[16] = {0};
                uint8_t net6[16];
                uint8_t full = (uint8_t)(plen6 / 8U);
                uint8_t rem = (uint8_t)(plen6 % 8U);
                memset(net6, 0, sizeof(net6));
                if (full > 0U && full <= 16U) memcpy(net6, ip6, full);
                if (rem > 0U && full < 16U) {
                    net6[full] = (uint8_t)(ip6[full] & (uint8_t)(0xFFU << (8U - rem)));
                }
                (void)tcpip_stack_add_route6(&st->sys, now_ms, net6, 16U, (int64_t)plen6, z16, 16U);
            }
#endif
        }
    }
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return idx;
}

int fsa_host_netif_set_default(fsa_host_stack_t *st, int if_idx) {
    if (!st || if_idx < 0 || if_idx >= (int)FSA_HOST_MAX_NETIFS) return -1;
    host_lock(st);
    if (!st->netifs[if_idx].used) {
        host_unlock(st);
        return -1;
    }
    st->default_netif = if_idx;
    host_unlock(st);
    return 0;
}

int fsa_host_netif_count(fsa_host_stack_t *st) {
    int cnt = 0;
    int i;
    if (!st) return 0;
    host_lock(st);
    for (i = 0; i < (int)FSA_HOST_MAX_NETIFS; i++) {
        if (st->netifs[i].used) cnt++;
    }
    host_unlock(st);
    return cnt;
}

int fsa_host_netif_get(fsa_host_stack_t *st, int if_idx, fsa_host_netif_t *out) {
    if (!st || if_idx < 0 || if_idx >= (int)FSA_HOST_MAX_NETIFS || !out) return -1;
    host_lock(st);
    if (!st->netifs[if_idx].used) {
        host_unlock(st);
        return -1;
    }
    *out = st->netifs[if_idx];
    host_unlock(st);
    return 0;
}

int fsa_host_netif_input(fsa_host_stack_t *st, int if_idx, int64_t now_ms,
                         const uint8_t *frame, uint16_t len) {
    int rc = 0;
    if (!st || if_idx < 0 || if_idx >= (int)FSA_HOST_MAX_NETIFS ||
        !frame || len == 0U || len > FSA_HOST_MAX_FRAME_LEN) {
        return -1;
    }
    host_lock(st);
    if (!st->netifs[if_idx].used) {
        host_unlock(st);
        return -1;
    }
    now_ms = resolve_now_ms(st, now_ms);
    st->netifs[if_idx].rx_frames++;
    if (st->actor_running) {
        if (st->rx_in_count < FSA_HOST_RX_MBOX_CAP) {
            uint16_t tail = (uint16_t)((st->rx_in_head + st->rx_in_count) % FSA_HOST_RX_MBOX_CAP);
            st->rx_in_q[tail].len = len;
            st->rx_in_q[tail].ts_ms = now_ms;
            memcpy(st->rx_in_q[tail].data, frame, len);
            st->rx_in_count++;
            host_notify_actor(st);
        } else {
            rc = -1;
        }
    } else {
        rc = process_one_rx_locked(st, now_ms, frame, len);
    }
    host_unlock(st);
    return rc;
}

int fsa_host_send_garp(fsa_host_stack_t *st, int64_t now_ms) {
    int rc;
    if (!st) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_send_garp(&st->sys, now_ms);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_add_route(fsa_host_stack_t *st, int64_t now_ms,
                       const uint8_t net[4], const uint8_t mask[4], const uint8_t gw[4], uint8_t prefix_len) {
    int rc;
    if (!st || !net || !mask || !gw || prefix_len > 32U) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_add_route(&st->sys, now_ms, net, 4U, mask, 4U, gw, 4U, (int64_t)prefix_len);
    host_unlock(st);
    return rc;
}

int fsa_host_mcast_join(fsa_host_stack_t *st, int64_t now_ms, const uint8_t group_ip[4]) {
    if (!st || !group_ip) return -1;
#if TCPIP_STACK_ENABLE_IGMPV2_HOST
    int slot;
    int rc;
    uint8_t local_ip[4] = {0, 0, 0, 0};
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local_ip, 4U);
    slot = tcpip_stack_alloc_igmpv2_host(&st->sys);
    if (slot < 0) {
        host_unlock(st);
        return -1;
    }
    rc = tcpip_stack_mcast_join(&st->sys, now_ms, slot, (int64_t)slot, local_ip, 4U, group_ip, 4U);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return (rc == FSA_OK) ? slot : (rc < 0 ? rc : -1);
#else
    (void)now_ms;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_mcast_leave(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    if (!st || slot < 0) return -1;
#if TCPIP_STACK_ENABLE_IGMPV2_HOST
    int rc;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_mcast_leave(&st->sys, now_ms, slot);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)now_ms;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_input_frame(fsa_host_stack_t *st, int64_t now_ms, const uint8_t *frame, uint16_t len) {
    int rc = 0;
    if (!st || !frame || len == 0U || len > FSA_HOST_MAX_FRAME_LEN) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->actor_running) {
        if (st->rx_in_count < FSA_HOST_RX_MBOX_CAP) {
            uint16_t tail = (uint16_t)((st->rx_in_head + st->rx_in_count) % FSA_HOST_RX_MBOX_CAP);
            st->rx_in_q[tail].len = len;
            st->rx_in_q[tail].ts_ms = now_ms;
            memcpy(st->rx_in_q[tail].data, frame, len);
            st->rx_in_count++;
            host_notify_actor(st);
        } else {
            rc = -1;
        }
    } else {
        rc = process_one_rx_locked(st, now_ms, frame, len);
    }
    host_unlock(st);
    return rc;
}

int fsa_host_tick(fsa_host_stack_t *st, int64_t now_ms) {
    int rc;
    if (!st) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_tick(&st->sys, now_ms);
    flush_tx_locked(st, now_ms);
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    dns_tcp_fallback_pump_locked(st, now_ms);
#endif
    host_unlock(st);
    return rc;
}

int64_t fsa_host_next_due_ms(fsa_host_stack_t *st) {
    int64_t due;
    if (!st) return -1;
    host_lock(st);
    due = tcpip_stack_next_due_ms(&st->sys);
    host_unlock(st);
    return due;
}

void fsa_host_get_if6_config(fsa_host_stack_t *st,
                             uint8_t ll_out[16], uint8_t gua_out[16], uint8_t gw_out[16],
                             uint8_t dns_out[16], int *dad_state_out, uint16_t *mtu6_out) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (!st) return;
    host_lock(st);
    if (ll_out) {
        memset(ll_out, 0, 16);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll_out, 16);
    }
    if (gua_out) {
        memset(gua_out, 0, 16);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua_out, 16);
    }
    if (gw_out) {
        memset(gw_out, 0, 16);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GATEWAY6, gw_out, 16);
    }
    if (dns_out) {
        memset(dns_out, 0, 16);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_DNS_IP6, dns_out, 16);
    }
    if (dad_state_out) {
        *dad_state_out = (int)tcpip_stack_get_ipv6_icmpv6_var_int(&st->sys, 0, FSA_IP6_SVAR_DAD_STATE);
    }
    if (mtu6_out) {
        *mtu6_out = (uint16_t)tcpip_stack_get_ipv6_icmpv6_var_int(&st->sys, 0, FSA_IP6_SVAR_MTU6);
    }
    host_unlock(st);
#else
    (void)st;
    if (ll_out) memset(ll_out, 0, 16);
    if (gua_out) memset(gua_out, 0, 16);
    if (gw_out) memset(gw_out, 0, 16);
    if (dns_out) memset(dns_out, 0, 16);
    if (dad_state_out) *dad_state_out = 0;
    if (mtu6_out) *mtu6_out = 0;
#endif
}

void fsa_host_get_if6_gua2(fsa_host_stack_t *st, uint8_t gua2_out[16], int *gua_state_out, int *gua2_state_out) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (!st) return;
    host_lock(st);
    if (gua2_out) {
        memset(gua2_out, 0, 16);
        (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA2_IP, gua2_out, 16);
    }
    if (gua_state_out) {
        *gua_state_out = (int)tcpip_stack_get_ipv6_icmpv6_var_int(&st->sys, 0, FSA_IP6_SVAR_GUA_STATE);
    }
    if (gua2_state_out) {
        *gua2_state_out = (int)tcpip_stack_get_ipv6_icmpv6_var_int(&st->sys, 0, FSA_IP6_SVAR_GUA2_STATE);
    }
    host_unlock(st);
#else
    (void)st;
    if (gua2_out) memset(gua2_out, 0, 16);
    if (gua_state_out) *gua_state_out = 0;
    if (gua2_state_out) *gua2_state_out = 0;
#endif
}

int fsa_host_mcast6_join(fsa_host_stack_t *st, int64_t now_ms, const uint8_t group_ip[16]) {
    if (!st || !group_ip) return -1;
#if TCPIP_STACK_ENABLE_MLDV2_HOST && TCPIP_STACK_ENABLE_IPV6_ICMPV6
    int slot, rc;
    uint8_t local_ip[16] = {0};
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, local_ip, 16U);
    slot = tcpip_stack_alloc_mldv2_host(&st->sys);
    if (slot < 0) {
        host_unlock(st);
        return -1;
    }
    rc = tcpip_stack_mcast6_join(&st->sys, now_ms, slot, (int64_t)slot, local_ip, 16U, group_ip, 16U);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return (rc == FSA_OK) ? slot : (rc < 0 ? rc : -1);
#else
    (void)now_ms;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_mcast6_leave(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    if (!st || slot < 0) return -1;
#if TCPIP_STACK_ENABLE_MLDV2_HOST
    int rc;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_mcast6_leave(&st->sys, now_ms, slot);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)now_ms;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_set_ip_ttl(fsa_host_stack_t *st, uint8_t ttl) {
    int rc;
    int64_t now_ms;
    if (!st || ttl == 0U) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, st->last_now_ms);
    rc = tcpip_stack_eth_set_ttl(&st->sys, now_ms, (int64_t)ttl);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
}

int fsa_host_set_ipv6_hlim(fsa_host_stack_t *st, uint8_t hlim) {
    if (!st || hlim == 0U) return -1;
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    int rc;
    int64_t now_ms;
    host_lock(st);
    now_ms = resolve_now_ms(st, st->last_now_ms);
    rc = tcpip_stack_ip6_set_hlim(&st->sys, now_ms, (int64_t)hlim);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
#else
    (void)hlim;
    return -1;
#endif
}

int fsa_host_set_dns4(fsa_host_stack_t *st, const uint8_t dns_ip[4]) {
    if (!st || !dns_ip) return -1;
    host_lock(st);
    memcpy(st->dns4_override, dns_ip, 4U);
    host_unlock(st);
    return 0;
}

int fsa_host_dhcp6_start(fsa_host_stack_t *st, int64_t now_ms, const uint8_t mac[6],
                         const uint8_t ll_ip[16], int stateful, uint32_t xid) {
    if (!st || !mac || !ll_ip) return -1;
#if TCPIP_STACK_ENABLE_DHCPV6_CLIENT
    int rc;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->dhcp6, 0, sizeof(st->dhcp6));
    rc = tcpip_stack_dhcp6_start(&st->sys, now_ms, mac, 6U, ll_ip, 16U, stateful ? 1 : 0, (int64_t)xid);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)now_ms; (void)stateful; (void)xid;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_dhcp6_release(fsa_host_stack_t *st, int64_t now_ms) {
    if (!st) return -1;
#if TCPIP_STACK_ENABLE_DHCPV6_CLIENT
    int rc;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_dhcp6_release(&st->sys, now_ms);
    memset(&st->dhcp6, 0, sizeof(st->dhcp6));
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)now_ms;
    return -FSA_ERR_UNCOVERED;
#endif
}

int fsa_host_dhcp6_poll(fsa_host_stack_t *st, fsa_host_dhcp6_info_t *out) {
#if TCPIP_STACK_ENABLE_DHCPV6_CLIENT
    int bound;
    if (!st) return 0;
    host_lock(st);
    bound = st->dhcp6.bound;
    if (out) *out = st->dhcp6;
    host_unlock(st);
    return bound;
#else
    (void)st;
    if (out) memset(out, 0, sizeof(*out));
    return 0;
#endif
}

int fsa_host_ipv6_poll(fsa_host_stack_t *st, fsa_host_ipv6_info_t *out) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    int bound;
    if (!st) return 0;
    host_lock(st);
    bound = st->ipv6.bound;
    if (out) *out = st->ipv6;
    host_unlock(st);
    return bound;
#else
    (void)st;
    if (out) memset(out, 0, sizeof(*out));
    return 0;
#endif
}

int fsa_host_init_if6(fsa_host_stack_t *st, int64_t now_ms,
                      const uint8_t ip6[16], uint8_t plen, const uint8_t gw6[16],
                      const uint8_t mac[6], uint16_t mtu) {
    static const uint8_t zeros16[16] = {0};
    int rc;
    if (!st || !mac) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_init_if6(&st->sys, now_ms,
                              ip6 ? ip6 : zeros16, 16U, (int64_t)plen,
                              gw6 ? gw6 : zeros16, 16U, mac, 6U, (int64_t)mtu);
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (rc == FSA_OK) {
        fsa_host_netif_t *nf = &st->netifs[0];
        if (!nf->used) {
            nf->used = 1;
            (void)snprintf(nf->name, sizeof(nf->name), "eth0");
            nf->tx_fn = st->tx_fn;
            nf->tx_ctx = st->tx_ctx;
        }
        memcpy(nf->ip6, ip6 ? ip6 : zeros16, 16U);
        nf->plen6 = plen;
        memcpy(nf->gw6, gw6 ? gw6 : zeros16, 16U);
        if (hr_is_zero_6(nf->mac)) memcpy(nf->mac, mac, 6U);
        if (nf->mtu == 0U) nf->mtu = mtu;
        st->lo_ndp_seeded = 0;
    }
#endif
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_slaac_start(fsa_host_stack_t *st, int64_t now_ms, const uint8_t mac[6]) {
    int rc;
    if (!st || !mac) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    memset(&st->ipv6, 0, sizeof(st->ipv6));
#endif
    rc = tcpip_stack_slaac_start(&st->sys, now_ms, mac, 6U);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_add_route6(fsa_host_stack_t *st, int64_t now_ms,
                        const uint8_t net[16], uint8_t plen, const uint8_t gw[16]) {
    static const uint8_t zeros16[16] = {0};
    int rc;
    if (!st || !net) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_add_route6(&st->sys, now_ms, net, 16U, (int64_t)plen, gw ? gw : zeros16, 16U);
    host_unlock(st);
    return rc;
}

int fsa_host_mcast6_set(fsa_host_stack_t *st, int64_t now_ms,
                        int slot, int active, const uint8_t group_ip[16]) {
    int rc;
    if (!st || !group_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_mcast6_set(&st->sys, now_ms, (int64_t)slot, (int64_t)active, group_ip, 16U);
    host_unlock(st);
    return rc;
}

int fsa_host_set_dns6(fsa_host_stack_t *st, int64_t now_ms, const uint8_t dns_ip[16]) {
    int rc;
    if (!st || !dns_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_set_dns6(&st->sys, now_ms, dns_ip, 16U);
    host_unlock(st);
    return rc;
}

int fsa_host_tx_ip(fsa_host_stack_t *st, int64_t now_ms,
                   const uint8_t src_ip[4], const uint8_t dst_ip[4],
                   uint8_t proto, const uint8_t *payload, uint16_t len) {
    uint8_t s4[4], d4[4], local4[4];
    int rc, is_lo = 0;
    if (!st || !src_ip || !dst_ip || (!payload && len > 0U)) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled) {
        is_lo = lo_resolve_ip4_locked(st, dst_ip, d4);
        if (hr_is_zero_4(src_ip) && is_lo) {
            memcpy(s4, d4, 4U);
        } else {
            (void)lo_resolve_ip4_locked(st, src_ip, s4);
        }
        memset(local4, 0, sizeof(local4));
        (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local4, 4U);
        if (is_lo || (!hr_is_zero_4(local4) && memcmp(d4, local4, 4U) == 0)) {
            lo_ensure_neigh4_locked(st, now_ms, d4);
        }
    } else {
        memcpy(s4, src_ip, 4U);
        memcpy(d4, dst_ip, 4U);
    }
    rc = tcpip_stack_tx_ip(&st->sys, now_ms, s4, 4U, d4, 4U, (int64_t)proto, payload, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_tx_ip6(fsa_host_stack_t *st, int64_t now_ms,
                    const uint8_t src_ip[16], const uint8_t dst_ip[16],
                    uint8_t proto, const uint8_t *payload, uint16_t len) {
    static const uint8_t zeros16[16] = {0};
    uint8_t s6[16], d6[16];
    int rc;
    if (!st || !dst_ip || (!payload && len > 0U)) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (st->loopback_enabled) {
        int is_lo = lo_resolve_ip6_locked(st, now_ms, dst_ip, d6);
        if (src_ip) {
            (void)lo_resolve_ip6_locked(st, now_ms, src_ip, s6);
        } else {
            memcpy(s6, is_lo ? d6 : zeros16, 16U);
        }
        {
            uint8_t ll[16], gua[16];
            memset(ll, 0, sizeof(ll));
            memset(gua, 0, sizeof(gua));
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
            if (is_lo ||
                (!hr_is_zero_16(ll) && memcmp(d6, ll, 16U) == 0) ||
                (!hr_is_zero_16(gua) && memcmp(d6, gua, 16U) == 0)) {
                lo_ensure_neigh6_locked(st, now_ms, d6);
            }
        }
    } else
#endif
    {
        memcpy(s6, src_ip ? src_ip : zeros16, 16U);
        memcpy(d6, dst_ip, 16U);
    }
    rc = tcpip_stack_tx_ip6(&st->sys, now_ms,
                            s6, 16U, d6, 16U,
                            (int64_t)proto, payload, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

/* ---- UDP API ---- */

int fsa_host_udp_open(fsa_host_stack_t *st) {
    int slot = -1, i;
    if (!st) return -1;
    host_lock(st);
    for (i = 0; i < TCPIP_STACK_CAP_UDP_ENDPOINT; i++) {
        if (tcpip_stack_get_udp_endpoint_state(&st->sys, i) == FSA_UDP_STATE_UNBOUND &&
            !st->udp_slots[i].reserved) {
            memset(&st->udp_slots[i], 0, sizeof(st->udp_slots[i]));
            st->udp_slots[i].reserved = 1;
            slot = i;
            break;
        }
    }
    host_unlock(st);
    return slot;
}

static int udp_bind_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                        const uint8_t *ip, uint16_t ip_len, uint16_t local_port) {
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    uint8_t resolved[16];
    const uint8_t *use_ip = ip ? ip : zero4;
    uint16_t use_len = ip ? ip_len : 0U;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled && ip) {
        if (ip_len == 4U && hr_is_loopback_ip4(ip)) {
            (void)lo_resolve_ip4_locked(st, ip, resolved);
            use_ip = resolved;
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U && hr_is_loopback_ip6(ip)) {
            (void)lo_resolve_ip6_locked(st, now_ms, ip, resolved);
            use_ip = resolved;
        }
#endif
    }
    rc = tcpip_stack_udp_bind(&st->sys, now_ms, slot, use_ip, use_len, (int64_t)local_port);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_udp_bind(fsa_host_stack_t *st, int64_t now_ms, int slot,
                      const uint8_t *local_ip_or_null, uint16_t local_port) {
    return udp_bind_len(st, now_ms, slot, local_ip_or_null, 4U, local_port);
}

int fsa_host_udp6_bind(fsa_host_stack_t *st, int64_t now_ms, int slot,
                       const uint8_t *local_ip16_or_null, uint16_t local_port) {
    return udp_bind_len(st, now_ms, slot, local_ip16_or_null, 16U, local_port);
}

static int udp_connect_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                           const uint8_t *remote_ip, uint16_t ip_len, uint16_t remote_port) {
    uint8_t resolved[16];
    const uint8_t *use_ip = remote_ip;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT || !remote_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled) {
        if (ip_len == 4U && hr_is_loopback_ip4(remote_ip)) {
            (void)lo_resolve_ip4_locked(st, remote_ip, resolved);
            lo_ensure_neigh4_locked(st, now_ms, resolved);
            use_ip = resolved;
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U && hr_is_loopback_ip6(remote_ip)) {
            (void)lo_resolve_ip6_locked(st, now_ms, remote_ip, resolved);
            lo_ensure_neigh6_locked(st, now_ms, resolved);
            use_ip = resolved;
        }
#endif
    }
    rc = tcpip_stack_udp_connect(&st->sys, now_ms, slot, use_ip, ip_len, (int64_t)remote_port);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_udp_connect(fsa_host_stack_t *st, int64_t now_ms, int slot,
                         const uint8_t remote_ip[4], uint16_t remote_port) {
    return udp_connect_len(st, now_ms, slot, remote_ip, 4U, remote_port);
}

int fsa_host_udp6_connect(fsa_host_stack_t *st, int64_t now_ms, int slot,
                          const uint8_t remote_ip[16], uint16_t remote_port) {
    return udp_connect_len(st, now_ms, slot, remote_ip, 16U, remote_port);
}

static int udp_sendto_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                          const uint8_t *src_ip, const uint8_t *dst_ip, uint16_t ip_len,
                          uint16_t dst_port, const uint8_t *data, uint16_t len) {
    uint8_t s_res[16], d_res[16];
    const uint8_t *use_src = src_ip, *use_dst = dst_ip;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT || !src_ip || !dst_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled) {
        if (ip_len == 4U) {
            uint8_t local4[4];
            int is_lo = lo_resolve_ip4_locked(st, dst_ip, d_res);
            use_dst = d_res;
            if (hr_is_zero_4(src_ip) && is_lo) memcpy(s_res, d_res, 4U);
            else (void)lo_resolve_ip4_locked(st, src_ip, s_res);
            use_src = s_res;
            memset(local4, 0, sizeof(local4));
            (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local4, 4U);
            if (is_lo || (!hr_is_zero_4(local4) && memcmp(d_res, local4, 4U) == 0)) {
                lo_ensure_neigh4_locked(st, now_ms, d_res);
            }
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U) {
            uint8_t ll[16], gua[16];
            int is_lo = lo_resolve_ip6_locked(st, now_ms, dst_ip, d_res);
            use_dst = d_res;
            if (hr_is_zero_16(src_ip) && is_lo) memcpy(s_res, d_res, 16U);
            else (void)lo_resolve_ip6_locked(st, now_ms, src_ip, s_res);
            use_src = s_res;
            memset(ll, 0, sizeof(ll));
            memset(gua, 0, sizeof(gua));
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
            if (is_lo || (!hr_is_zero_16(ll) && memcmp(d_res, ll, 16U) == 0) ||
                (!hr_is_zero_16(gua) && memcmp(d_res, gua, 16U) == 0)) {
                lo_ensure_neigh6_locked(st, now_ms, d_res);
            }
        }
#endif
    }
    rc = tcpip_stack_udp_sendto(&st->sys, now_ms, slot, use_src, ip_len, use_dst, ip_len,
                                (int64_t)dst_port, data, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_udp_sendto(fsa_host_stack_t *st, int64_t now_ms, int slot,
                        const uint8_t src_ip[4], const uint8_t dst_ip[4], uint16_t dst_port,
                        const uint8_t *data, uint16_t len) {
    return udp_sendto_len(st, now_ms, slot, src_ip, dst_ip, 4U, dst_port, data, len);
}

int fsa_host_udp6_sendto(fsa_host_stack_t *st, int64_t now_ms, int slot,
                         const uint8_t src_ip[16], const uint8_t dst_ip[16], uint16_t dst_port,
                         const uint8_t *data, uint16_t len) {
    return udp_sendto_len(st, now_ms, slot, src_ip, dst_ip, 16U, dst_port, data, len);
}

static int udp_send_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                        const uint8_t *src_ip, uint16_t ip_len, const uint8_t *data, uint16_t len) {
    uint8_t s_res[16];
    const uint8_t *use_src = src_ip;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT || !src_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled) {
        if (ip_len == 4U && hr_is_loopback_ip4(src_ip)) {
            (void)lo_resolve_ip4_locked(st, src_ip, s_res);
            use_src = s_res;
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U && hr_is_loopback_ip6(src_ip)) {
            (void)lo_resolve_ip6_locked(st, now_ms, src_ip, s_res);
            use_src = s_res;
        }
#endif
    }
    rc = tcpip_stack_udp_send(&st->sys, now_ms, slot, use_src, ip_len, data, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_udp_send(fsa_host_stack_t *st, int64_t now_ms, int slot,
                      const uint8_t src_ip[4], const uint8_t *data, uint16_t len) {
    return udp_send_len(st, now_ms, slot, src_ip, 4U, data, len);
}

int fsa_host_udp6_send(fsa_host_stack_t *st, int64_t now_ms, int slot,
                       const uint8_t src_ip[16], const uint8_t *data, uint16_t len) {
    return udp_send_len(st, now_ms, slot, src_ip, 16U, data, len);
}

int fsa_host_udp_recv_flags(fsa_host_stack_t *st, int slot, fsa_host_udp_dgram_t *out, uint32_t timeout_ms, int peek) {
    int rc = -1;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT || !out) return -1;
    host_lock(st);
    if (st->udp_slots[slot].count == 0U && timeout_ms > 0U &&
        st->actor_running && fsa_os_has_threads()) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        while (st->udp_slots[slot].count == 0U) {
            if (fsa_os_wait_app_until(&st->os, &dl) != 0) break;
        }
    }
    if (st->udp_slots[slot].count > 0U) {
        fsa_host_udp_slot_t *us = &st->udp_slots[slot];
        const fsa_host_udp_dgram_t *src = &us->q[us->head];
        uint16_t dlen = src->len;
        if (dlen > FSA_HOST_UDP_MAX_PAYLOAD) dlen = FSA_HOST_UDP_MAX_PAYLOAD;
        memcpy(out->src_ip, src->src_ip, sizeof(out->src_ip));
        memcpy(out->src_ip6, src->src_ip6, sizeof(out->src_ip6));
        out->ip_len = src->ip_len;
        out->src_port = src->src_port;
        out->dst_port = src->dst_port;
        out->len = dlen;
        if (dlen > 0U) memcpy(out->data, src->data, dlen);
        if (!peek) {
            us->head = (uint16_t)((us->head + 1U) % FSA_HOST_UDP_QUEUE_CAP);
            us->count--;
        }
        rc = (int)dlen;
    }
    host_unlock(st);
    return rc;
}

int fsa_host_udp_recv(fsa_host_stack_t *st, int slot, fsa_host_udp_dgram_t *out, uint32_t timeout_ms) {
    return fsa_host_udp_recv_flags(st, slot, out, timeout_ms, 0);
}

int fsa_host_udp_setopt(fsa_host_stack_t *st, int64_t now_ms, int slot, int opt_id, int64_t opt_val) {
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_udp_setopt(&st->sys, now_ms, slot, (int64_t)opt_id, opt_val);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_udp_close(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_UDP_ENDPOINT) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_udp_close(&st->sys, now_ms, slot);
    memset(&st->udp_slots[slot], 0, sizeof(st->udp_slots[slot]));
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

/* ---- TCP API ---- */

int fsa_host_tcp_open(fsa_host_stack_t *st) {
    int slot = -1, i;
    if (!st) return -1;
    host_lock(st);
    for (i = 0; i < TCPIP_STACK_CAP_TCP_CONNECTION; i++) {
        if (tcpip_stack_get_tcp_connection_state(&st->sys, i) == FSA_TCP_STATE_CLOSED) {
            if (st->tcp_slots[i].closed) {
                st->tcp_slots[i].reserved = 0;
            }
            if (!st->tcp_slots[i].reserved) {
                memset(&st->tcp_slots[i], 0, sizeof(st->tcp_slots[i]));
                st->tcp_slots[i].reserved = 1;
                slot = i;
                break;
            }
        }
    }
    host_unlock(st);
    return slot;
}

int fsa_host_tcp_state(fsa_host_stack_t *st, int slot) {
    int state;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    state = tcpip_stack_get_tcp_connection_state(&st->sys, slot);
    host_unlock(st);
    return state;
}

static int tcp_listen_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                          const uint8_t *ip, uint16_t ip_len, uint16_t local_port) {
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    uint8_t resolved[16];
    const uint8_t *use_ip = ip ? ip : zero4;
    uint16_t use_len = ip ? ip_len : 0U;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->tcp_slots[slot], 0, sizeof(st->tcp_slots[slot]));
    st->tcp_slots[slot].reserved = 1;
    if (st->loopback_enabled && ip) {
        if (ip_len == 4U && hr_is_loopback_ip4(ip)) {
            (void)lo_resolve_ip4_locked(st, ip, resolved);
            use_ip = resolved;
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U && hr_is_loopback_ip6(ip)) {
            (void)lo_resolve_ip6_locked(st, now_ms, ip, resolved);
            use_ip = resolved;
        }
#endif
    }
    rc = tcpip_stack_tcp_listen(&st->sys, now_ms, slot, use_ip, use_len, (int64_t)local_port);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_tcp_listen(fsa_host_stack_t *st, int64_t now_ms, int slot,
                        const uint8_t *local_ip_or_null, uint16_t local_port) {
    return tcp_listen_len(st, now_ms, slot, local_ip_or_null, 4U, local_port);
}

int fsa_host_tcp6_listen(fsa_host_stack_t *st, int64_t now_ms, int slot,
                         const uint8_t *local_ip16_or_null, uint16_t local_port) {
    return tcp_listen_len(st, now_ms, slot, local_ip16_or_null, 16U, local_port);
}

int fsa_host_tcp_accept(fsa_host_stack_t *st, int listen_slot, fsa_host_accept_item_t *out, uint32_t timeout_ms) {
    int child = -1;
    if (!st || listen_slot < 0 || listen_slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    if (st->tcp_slots[listen_slot].accept_count == 0U && timeout_ms > 0U &&
        st->actor_running && fsa_os_has_threads()) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        while (st->tcp_slots[listen_slot].accept_count == 0U) {
            if (fsa_os_wait_app_until(&st->os, &dl) != 0) break;
        }
    }
    if (st->tcp_slots[listen_slot].accept_count > 0U) {
        fsa_host_tcp_slot_t *ls = &st->tcp_slots[listen_slot];
        fsa_host_accept_item_t item = ls->accept_q[ls->accept_head];
        ls->accept_head = (uint16_t)((ls->accept_head + 1U) % FSA_HOST_ACCEPT_CAP);
        ls->accept_count--;
        child = item.child_slot;
        if (out) *out = item;
    }
    host_unlock(st);
    return child;
}

static int tcp_connect_len(fsa_host_stack_t *st, int64_t now_ms, int slot,
                           const uint8_t *local_ip, uint16_t ip_len, uint16_t local_port,
                           const uint8_t *remote_ip, uint16_t remote_port, uint32_t iss) {
    uint8_t s_res[16], d_res[16];
    const uint8_t *use_local = local_ip, *use_remote = remote_ip;
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION || !local_ip || !remote_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->tcp_slots[slot], 0, sizeof(st->tcp_slots[slot]));
    st->tcp_slots[slot].reserved = 1;
    if (st->loopback_enabled) {
        if (ip_len == 4U) {
            uint8_t local4[4];
            int is_lo = lo_resolve_ip4_locked(st, remote_ip, d_res);
            use_remote = d_res;
            if (hr_is_zero_4(local_ip) && is_lo) memcpy(s_res, d_res, 4U);
            else (void)lo_resolve_ip4_locked(st, local_ip, s_res);
            use_local = s_res;
            memset(local4, 0, sizeof(local4));
            (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local4, 4U);
            if (is_lo || (!hr_is_zero_4(local4) && memcmp(d_res, local4, 4U) == 0)) {
                lo_ensure_neigh4_locked(st, now_ms, d_res);
            }
        }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        else if (ip_len == 16U) {
            uint8_t ll[16], gua[16];
            int is_lo = lo_resolve_ip6_locked(st, now_ms, remote_ip, d_res);
            use_remote = d_res;
            if (hr_is_zero_16(local_ip) && is_lo) memcpy(s_res, d_res, 16U);
            else (void)lo_resolve_ip6_locked(st, now_ms, local_ip, s_res);
            use_local = s_res;
            memset(ll, 0, sizeof(ll));
            memset(gua, 0, sizeof(gua));
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16U);
            (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16U);
            if (is_lo || (!hr_is_zero_16(ll) && memcmp(d_res, ll, 16U) == 0) ||
                (!hr_is_zero_16(gua) && memcmp(d_res, gua, 16U) == 0)) {
                lo_ensure_neigh6_locked(st, now_ms, d_res);
            }
        }
#endif
    }
    rc = tcpip_stack_tcp_connect(&st->sys, now_ms, slot, use_local, ip_len, (int64_t)local_port,
                                 use_remote, ip_len, (int64_t)remote_port, iss);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_tcp_connect(fsa_host_stack_t *st, int64_t now_ms, int slot,
                         const uint8_t local_ip[4], uint16_t local_port,
                         const uint8_t remote_ip[4], uint16_t remote_port, uint32_t iss) {
    return tcp_connect_len(st, now_ms, slot, local_ip, 4U, local_port, remote_ip, remote_port, iss);
}

int fsa_host_tcp6_connect(fsa_host_stack_t *st, int64_t now_ms, int slot,
                          const uint8_t local_ip[16], uint16_t local_port,
                          const uint8_t remote_ip[16], uint16_t remote_port, uint32_t iss) {
    return tcp_connect_len(st, now_ms, slot, local_ip, 16U, local_port, remote_ip, remote_port, iss);
}

int fsa_host_tcp_is_connected(fsa_host_stack_t *st, int slot) {
    int conn;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return 0;
    host_lock(st);
    conn = st->tcp_slots[slot].connected;
    host_unlock(st);
    return conn;
}

int fsa_host_tcp_wait_connected(fsa_host_stack_t *st, int slot, uint32_t timeout_ms) {
    int ok = 0;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    if (!st->tcp_slots[slot].connected && !st->tcp_slots[slot].closed &&
        timeout_ms > 0U && st->actor_running && fsa_os_has_threads()) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        while (!st->tcp_slots[slot].connected && !st->tcp_slots[slot].closed) {
            if (fsa_os_wait_app_until(&st->os, &dl) != 0) break;
        }
    }
    ok = st->tcp_slots[slot].connected;
    host_unlock(st);
    return ok ? 0 : -1;
}

static void pump_tcp_slot_locked(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    int guard;
    for (guard = 0; guard < 8; guard++) {
        uint32_t una = (uint32_t)st->sys.m_tcp_connection[slot].v[FSA_TCP_SVAR_SND_UNA];
        uint32_t nxt = (uint32_t)st->sys.m_tcp_connection[slot].v[FSA_TCP_SVAR_SND_NXT];
        int64_t unsent = (int64_t)(uint32_t)(nxt - una);
        int64_t blen = (int64_t)st->sys.m_tcp_connection[slot].blen[FSA_TCP_BVAR_SND_BUF];
        int64_t swnd = st->sys.m_tcp_connection[slot].v[FSA_TCP_SVAR_SND_WND];
        int64_t cwnd = st->sys.m_tcp_connection[slot].v[FSA_TCP_SVAR_CWND];
        int64_t ew = swnd < cwnd ? swnd : cwnd;
        if (blen <= unsent || unsent >= ew) break;
        if (tcpip_stack_tcp_pump(&st->sys, now_ms, slot) != FSA_OK) break;
        flush_tx_locked(st, now_ms);
    }
}

int fsa_host_tcp_write(fsa_host_stack_t *st, int64_t now_ms, int slot, const uint8_t *data, uint32_t len) {
    uint32_t written = 0U;
    uint32_t snd_cap;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION || (!data && len > 0U)) return -1;
    if (len == 0U) return 0;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    snd_cap = (uint32_t)fsa_tcp_bvar_cap(FSA_TCP_BVAR_SND_BUF);
    {
        int64_t cfg_snd = st->sys.m_tcp_connection[slot].v[FSA_TCP_SVAR_CFG_SND_BUF_MAX];
        if (cfg_snd > 0 && (uint32_t)cfg_snd < snd_cap) {
            snd_cap = (uint32_t)cfg_snd;
        }
    }
    while (written < len) {
        uint16_t cur_blen = st->sys.m_tcp_connection[slot].blen[FSA_TCP_BVAR_SND_BUF];
        uint32_t avail = cur_blen < snd_cap ? (snd_cap - (uint32_t)cur_blen) : 0U;
        uint32_t chunk;
        if (avail == 0U) break;
        chunk = (len - written) < avail ? (len - written) : avail;
        if (chunk > 4096U) chunk = 4096U;
        if (tcpip_stack_tcp_send(&st->sys, now_ms, slot, data + written, (uint16_t)chunk) != FSA_OK) {
            if (written == 0U) {
                host_unlock(st);
                return -1;
            }
            break;
        }
        flush_tx_locked(st, now_ms);
        written += chunk;
    }
    if (written > 0U) {
        pump_tcp_slot_locked(st, now_ms, slot);
        flush_tx_locked(st, now_ms);
    }
    host_unlock(st);
    return (int)written;
}

int fsa_host_tcp_pump(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    pump_tcp_slot_locked(st, now_ms, slot);
    host_unlock(st);
    return 0;
}

int fsa_host_tcp_recv_flags(fsa_host_stack_t *st, int64_t now_ms, int slot,
                            uint8_t *dst, uint32_t cap, int *eof_out, uint32_t timeout_ms, int peek) {
    uint32_t take = 0U, first;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION || (!dst && cap > 0U)) return -1;
    host_lock(st);
    if (st->tcp_slots[slot].rx_len == 0U && !st->tcp_slots[slot].peer_eof &&
        !st->tcp_slots[slot].closed && timeout_ms > 0U &&
        st->actor_running && fsa_os_has_threads()) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        while (st->tcp_slots[slot].rx_len == 0U && !st->tcp_slots[slot].peer_eof && !st->tcp_slots[slot].closed) {
            if (fsa_os_wait_app_until(&st->os, &dl) != 0) break;
        }
    }
    {
        fsa_host_tcp_slot_t *ts = &st->tcp_slots[slot];
        take = ts->rx_len < cap ? ts->rx_len : cap;
        if (take > 0U) {
            first = (uint32_t)FSA_HOST_TCP_RX_BUF_CAP - ts->rx_head;
            if (first > take) first = take;
            memcpy(dst, ts->rx_buf + ts->rx_head, first);
            if (take > first) {
                memcpy(dst + first, ts->rx_buf, take - first);
            }
            if (!peek) {
                ts->rx_head = (ts->rx_head + take) % (uint32_t)FSA_HOST_TCP_RX_BUF_CAP;
                ts->rx_len -= take;
            }
        }
        if (eof_out) {
            *eof_out = (ts->rx_len == 0U && (ts->peer_eof || ts->closed)) ? 1 : 0;
        }
        if (take > 0U && !peek) {
            int st_id = tcpip_stack_get_tcp_connection_state(&st->sys, slot);
            if (st_id == FSA_TCP_STATE_ESTABLISHED ||
                st_id == FSA_TCP_STATE_FIN_WAIT_1 ||
                st_id == FSA_TCP_STATE_FIN_WAIT_2) {
                now_ms = resolve_now_ms(st, now_ms);
                (void)tcpip_stack_tcp_recved(&st->sys, now_ms, slot, (int64_t)take);
                flush_tx_locked(st, now_ms);
            }
        }
    }
    host_unlock(st);
    return (int)take;
}

int fsa_host_tcp_recv(fsa_host_stack_t *st, int64_t now_ms, int slot,
                      uint8_t *dst, uint32_t cap, int *eof_out, uint32_t timeout_ms) {
    return fsa_host_tcp_recv_flags(st, now_ms, slot, dst, cap, eof_out, timeout_ms, 0);
}

int fsa_host_tcp_close(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_tcp_close(&st->sys, now_ms, slot);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_tcp_abort(fsa_host_stack_t *st, int64_t now_ms, int slot) {
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_tcp_abort(&st->sys, now_ms, slot);
    st->tcp_slots[slot].closed = 1;
    st->tcp_slots[slot].connected = 0;
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

int fsa_host_tcp_setopt(fsa_host_stack_t *st, int64_t now_ms, int slot, int opt_id, int64_t opt_val) {
    int rc;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_TCP_CONNECTION) return -1;
    if (opt_id == 9) {
        int64_t cap = (int64_t)fsa_tcp_bvar_cap(FSA_TCP_BVAR_SND_BUF);
        if (opt_val > cap) opt_val = cap;
    }
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_tcp_setopt(&st->sys, now_ms, slot, (int64_t)opt_id, opt_val);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
}

/* ---- DHCPv4 & DNS ---- */

int fsa_host_dhcp_start(fsa_host_stack_t *st, int64_t now_ms, const uint8_t mac[6], uint32_t xid) {
#if TCPIP_STACK_ENABLE_DHCPV4_CLIENT
    int rc;
    if (!st || !mac) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->dhcp, 0, sizeof(st->dhcp));
    rc = tcpip_stack_dhcp_start(&st->sys, now_ms, mac, 6U, (int64_t)xid);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)st; (void)now_ms; (void)mac; (void)xid;
    return -1;
#endif
}

int fsa_host_dhcp_release(fsa_host_stack_t *st, int64_t now_ms) {
#if TCPIP_STACK_ENABLE_DHCPV4_CLIENT
    int rc;
    if (!st) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_dhcp_release(&st->sys, now_ms);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)st; (void)now_ms;
    return -1;
#endif
}

int fsa_host_dhcp_decline(fsa_host_stack_t *st, int64_t now_ms) {
#if TCPIP_STACK_ENABLE_DHCPV4_CLIENT
    int rc;
    if (!st) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_dhcp_decline(&st->sys, now_ms);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc;
#else
    (void)st; (void)now_ms;
    return -1;
#endif
}

int fsa_host_dhcp_poll(fsa_host_stack_t *st, fsa_host_dhcp_info_t *out) {
#if TCPIP_STACK_ENABLE_DHCPV4_CLIENT
    int bound;
    if (!st) return 0;
    host_lock(st);
    bound = st->dhcp.bound;
    if (out) *out = st->dhcp;
    host_unlock(st);
    return bound;
#else
    (void)st;
    if (out) memset(out, 0, sizeof(*out));
    return 0;
#endif
}

uint16_t fsa_host_dns_encode_qname(const char *hostname, uint8_t *out, uint16_t cap) {
    uint16_t pos = 0U;
    const char *p = hostname;
    if (!hostname || !out || cap < 2U) return 0U;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t lab_len = dot ? (size_t)(dot - p) : strlen(p);
        if (lab_len == 0U || lab_len > 63U) return 0U;
        if ((uint32_t)pos + 1U + (uint32_t)lab_len + 1U > (uint32_t)cap) return 0U;
        out[pos++] = (uint8_t)lab_len;
        memcpy(out + pos, p, lab_len);
        pos = (uint16_t)(pos + (uint16_t)lab_len);
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0U;
    return pos;
}

#if TCPIP_STACK_ENABLE_DNS_RESOLVER
static void dns_tcp_fallback_pump_locked(fsa_host_stack_t *st, int64_t now_ms) {
    int slot;
    if (!st || st->dns_tcp_pumping) return;
    st->dns_tcp_pumping = 1U;
    for (slot = 0; slot < TCPIP_STACK_CAP_DNS_RESOLVER; slot++) {
        fsa_host_dns_slot_t *ds = &st->dns_slots[slot];
        if (ds->tcp_state == 0U || ds->status != 0) {
            if (ds->status != 0 && ds->tcp_slot >= 0 && ds->tcp_slot < TCPIP_STACK_CAP_TCP_CONNECTION) {
                if (st->tcp_slots[ds->tcp_slot].closed) {
                    st->tcp_slots[ds->tcp_slot].reserved = 0;
                    ds->tcp_slot = -1;
                }
            }
            continue;
        }
        if (ds->tcp_state == 1U) {
            int tslot = -1, i;
            uint16_t lport = (uint16_t)(53000U + (uint16_t)(slot * 16) + (ds->tcp_txid & 0x0FU));
            uint32_t iss = UINT32_C(0x53530000) + ((uint32_t)ds->tcp_txid << 4) + (uint32_t)slot;
            for (i = 0; i < TCPIP_STACK_CAP_TCP_CONNECTION; i++) {
                if (tcpip_stack_get_tcp_connection_state(&st->sys, i) == FSA_TCP_STATE_CLOSED) {
                    if (st->tcp_slots[i].closed) st->tcp_slots[i].reserved = 0;
                    if (!st->tcp_slots[i].reserved) {
                        memset(&st->tcp_slots[i], 0, sizeof(st->tcp_slots[i]));
                        st->tcp_slots[i].reserved = 1;
                        tslot = i;
                        break;
                    }
                }
            }
            if (tslot >= 0) {
                uint8_t ip_len = (ds->tcp_server_ip_len == 16U) ? 16U : 4U;
                int rc = tcpip_stack_tcp_connect(&st->sys, now_ms, tslot,
                                                 ds->tcp_src_ip, ip_len, (int64_t)lport,
                                                 ds->tcp_server_ip, ip_len, 53, iss);
                if (rc == FSA_OK) {
                    ds->tcp_slot = tslot;
                    ds->tcp_state = 2U;
                    flush_tx_locked(st, now_ms);
                } else {
                    st->tcp_slots[tslot].reserved = 0;
                }
            }
        } else if (ds->tcp_state == 2U) {
            int tslot = ds->tcp_slot;
            if (tslot < 0 || tslot >= TCPIP_STACK_CAP_TCP_CONNECTION) {
                ds->tcp_state = 0U;
                continue;
            }
            if (st->tcp_slots[tslot].closed) {
                st->tcp_slots[tslot].reserved = 0;
                ds->tcp_slot = -1;
                ds->tcp_state = 0U;
                ds->status = -1;
                host_notify_app(st);
                continue;
            }
            if (st->tcp_slots[tslot].connected) {
                uint8_t req[2 + 12 + 256 + 4];
                uint16_t dns_len = (uint16_t)(12U + ds->qname_len + 4U);
                if (ds->qname_len > 0U && dns_len <= (uint16_t)(sizeof(req) - 2U)) {
                    req[0] = (uint8_t)((dns_len >> 8) & 0xFFU);
                    req[1] = (uint8_t)(dns_len & 0xFFU);
                    req[2] = (uint8_t)((ds->tcp_txid >> 8) & 0xFFU);
                    req[3] = (uint8_t)(ds->tcp_txid & 0xFFU);
                    req[4] = 0x01U; req[5] = 0x00U; /* RD=1 */
                    req[6] = 0x00U; req[7] = 0x01U; /* QDCOUNT=1 */
                    req[8] = 0x00U; req[9] = 0x00U;
                    req[10] = 0x00U; req[11] = 0x00U;
                    req[12] = 0x00U; req[13] = 0x00U;
                    memcpy(req + 14U, ds->qname_wire, ds->qname_len);
                    req[14U + ds->qname_len] = (uint8_t)((ds->qtype >> 8) & 0xFFU);
                    req[15U + ds->qname_len] = (uint8_t)(ds->qtype & 0xFFU);
                    req[16U + ds->qname_len] = 0x00U;
                    req[17U + ds->qname_len] = 0x01U; /* IN */
                    if (tcpip_stack_tcp_send(&st->sys, now_ms, tslot, req, (uint16_t)(2U + dns_len)) == FSA_OK) {
                        flush_tx_locked(st, now_ms);
                        pump_tcp_slot_locked(st, now_ms, tslot);
                        flush_tx_locked(st, now_ms);
                        ds->tcp_rxlen = 0U;
                        ds->tcp_state = 3U;
                    }
                }
            }
        } else if (ds->tcp_state == 3U) {
            int tslot = ds->tcp_slot;
            fsa_host_tcp_slot_t *ts;
            if (tslot < 0 || tslot >= TCPIP_STACK_CAP_TCP_CONNECTION) {
                ds->tcp_state = 0U;
                continue;
            }
            ts = &st->tcp_slots[tslot];
            if (ts->rx_len > 0U) {
                uint32_t avail = (uint32_t)sizeof(ds->tcp_rxbuf) - (uint32_t)ds->tcp_rxlen;
                uint32_t take = ts->rx_len < avail ? ts->rx_len : avail;
                if (take > 0U) {
                    uint32_t first = (uint32_t)FSA_HOST_TCP_RX_BUF_CAP - ts->rx_head;
                    if (first > take) first = take;
                    memcpy(ds->tcp_rxbuf + ds->tcp_rxlen, ts->rx_buf + ts->rx_head, first);
                    if (take > first) {
                        memcpy(ds->tcp_rxbuf + ds->tcp_rxlen + first, ts->rx_buf, take - first);
                    }
                    ts->rx_head = (ts->rx_head + take) % (uint32_t)FSA_HOST_TCP_RX_BUF_CAP;
                    ts->rx_len -= take;
                    ds->tcp_rxlen = (uint16_t)(ds->tcp_rxlen + (uint16_t)take);
                    (void)tcpip_stack_tcp_recved(&st->sys, now_ms, tslot, (int64_t)take);
                    flush_tx_locked(st, now_ms);
                }
            }
            if (ds->tcp_rxlen >= 2U) {
                uint16_t msg_len = (uint16_t)(((uint16_t)ds->tcp_rxbuf[0] << 8) | ds->tcp_rxbuf[1]);
                if (msg_len < 12U || msg_len > 1500U) {
                    (void)tcpip_stack_tcp_close(&st->sys, now_ms, tslot);
                    flush_tx_locked(st, now_ms);
                    ds->tcp_state = 4U;
                    ds->status = -1;
                    host_notify_app(st);
                } else if (ds->tcp_rxlen >= (uint16_t)(2U + msg_len)) {
                    (void)tcpip_stack_tcp_close(&st->sys, now_ms, tslot);
                    flush_tx_locked(st, now_ms);
                    ds->tcp_state = 4U;
                    (void)tcpip_stack_dns_rx_inject(&st->sys, now_ms, slot, ds->tcp_rxbuf + 2U, msg_len);
                    flush_tx_locked(st, now_ms);
                }
            } else if ((ts->peer_eof || ts->closed) && ds->tcp_rxlen < 2U) {
                (void)tcpip_stack_tcp_close(&st->sys, now_ms, tslot);
                flush_tx_locked(st, now_ms);
                ds->tcp_state = 4U;
            }
        }
    }
    st->dns_tcp_pumping = 0U;
}
#endif

int fsa_host_dns_query6(fsa_host_stack_t *st, int64_t now_ms,
                        const uint8_t *src_ip, uint16_t src_ip_len,
                        const uint8_t *server_ip, uint16_t server_ip_len,
                        const char *hostname, uint16_t txid, uint16_t qtype) {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    uint8_t qwire[256];
    uint16_t qlen;
    int slot, rc, cache_hit = 0;
    fsa_host_dns_slot_t prev_slot;
    if (!st || !src_ip || !server_ip || !hostname) return -1;
    memset(&prev_slot, 0, sizeof(prev_slot));
    qlen = fsa_host_dns_encode_qname(hostname, qwire, sizeof(qwire));
    if (qlen == 0U) return -1;
    host_lock(st);
    slot = -1;
    for (int i = 0; i < TCPIP_STACK_CAP_DNS_RESOLVER; i++) {
        if (tcpip_stack_get_dns_resolver_state(&st->sys, i) == FSA_DNS_STATE_CACHED &&
            tcpip_stack_get_dns_resolver_var_int(&st->sys, i, FSA_DNS_SVAR_QTYPE) == (int64_t)qtype) {
            uint8_t cached_qwire[256];
            uint16_t cached_qlen = tcpip_stack_get_dns_resolver_var_bytes(
                &st->sys, i, FSA_DNS_BVAR_QNAME_WIRE, cached_qwire, sizeof(cached_qwire));
            if (cached_qlen == qlen && memcmp(cached_qwire, qwire, qlen) == 0) {
                slot = i;
                cache_hit = 1;
                break;
            }
        }
    }
    if (slot < 0) {
        slot = tcpip_stack_alloc_dns_resolver(&st->sys);
    }
    if (slot < 0 || slot >= TCPIP_STACK_CAP_DNS_RESOLVER) {
        host_unlock(st);
        return -1;
    }
    if (cache_hit) {
        prev_slot = st->dns_slots[slot];
    }
    memset(&st->dns_slots[slot], 0, sizeof(st->dns_slots[slot]));
    st->dns_slots[slot].tcp_slot = -1;
    st->dns_slots[slot].qtype = qtype;
    st->dns_slots[slot].qname_len = qlen;
    memcpy(st->dns_slots[slot].qname_wire, qwire, qlen);
    if (cache_hit) {
        st->dns_slots[slot].rdata_off = prev_slot.rdata_off;
        st->dns_slots[slot].raw_msg_len = prev_slot.raw_msg_len;
        if (prev_slot.raw_msg_len > 0U) {
            memcpy(st->dns_slots[slot].raw_msg, prev_slot.raw_msg, prev_slot.raw_msg_len);
        }
        st->dns_slots[slot].srv_priority = prev_slot.srv_priority;
        st->dns_slots[slot].srv_weight = prev_slot.srv_weight;
        st->dns_slots[slot].srv_port = prev_slot.srv_port;
        memcpy(st->dns_slots[slot].target_name, prev_slot.target_name, sizeof(st->dns_slots[slot].target_name));
    }
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_dns_resolve(&st->sys, now_ms, slot, src_ip, src_ip_len,
                                 server_ip, server_ip_len, qwire, qlen,
                                 (int64_t)txid, (int64_t)qtype);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return (rc == FSA_OK) ? slot : -1;
#else
    (void)st; (void)now_ms; (void)src_ip; (void)src_ip_len;
    (void)server_ip; (void)server_ip_len; (void)hostname; (void)txid; (void)qtype;
    return -1;
#endif
}

int fsa_host_dns_query(fsa_host_stack_t *st, int64_t now_ms,
                       const uint8_t src_ip[4], const uint8_t server_ip[4],
                       const char *hostname, uint16_t txid) {
    return fsa_host_dns_query6(st, now_ms, src_ip, 4U, server_ip, 4U, hostname, txid, 1U);
}

int fsa_host_dns_poll(fsa_host_stack_t *st, int slot, fsa_host_dns_slot_t *out) {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    int status;
    int64_t now_ms;
    if (!st || slot < 0 || slot >= TCPIP_STACK_CAP_DNS_RESOLVER) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, st->last_now_ms);
    dns_tcp_fallback_pump_locked(st, now_ms);
    status = st->dns_slots[slot].status;
    if (out) *out = st->dns_slots[slot];
    host_unlock(st);
    return status;
#else
    (void)st; (void)slot;
    if (out) memset(out, 0, sizeof(*out));
    return -1;
#endif
}

int fsa_host_dns_query_rr(fsa_host_stack_t *st, int64_t now_ms,
                          const char *hostname, uint16_t qtype,
                          const uint8_t *server_ip, uint8_t server_ip_len, uint16_t txid) {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    uint8_t src[16];
    if (!st || !hostname || !server_ip) return -1;
    memset(src, 0, sizeof(src));
    if (server_ip_len == 4U) {
        uint8_t mask[4], gw[4], dns[4];
        fsa_host_get_if_config(st, src, mask, gw, dns);
        return fsa_host_dns_query6(st, now_ms, src, 4U, server_ip, 4U, hostname, txid, qtype);
    }
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (server_ip_len == 16U) {
        uint8_t ll[16], gua[16], gw[16], dns6[16];
        fsa_host_get_if6_config(st, ll, gua, gw, dns6, NULL, NULL);
        if (server_ip[0] == 0xFEU && (server_ip[1] & 0xC0U) == 0x80U) {
            memcpy(src, ll, 16U);
        } else {
            memcpy(src, hr_is_zero_16(gua) ? ll : gua, 16U);
        }
        return fsa_host_dns_query6(st, now_ms, src, 16U, server_ip, 16U, hostname, txid, qtype);
    }
#endif
    return -1;
#else
    (void)st; (void)now_ms; (void)hostname; (void)qtype; (void)server_ip; (void)server_ip_len; (void)txid;
    return -1;
#endif
}

int fsa_host_dns_poll_rr(fsa_host_stack_t *st, int slot, fsa_host_dns_rr_t *out) {
#if TCPIP_STACK_ENABLE_DNS_RESOLVER
    fsa_host_dns_slot_t ds;
    int status;
    memset(&ds, 0, sizeof(ds));
    status = fsa_host_dns_poll(st, slot, &ds);
    if (out) {
        memset(out, 0, sizeof(*out));
        out->status = status;
        if (status < 0) return status;
        out->qtype = ds.qtype;
        out->ttl_s = ds.ttl_s;
        memcpy(out->ip, ds.ip, 4U);
        memcpy(out->ip6, ds.ip6, 16U);
        out->ip_len = ds.ip_len;
        out->rdata_len = ds.rdata_len;
        if (ds.rdata_len > 0U) memcpy(out->rdata, ds.rdata, ds.rdata_len);
        out->srv_priority = ds.srv_priority;
        out->srv_weight = ds.srv_weight;
        out->srv_port = ds.srv_port;
        memcpy(out->target_name, ds.target_name, sizeof(out->target_name));
        out->truncated = ds.truncated;
    }
    return status;
#else
    (void)st; (void)slot;
    if (out) memset(out, 0, sizeof(*out));
    return -1;
#endif
}

int fsa_host_set_vlan(fsa_host_stack_t *st, int64_t now_ms, uint16_t vlan_id, uint8_t pcp) {
    int rc;
    if (!st || vlan_id > 4094U || pcp > 7U) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_eth_set_vlan(&st->sys, now_ms, (int64_t)vlan_id, (int64_t)pcp);
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (rc == FSA_OK) {
        rc = tcpip_stack_ip6_set_vlan(&st->sys, now_ms, (int64_t)vlan_id, (int64_t)pcp);
    }
#endif
    if (rc == FSA_OK) {
        st->vlan_tci = (vlan_id > 0U)
            ? (uint16_t)((((uint16_t)(pcp & 7U)) << 13U) | (vlan_id & 0x0FFFU))
            : 0U;
    }
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
}

int fsa_host_autoip_start(fsa_host_stack_t *st, int64_t now_ms, const uint8_t mac[6], uint32_t seed) {
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
    int rc;
    if (!st || !mac) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->autoip, 0, sizeof(st->autoip));
    rc = tcpip_stack_autoip_start(&st->sys, now_ms, mac, 6U, (int64_t)seed, (int64_t)st->vlan_tci);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
#else
    (void)st; (void)now_ms; (void)mac; (void)seed;
    return -1;
#endif
}

int fsa_host_autoip_stop(fsa_host_stack_t *st, int64_t now_ms) {
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
    int rc;
    if (!st) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    rc = tcpip_stack_autoip_stop(&st->sys, now_ms);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
#else
    (void)st; (void)now_ms;
    return -1;
#endif
}

int fsa_host_autoip_poll(fsa_host_stack_t *st, fsa_host_autoip_info_t *out) {
#if TCPIP_STACK_ENABLE_AUTOIP_CLIENT
    int bound;
    if (!st) return 0;
    host_lock(st);
    bound = st->autoip.bound;
    if (out) *out = st->autoip;
    host_unlock(st);
    return bound;
#else
    (void)st;
    if (out) memset(out, 0, sizeof(*out));
    return 0;
#endif
}

int fsa_host_sntp_query(fsa_host_stack_t *st, int64_t now_ms,
                        const uint8_t src_ip[4], const uint8_t srv_ip[4], uint32_t orig_sec) {
#if TCPIP_STACK_ENABLE_SNTP_CLIENT
    int rc;
    if (!st || !src_ip || !srv_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->sntp, 0, sizeof(st->sntp));
    rc = tcpip_stack_sntp_query(&st->sys, now_ms, src_ip, 4U, srv_ip, 4U, (int64_t)orig_sec);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
#else
    (void)st; (void)now_ms; (void)src_ip; (void)srv_ip; (void)orig_sec;
    return -1;
#endif
}

int fsa_host_sntp_query6(fsa_host_stack_t *st, int64_t now_ms,
                         const uint8_t src_ip[16], const uint8_t srv_ip[16], uint32_t orig_sec) {
#if TCPIP_STACK_ENABLE_SNTP_CLIENT && TCPIP_STACK_ENABLE_IPV6_ICMPV6
    int rc;
    if (!st || !src_ip || !srv_ip) return -1;
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    memset(&st->sntp, 0, sizeof(st->sntp));
    rc = tcpip_stack_sntp_query(&st->sys, now_ms, src_ip, 16U, srv_ip, 16U, (int64_t)orig_sec);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? 0 : -1;
#else
    (void)st; (void)now_ms; (void)src_ip; (void)srv_ip; (void)orig_sec;
    return -1;
#endif
}

int fsa_host_sntp_poll(fsa_host_stack_t *st, fsa_host_sntp_info_t *out) {
#if TCPIP_STACK_ENABLE_SNTP_CLIENT
    int status;
    if (!st) return 0;
    host_lock(st);
    status = st->sntp.synced ? 1 : (st->sntp.failed ? -1 : 0);
    if (out) *out = st->sntp;
    host_unlock(st);
    return status;
#else
    (void)st;
    if (out) memset(out, 0, sizeof(*out));
    return 0;
#endif
}

int fsa_host_raw_open(fsa_host_stack_t *st, int64_t now_ms, uint8_t is_ipv6, uint8_t proto) {
    uint16_t i;
    int handle = -1;
    if (!st) return -1;
#if !TCPIP_STACK_ENABLE_IPV6_ICMPV6
    if (is_ipv6) return -1;
#endif
    host_lock(st);
    now_ms = resolve_now_ms(st, now_ms);
    for (i = 0U; i < (uint16_t)FSA_HOST_RAW_CAP; i++) {
        if (!st->raw_slots[i].used) {
            memset(&st->raw_slots[i], 0, sizeof(st->raw_slots[i]));
            st->raw_slots[i].used = 1;
            st->raw_slots[i].is_ipv6 = is_ipv6 ? 1U : 0U;
            st->raw_slots[i].proto = proto;
            if (is_ipv6) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
                if (st->raw6_open_cnt == 0U) {
                    (void)tcpip_stack_ip6_set_raw(&st->sys, now_ms, 1);
                }
                st->raw6_open_cnt++;
#endif
            } else {
                if (st->raw4_open_cnt == 0U) {
                    (void)tcpip_stack_eth_set_raw(&st->sys, now_ms, 1);
                }
                st->raw4_open_cnt++;
            }
            handle = (int)i;
            break;
        }
    }
    host_unlock(st);
    return handle;
}

int fsa_host_raw_close(fsa_host_stack_t *st, int64_t now_ms, int handle) {
    if (!st || handle < 0 || handle >= (int)FSA_HOST_RAW_CAP) return -1;
    host_lock(st);
    if (!st->raw_slots[handle].used) {
        host_unlock(st);
        return -1;
    }
    now_ms = resolve_now_ms(st, now_ms);
    if (st->raw_slots[handle].is_ipv6) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
        if (st->raw6_open_cnt > 0U) {
            st->raw6_open_cnt--;
            if (st->raw6_open_cnt == 0U) {
                (void)tcpip_stack_ip6_set_raw(&st->sys, now_ms, 0);
            }
        }
#endif
    } else {
        if (st->raw4_open_cnt > 0U) {
            st->raw4_open_cnt--;
            if (st->raw4_open_cnt == 0U) {
                (void)tcpip_stack_eth_set_raw(&st->sys, now_ms, 0);
            }
        }
    }
    memset(&st->raw_slots[handle], 0, sizeof(st->raw_slots[handle]));
    host_unlock(st);
    return 0;
}

int fsa_host_raw_sendto4(fsa_host_stack_t *st, int64_t now_ms, int handle,
                         const uint8_t dst_ip[4], const uint8_t *payload, uint16_t len) {
    uint8_t src_ip[4], d4[4], local4[4];
    int rc, is_lo = 0;
    uint8_t proto;
    if (!st || handle < 0 || handle >= (int)FSA_HOST_RAW_CAP || !dst_ip || (!payload && len > 0U)) {
        return -1;
    }
    host_lock(st);
    if (!st->raw_slots[handle].used || st->raw_slots[handle].is_ipv6) {
        host_unlock(st);
        return -1;
    }
    proto = st->raw_slots[handle].proto ? st->raw_slots[handle].proto : 255U;
    now_ms = resolve_now_ms(st, now_ms);
    memset(local4, 0, sizeof(local4));
    (void)tcpip_stack_get_eth_ipv4_icmp_var_bytes(&st->sys, 0, FSA_ETH_IP_BVAR_LOCAL_IP, local4, 4U);
    if (st->loopback_enabled) {
        is_lo = lo_resolve_ip4_locked(st, dst_ip, d4);
        if (hr_is_zero_4(local4) && is_lo) memcpy(src_ip, d4, 4U);
        else memcpy(src_ip, local4, 4U);
        if (is_lo || (!hr_is_zero_4(local4) && memcmp(d4, local4, 4U) == 0)) {
            lo_ensure_neigh4_locked(st, now_ms, d4);
        }
    } else {
        memcpy(src_ip, local4, 4U);
        memcpy(d4, dst_ip, 4U);
    }
    rc = tcpip_stack_tx_ip(&st->sys, now_ms, src_ip, 4U, d4, 4U, (int64_t)proto, payload, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? (int)len : -1;
}

int fsa_host_raw_sendto6(fsa_host_stack_t *st, int64_t now_ms, int handle,
                         const uint8_t dst_ip[16], const uint8_t *payload, uint16_t len) {
#if TCPIP_STACK_ENABLE_IPV6_ICMPV6
    uint8_t ll[16], gua[16], src_ip[16], d6[16];
    uint8_t gua_zero = 1U;
    int dst_ll;
    int rc, is_lo = 0;
    uint8_t proto;
    size_t i;
    if (!st || handle < 0 || handle >= (int)FSA_HOST_RAW_CAP || !dst_ip || (!payload && len > 0U)) {
        return -1;
    }
    host_lock(st);
    if (!st->raw_slots[handle].used || !st->raw_slots[handle].is_ipv6) {
        host_unlock(st);
        return -1;
    }
    proto = st->raw_slots[handle].proto ? st->raw_slots[handle].proto : 255U;
    now_ms = resolve_now_ms(st, now_ms);
    if (st->loopback_enabled) {
        is_lo = lo_resolve_ip6_locked(st, now_ms, dst_ip, d6);
    } else {
        memcpy(d6, dst_ip, 16U);
    }
    memset(ll, 0, sizeof(ll));
    memset(gua, 0, sizeof(gua));
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_LL_IP, ll, 16);
    (void)tcpip_stack_get_ipv6_icmpv6_var_bytes(&st->sys, 0, FSA_IP6_BVAR_GUA_IP, gua, 16);
    for (i = 0U; i < 16U; i++) {
        if (gua[i] != 0U) {
            gua_zero = 0U;
            break;
        }
    }
    dst_ll = (d6[0] == 0xFEU && (d6[1] & 0xC0U) == 0x80U);
    memcpy(src_ip, (dst_ll || gua_zero) ? ll : gua, 16U);
    if (st->loopback_enabled && (is_lo ||
        (!hr_is_zero_16(ll) && memcmp(d6, ll, 16U) == 0) ||
        (!hr_is_zero_16(gua) && memcmp(d6, gua, 16U) == 0))) {
        lo_ensure_neigh6_locked(st, now_ms, d6);
    }
    rc = tcpip_stack_tx_ip6(&st->sys, now_ms, src_ip, 16U, d6, 16U, (int64_t)proto, payload, len);
    flush_tx_locked(st, now_ms);
    host_unlock(st);
    return rc == FSA_OK ? (int)len : -1;
#else
    (void)st; (void)now_ms; (void)handle; (void)dst_ip; (void)payload; (void)len;
    return -1;
#endif
}

int fsa_host_raw_recv_flags(fsa_host_stack_t *st, int handle,
                            uint8_t *src_ip_out, uint8_t *src_ip_len_out, uint8_t *proto_out,
                            uint8_t *buf, uint16_t cap, uint32_t timeout_ms, int peek) {
    fsa_host_raw_slot_t *rs;
    uint16_t copy_n;
    if (!st || handle < 0 || handle >= (int)FSA_HOST_RAW_CAP || !buf || cap == 0U) return -1;
    host_lock(st);
    rs = &st->raw_slots[handle];
    if (!rs->used) {
        host_unlock(st);
        return -1;
    }
    if (rs->count == 0U && timeout_ms > 0U && st->actor_running && fsa_os_has_threads()) {
        fsa_os_deadline_t dl;
        fsa_os_deadline_init(&dl, timeout_ms);
        while (rs->used && rs->count == 0U) {
            if (fsa_os_wait_app_until(&st->os, &dl) != 0) break;
        }
    }
    if (!rs->used || rs->count == 0U) {
        host_unlock(st);
        return -1;
    }
    {
        fsa_host_raw_pkt_t *p = &rs->q[rs->head];
        copy_n = p->len < cap ? p->len : cap;
        if (copy_n > 0U) memcpy(buf, p->data, copy_n);
        if (src_ip_out) memcpy(src_ip_out, p->src_ip, p->src_ip_len);
        if (src_ip_len_out) *src_ip_len_out = p->src_ip_len;
        if (proto_out) *proto_out = p->proto;
        if (!peek) {
            rs->head = (uint16_t)((rs->head + 1U) % FSA_HOST_RAW_QUEUE_CAP);
            rs->count--;
        }
    }
    host_unlock(st);
    return (int)copy_n;
}

int fsa_host_raw_recv_wait(fsa_host_stack_t *st, int handle,
                           uint8_t *src_ip_out, uint8_t *src_ip_len_out, uint8_t *proto_out,
                           uint8_t *buf, uint16_t cap, uint32_t timeout_ms) {
    return fsa_host_raw_recv_flags(st, handle, src_ip_out, src_ip_len_out, proto_out, buf, cap, timeout_ms, 0);
}

int fsa_host_raw_recv(fsa_host_stack_t *st, int handle,
                      uint8_t *src_ip_out, uint8_t *src_ip_len_out, uint8_t *proto_out,
                      uint8_t *buf, uint16_t cap) {
    return fsa_host_raw_recv_wait(st, handle, src_ip_out, src_ip_len_out, proto_out, buf, cap, 0U);
}

/* ---- Deterministic Virtual Ethernet Wire ---- */

static void veth_enqueue_pkt(fsa_host_veth_link_t *link, int dst_side,
                             const uint8_t *frame, uint16_t len, int64_t deliver_ms) {
    size_t i;
    if (!link || len == 0U || len > FSA_HOST_MAX_FRAME_LEN) return;
    for (i = 0U; i < FSA_HOST_VETH_QUEUE_CAP; i++) {
        if (!link->q[i].valid) {
            link->q[i].valid = 1;
            link->q[i].dst_side = dst_side;
            link->q[i].deliver_ms = deliver_ms;
            link->q[i].len = len;
            memcpy(link->q[i].data, frame, len);
            return;
        }
    }
}

static void veth_send_dir(fsa_host_veth_link_t *link, int dir,
                          const uint8_t *frame, uint16_t len, int64_t now_ms) {
    uint64_t seq;
    const fsa_host_impair_cfg_t *cfg;
    int dst_side = (dir == 0) ? 1 : 0;
    int drop = 0, reorder = 0, dup = 0;
    int64_t deliver_ms;
    if (!link || !frame || len == 0U) return;
    if (link->pcap) {
        (void)fsa_host_pcap_write(link->pcap, frame, len, now_ms);
    }
    cfg = &link->dir_cfg[dir];
    seq = link->tx_seq[dir]++;
    if (seq < 64ULL && ((cfg->drop_seq_mask >> seq) & 1ULL) != 0ULL) drop = 1;
    if (cfg->drop_every_n > 0U && ((seq + 1ULL) % (uint64_t)cfg->drop_every_n) == 0ULL) drop = 1;
    if (drop) {
        link->dropped[dir]++;
        return;
    }
    if (seq < 64ULL && ((cfg->reorder_seq_mask >> seq) & 1ULL) != 0ULL) reorder = 1;
    if (seq < 64ULL && ((cfg->dup_seq_mask >> seq) & 1ULL) != 0ULL) dup = 1;
    deliver_ms = now_ms + cfg->base_delay_ms;
    if (reorder) {
        int64_t extra = cfg->reorder_extra_ms > 0 ? cfg->reorder_extra_ms : 5;
        deliver_ms += extra;
        link->reordered[dir]++;
    }
    veth_enqueue_pkt(link, dst_side, frame, len, deliver_ms);
    if (dup) {
        veth_enqueue_pkt(link, dst_side, frame, len, deliver_ms + 1);
        link->duplicated[dir]++;
    }
}

static void veth_tx_a_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    veth_send_dir((fsa_host_veth_link_t *)ctx, 0, frame, len, now_ms);
}

static void veth_tx_b_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    veth_send_dir((fsa_host_veth_link_t *)ctx, 1, frame, len, now_ms);
}

void fsa_host_veth_init(fsa_host_veth_link_t *link, fsa_host_pcap_t *pcap) {
    if (!link) return;
    memset(link, 0, sizeof(*link));
    link->pcap = pcap;
}

void fsa_host_veth_attach(fsa_host_veth_link_t *link, fsa_host_stack_t *side_a, fsa_host_stack_t *side_b) {
    if (!link) return;
    link->side[0] = side_a;
    link->side[1] = side_b;
}

fsa_host_wire_tx_fn fsa_host_veth_tx_fn_a(void) { return veth_tx_a_cb; }
fsa_host_wire_tx_fn fsa_host_veth_tx_fn_b(void) { return veth_tx_b_cb; }

int fsa_host_veth_pump(fsa_host_veth_link_t *link, int64_t now_ms) {
    int count = 0;
    if (!link) return 0;
    for (;;) {
        int best_idx = -1;
        int64_t best_ts = 0;
        size_t i;
        for (i = 0U; i < FSA_HOST_VETH_QUEUE_CAP; i++) {
            if (link->q[i].valid && link->q[i].deliver_ms <= now_ms) {
                if (best_idx < 0 || link->q[i].deliver_ms < best_ts) {
                    best_idx = (int)i;
                    best_ts = link->q[i].deliver_ms;
                }
            }
        }
        if (best_idx < 0) break;
        {
            fsa_host_veth_pkt_t pkt = link->q[best_idx];
            int dir = (pkt.dst_side == 1) ? 0 : 1;
            link->q[best_idx].valid = 0;
            if (link->side[pkt.dst_side]) {
                link->delivered[dir]++;
                (void)fsa_host_input_frame(link->side[pkt.dst_side], now_ms, pkt.data, pkt.len);
                count++;
            }
        }
    }
    return count;
}

int fsa_host_veth_step_until_quiescent(fsa_host_veth_link_t *link, int64_t now_ms, int max_rounds) {
    int total = 0, r;
    if (!link) return 0;
    for (r = 0; r < max_rounds; r++) {
        int n;
        if (link->side[0] && !link->side[0]->actor_running) (void)fsa_host_tick(link->side[0], now_ms);
        if (link->side[1] && !link->side[1]->actor_running) (void)fsa_host_tick(link->side[1], now_ms);
        n = fsa_host_veth_pump(link, now_ms);
        total += n;
        if (n == 0) break;
    }
    return total;
}

/* POSIX UDP loopback and Linux TAP wire bridges live in code/ports/posix/tcpip_wire_posix.c.
 * No-op stubs for bare-metal / FreeRTOS builds live in their respective ports.
 */
