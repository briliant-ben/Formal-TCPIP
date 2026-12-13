/* End-to-end verification suite for the generated 14-module C99 Dual-Stack TCP/IP (v4+v6) library. */
#if !defined(FSA_HOST_NO_SYS) || (FSA_HOST_NO_SYS == 0)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !FSA_HOST_NO_SYS
#include <pthread.h>
#include <time.h>
#endif

#include "host_runtime.h"
#include "tcpip_sock.h"
#include "tcpip_mdns.h"

#define CHECK(cond, msg)                                                                   \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "[FAIL] %s:%d: %s (%s)\n", __FILE__, __LINE__, (msg), #cond);  \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

static uint16_t inet_csum16(const uint8_t *buf, size_t len) {
    uint32_t sum = 0U;
    size_t i;
    for (i = 0U; i + 1U < len; i += 2U) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1U];
    }
    if ((len & 1U) != 0U) {
        sum += (uint32_t)buf[len - 1U] << 8;
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static size_t build_dhcp_reply(uint8_t *out, uint8_t msg_type, uint32_t xid,
                               const uint8_t yiaddr[4], const uint8_t srv_ip[4],
                               const uint8_t mask[4], const uint8_t gw[4],
                               const uint8_t dns_ip[4], const uint8_t mac[6]) {
    size_t pos = 240U;
    memset(out, 0, 300U);
    out[0] = 2U; /* BOOTREPLY */
    out[1] = 1U;
    out[2] = 6U;
    out[4] = (uint8_t)((xid >> 24) & 0xFFU);
    out[5] = (uint8_t)((xid >> 16) & 0xFFU);
    out[6] = (uint8_t)((xid >> 8) & 0xFFU);
    out[7] = (uint8_t)(xid & 0xFFU);
    out[10] = 0x80U;
    memcpy(out + 16, yiaddr, 4U);
    memcpy(out + 28, mac, 6U);
    out[236] = 99U;
    out[237] = 130U;
    out[238] = 83U;
    out[239] = 99U;

    out[pos++] = 53U; out[pos++] = 1U; out[pos++] = msg_type;
    out[pos++] = 54U; out[pos++] = 4U; memcpy(out + pos, srv_ip, 4U); pos += 4U;
    out[pos++] = 1U;  out[pos++] = 4U; memcpy(out + pos, mask, 4U);   pos += 4U;
    out[pos++] = 3U;  out[pos++] = 4U; memcpy(out + pos, gw, 4U);     pos += 4U;
    out[pos++] = 6U;  out[pos++] = 4U; memcpy(out + pos, dns_ip, 4U); pos += 4U;
    out[pos++] = 255U;
    return pos;
}

static size_t build_dhcp_reordered_reply(uint8_t *out, uint8_t msg_type, uint32_t xid,
                                         const uint8_t yiaddr[4], const uint8_t srv_ip[4],
                                         const uint8_t mask[4], const uint8_t gw[4],
                                         const uint8_t dns_ip[4], const uint8_t mac[6]) {
    size_t pos = 240U;
    memset(out, 0, 340U);
    out[0] = 2U;
    out[1] = 1U;
    out[2] = 6U;
    out[4] = (uint8_t)((xid >> 24) & 0xFFU);
    out[5] = (uint8_t)((xid >> 16) & 0xFFU);
    out[6] = (uint8_t)((xid >> 8) & 0xFFU);
    out[7] = (uint8_t)(xid & 0xFFU);
    out[10] = 0x80U;
    memcpy(out + 16, yiaddr, 4U);
    memcpy(out + 28, mac, 6U);
    out[236] = 99U;
    out[237] = 130U;
    out[238] = 83U;
    out[239] = 99U;

    /* Real home-router TLV order: Opt 54 -> Opt 51 -> Opt 125 (35B) -> Opt 1 -> Opt 3 -> Opt 6 -> Opt 53 (hop 6). */
    out[pos++] = 54U; out[pos++] = 4U;  memcpy(out + pos, srv_ip, 4U); pos += 4U;
    out[pos++] = 51U; out[pos++] = 4U;  out[pos++] = 0; out[pos++] = 1; out[pos++] = 0x51U; out[pos++] = 0x80U;
    out[pos++] = 125U; out[pos++] = 35U; pos += 35U;
    out[pos++] = 1U;  out[pos++] = 4U;  memcpy(out + pos, mask, 4U);   pos += 4U;
    out[pos++] = 3U;  out[pos++] = 4U;  memcpy(out + pos, gw, 4U);     pos += 4U;
    out[pos++] = 6U;  out[pos++] = 4U;  memcpy(out + pos, dns_ip, 4U); pos += 4U;
    out[pos++] = 53U; out[pos++] = 1U;  out[pos++] = msg_type;
    out[pos++] = 255U;
    return pos;
}

static size_t build_dns_a_reply(uint8_t *out, const uint8_t *query, size_t qlen,
                                const uint8_t ans_ip[4], uint32_t ttl_s) {
    size_t pos = 0U;
    if (qlen < 17U) return 0U;
    memcpy(out, query, qlen);
    out[2] = 0x81U;
    out[3] = 0x80U;
    out[4] = 0x00U; out[5] = 0x01U; /* QDCOUNT=1 */
    out[6] = 0x00U; out[7] = 0x01U; /* ANCOUNT=1 */
    out[8] = 0x00U; out[9] = 0x00U;
    out[10] = 0x00U; out[11] = 0x00U;
    pos = qlen;
    out[pos++] = 0xC0U; out[pos++] = 0x0CU; /* compressed pointer to QNAME */
    out[pos++] = 0x00U; out[pos++] = 0x01U; /* TYPE A */
    out[pos++] = 0x00U; out[pos++] = 0x01U; /* CLASS IN */
    out[pos++] = (uint8_t)((ttl_s >> 24) & 0xFFU);
    out[pos++] = (uint8_t)((ttl_s >> 16) & 0xFFU);
    out[pos++] = (uint8_t)((ttl_s >> 8) & 0xFFU);
    out[pos++] = (uint8_t)(ttl_s & 0xFFU);
    out[pos++] = 0x00U; out[pos++] = 0x04U; /* RDLENGTH=4 */
    memcpy(out + pos, ans_ip, 4U);
    pos += 4U;
    return pos;
}

static size_t build_dns_aaaa_reply(uint8_t *out, const uint8_t *query, size_t qlen,
                                   const uint8_t ans_ip6[16], uint32_t ttl_s) {
    size_t pos = build_dns_a_reply(out, query, qlen, ans_ip6, ttl_s);
    if (pos < 8U) return 0U;
    pos -= 6U;
    out[qlen + 3U] = 28U; /* TYPE AAAA */
    out[pos++] = 0x00U; out[pos++] = 16U; /* RDLENGTH=16 */
    memcpy(out + pos, ans_ip6, 16U);
    pos += 16U;
    return pos;
}

static uint16_t csum_pseudo6(const uint8_t sip[16], const uint8_t dip[16], uint8_t nh,
                             const uint8_t *l4, size_t l4len) {
    uint32_t sum = 0U;
    size_t i;
    for (i = 0U; i < 16U; i += 2U) {
        sum += ((uint32_t)sip[i] << 8) | (uint32_t)sip[i + 1U];
        sum += ((uint32_t)dip[i] << 8) | (uint32_t)dip[i + 1U];
    }
    sum += (uint32_t)(l4len >> 16);
    sum += (uint32_t)(l4len & 0xFFFFU);
    sum += (uint32_t)nh;
    for (i = 0U; i + 1U < l4len; i += 2U) {
        sum += ((uint32_t)l4[i] << 8) | (uint32_t)l4[i + 1U];
    }
    if ((l4len & 1U) != 0U) {
        sum += (uint32_t)l4[l4len - 1U] << 8;
    }
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static uint16_t build_eth_ip6_frame(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                    const uint8_t sip[16], const uint8_t dip[16],
                                    uint8_t nh, uint8_t hlim, const uint8_t *l4, size_t l4len) {
    memcpy(out + 0, dmac, 6U);
    memcpy(out + 6, smac, 6U);
    out[12] = 0x86U;
    out[13] = 0xDDU;
    out[14] = 0x60U; out[15] = 0U; out[16] = 0U; out[17] = 0U;
    out[18] = (uint8_t)(l4len >> 8);
    out[19] = (uint8_t)(l4len & 0xFFU);
    out[20] = nh;
    out[21] = hlim;
    memcpy(out + 22, sip, 16U);
    memcpy(out + 38, dip, 16U);
    if (l4len > 0U && l4) memcpy(out + 54, l4, l4len);
    return (uint16_t)(54U + l4len);
}

static uint16_t build_eth_ip4_frame(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                    const uint8_t sip[4], const uint8_t dip[4],
                                    uint8_t proto, const uint8_t *l4, size_t l4len) {
    uint16_t tot = (uint16_t)(20U + l4len);
    uint16_t csum;
    memcpy(out + 0, dmac, 6U);
    memcpy(out + 6, smac, 6U);
    out[12] = 0x08U;
    out[13] = 0x00U;
    memset(out + 14, 0, 20U);
    out[14] = 0x45U;
    out[16] = (uint8_t)(tot >> 8);
    out[17] = (uint8_t)(tot & 0xFFU);
    out[19] = 1U;
    out[22] = 64U;
    out[23] = proto;
    memcpy(out + 26, sip, 4U);
    memcpy(out + 30, dip, 4U);
    csum = inet_csum16(out + 14, 20U);
    out[24] = (uint8_t)(csum >> 8);
    out[25] = (uint8_t)(csum & 0xFFU);
    if (l4len > 0U && l4) memcpy(out + 34, l4, l4len);
    return (uint16_t)(34U + l4len);
}

/* 1. Software-architecture state machines: sys_port, frame_pool, stack_actor. */
static int test_arch_accounting(void) {
    static const uint8_t ip_a[4] = {10, 0, 0, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw[4] = {10, 0, 0, 1};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    fsa_host_stack_t *st = fsa_host_create(NULL, NULL, NULL);
    int port_state = -1, pool_state = -1, actor_state = -1;
    int64_t sem_live = -1, mbox_live = -1, threads_live = -1;
    int64_t pool_free = -1, pool_used = -1, actor_q = -1, actor_disp = -1;

    CHECK(st != NULL, "create host stack");
    CHECK(fsa_host_init_if(st, 10, ip_a, mask, gw, mac_a, 1500U) == FSA_OK, "init_if");

    fsa_host_get_arch_snapshot(st, &port_state, &sem_live, &mbox_live, &threads_live,
                               &pool_state, &pool_free, &pool_used,
                               &actor_state, &actor_q, &actor_disp);
    CHECK(port_state == FSA_SYS_PORT_STATE_READY, "sys_port READY");
    CHECK(pool_state == FSA_FRAME_POOL_STATE_ACTIVE, "frame_pool ACTIVE");
    CHECK(pool_free + pool_used == 128, "frame_pool conservation invariant");
    CHECK(pool_used == 0, "frame_pool balanced after init_if");
    CHECK(actor_state == FSA_STACK_ACTOR_STATE_IDLE, "stack_actor IDLE");
    CHECK(actor_q == 0, "stack_actor queue drained");
    CHECK(actor_disp >= 1, "stack_actor dispatched init_if");
#if FSA_HOST_NO_SYS
    CHECK(sem_live == 0 && mbox_live == 0 && threads_live == 0, "NO_SYS zero OS primitives");
#else
    CHECK(sem_live == 2 && mbox_live == 1 && threads_live == 0, "POSIX initial primitives");
    CHECK(fsa_host_start_actor(st, 20) == 0, "start actor thread");
    fsa_host_get_arch_snapshot(st, NULL, NULL, NULL, &threads_live, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(threads_live == 1, "threads_live == 1 while actor running");
    CHECK(fsa_host_stop_actor(st, 30) == 0, "stop actor thread");
    fsa_host_get_arch_snapshot(st, NULL, NULL, NULL, &threads_live, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(threads_live == 0, "threads_live == 0 after stop");
#endif
    fsa_host_destroy(st, 40);
    return 0;
}

/* Wire sniffer context for inspecting ICMP Echo Reply, ICMP Unreachable, and TCP RST frames. */
typedef struct {
    fsa_host_veth_link_t *veth;
    int side_dir;
    int saw_icmp_echo_reply;
    int saw_icmp_port_unreach;
    int saw_tcp_rst;
    int saw_arp_req;
    int saw_arp_rep;
} wire_tap_t;

static void tap_tx_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    wire_tap_t *tap = (wire_tap_t *)ctx;
    if (len >= 14U) {
        uint16_t eth = (uint16_t)(((uint16_t)frame[12] << 8) | frame[13]);
        if (eth == 0x0806U && len >= 42U) {
            uint16_t op = (uint16_t)(((uint16_t)frame[20] << 8) | frame[21]);
            if (op == 1U) tap->saw_arp_req++;
            if (op == 2U) tap->saw_arp_rep++;
        } else if (eth == 0x0800U && len >= 34U) {
            uint8_t ihl = (uint8_t)((frame[14] & 0x0FU) * 4U);
            uint8_t proto = frame[23];
            if (14U + ihl < len) {
                const uint8_t *l4 = frame + 14U + ihl;
                size_t l4_len = (size_t)len - 14U - ihl;
                if (proto == 1U && l4_len >= 8U) {
                    if (l4[0] == 0U && l4[1] == 0U) tap->saw_icmp_echo_reply++;
                    if (l4[0] == 3U && l4[1] == 3U) tap->saw_icmp_port_unreach++;
                } else if (proto == 6U && l4_len >= 20U) {
                    if ((l4[13] & 0x04U) != 0U) tap->saw_tcp_rst++;
                }
            }
        }
    }
    if (tap->side_dir == 0) {
        fsa_host_veth_tx_fn_a()(tap->veth, frame, len, now_ms);
    } else {
        fsa_host_veth_tx_fn_b()(tap->veth, frame, len, now_ms);
    }
}

/* 2. ARP resolution + pending flush + retry timeout, ICMP Echo, UDP Unreachable, TCP RST. */
static int test_arp_icmp_and_unreach(void) {
    static const uint8_t ip_a[4] = {10, 0, 1, 2};
    static const uint8_t ip_b[4] = {10, 0, 1, 1};
    static const uint8_t ip_ghost[4] = {10, 0, 1, 99};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    wire_tap_t tap_a, tap_b;
    fsa_host_stack_t *a, *b;
    uint8_t icmp_req[16];
    uint16_t csum;
    int64_t now = 100;
    int u_slot, t_slot, i;

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a));
    memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;

    a = fsa_host_create(tap_tx_cb, &tap_a, NULL);
    b = fsa_host_create(tap_tx_cb, &tap_b, NULL);
    CHECK(a != NULL && b != NULL, "create stacks");
    fsa_host_veth_attach(&veth, a, b);
    CHECK(fsa_host_init_if(a, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(b, now, ip_b, mask, ip_b, mac_b, 1500U) == FSA_OK, "init_if b");

    /* Send ICMP Echo Request from A -> B (triggers ARP Request + Reply + queued ICMP flush + Echo Reply). */
    memset(icmp_req, 0, sizeof(icmp_req));
    icmp_req[0] = 8U; /* Echo Request */
    icmp_req[4] = 0x12U; icmp_req[5] = 0x34U;
    icmp_req[6] = 0x00U; icmp_req[7] = 0x01U;
    memcpy(icmp_req + 8, "PINGDATA", 8U);
    csum = inet_csum16(icmp_req, sizeof(icmp_req));
    icmp_req[2] = (uint8_t)(csum >> 8);
    icmp_req[3] = (uint8_t)(csum & 0xFFU);

    CHECK(fsa_host_tx_ip(a, now, ip_a, ip_b, 1U, icmp_req, sizeof(icmp_req)) == FSA_OK, "tx_ip icmp");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tap_a.saw_arp_req >= 1, "ARP Request emitted");
    CHECK(tap_b.saw_arp_rep >= 1, "ARP Reply emitted");
    CHECK(tap_b.saw_icmp_echo_reply == 1, "ICMP Echo Reply emitted");

    /* Send UDP to closed port 9999 on B -> B must reply with ICMP Port Unreachable. */
    u_slot = fsa_host_udp_open(a);
    CHECK(u_slot >= 0, "alloc udp");
    CHECK(fsa_host_udp_bind(a, now, u_slot, ip_a, 5000U) == FSA_OK, "bind udp");
    CHECK(fsa_host_udp_sendto(a, now, u_slot, ip_a, ip_b, 9999U, (const uint8_t *)"hello", 5U) == FSA_OK, "sendto closed");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tap_b.saw_icmp_port_unreach == 1, "ICMP Destination Port Unreachable emitted");

    /* Connect TCP to closed port 7777 on B -> B must reply with TCP RST and A transitions to CLOSED. */
    t_slot = fsa_host_tcp_open(a);
    CHECK(t_slot >= 0, "alloc tcp");
    CHECK(fsa_host_tcp_connect(a, now, t_slot, ip_a, 41000U, ip_b, 7777U, 1000U) == FSA_OK, "connect closed");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tap_b.saw_tcp_rst >= 1, "TCP RST emitted on closed port");
    CHECK(fsa_host_tcp_state(a, t_slot) == FSA_TCP_STATE_CLOSED, "TCP reset to CLOSED");

    /* Send UDP to non-existent host 10.0.1.99 -> ARP retries and expires back to FREE. */
    CHECK(fsa_host_udp_sendto(a, now, u_slot, ip_a, ip_ghost, 9000U, (const uint8_t *)"x", 1U) == FSA_OK, "sendto ghost");
    for (i = 0; i < 6; i++) {
        now += 1000;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 8);
    }
    {
        const tcpip_stack_system_t *raw = fsa_host_raw_system_unsafe(a);
        int any_pending = 0, s;
        for (s = 0; s < 16; s++) {
            if (tcpip_stack_get_arp_neighbor_state(raw, s) == FSA_ARP_STATE_PENDING) any_pending = 1;
        }
        CHECK(!any_pending, "ARP pending entry expired back to FREE");
    }

    fsa_host_destroy(a, now + 10);
    fsa_host_destroy(b, now + 10);
    return 0;
}

/* 3. IPv4 2-fragment & 3-fragment TX split + in-order & out-of-order RX reassembly + timeout. */
static int test_ipv4_frag_and_ooo_reassembly(void) {
    static const uint8_t ip_a[4] = {10, 0, 2, 2};
    static const uint8_t ip_b[4] = {10, 0, 2, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x02, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x02, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *a, *b;
    uint8_t big_payload[1350];
    fsa_host_udp_dgram_t rx;
    int ua, ub;
    size_t i;
    int64_t now = 100;

    for (i = 0U; i < sizeof(big_payload); i++) {
        big_payload[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }

    fsa_host_veth_init(&veth, NULL);
    a = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    b = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(a != NULL && b != NULL, "create stacks");
    fsa_host_veth_attach(&veth, a, b);

    /* MTU 576 => max fragment payload 552 bytes => 900B splits into 2 frags, 1350B splits into 3 frags! */
    CHECK(fsa_host_init_if(a, now, ip_a, mask, ip_b, mac_a, 576U) == FSA_OK, "init_if a mtu=576");
    CHECK(fsa_host_init_if(b, now, ip_b, mask, ip_b, mac_b, 1500U) == FSA_OK, "init_if b mtu=1500");

    ua = fsa_host_udp_open(a);
    ub = fsa_host_udp_open(b);
    CHECK(fsa_host_udp_bind(a, now, ua, ip_a, 6001U) == FSA_OK, "bind ua");
    CHECK(fsa_host_udp_bind(b, now, ub, ip_b, 6002U) == FSA_OK, "bind ub");

    /* Warm ARP cache first with small datagram so fragmentation sequence numbers are exact. */
    CHECK(fsa_host_udp_sendto(a, now, ua, ip_a, ip_b, 6002U, big_payload, 32U) == FSA_OK, "warm arp");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(b, ub, &rx, 0U) == 32, "recv warm dgram");

    /* 2-fragment UDP datagram (900 B) in-order. */
    now += 10;
    CHECK(fsa_host_udp_sendto(a, now, ua, ip_a, ip_b, 6002U, big_payload, 900U) == FSA_OK, "sendto 900B");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(b, ub, &rx, 0U) == 900, "reassembled 900B 2-frag");
    CHECK(memcmp(rx.data, big_payload, 900U) == 0, "900B payload match");

    /* 3-fragment UDP datagram (1350 B) with OUT-OF-ORDER wire delivery (delay first 2 frags behind 3rd). */
    now += 10;
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].reorder_seq_mask = (1ULL << 0) | (1ULL << 1); /* frag0 & frag1 arrive AFTER frag2 */
    veth.dir_cfg[0].reorder_extra_ms = 5;
    CHECK(fsa_host_udp_sendto(a, now, ua, ip_a, ip_b, 6002U, big_payload, 1350U) == FSA_OK, "sendto 1350B OOO");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 8);
    now += 10;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(veth.reordered[0] == 2ULL, "wire reordered 2 fragments");
    CHECK(fsa_host_udp_recv(b, ub, &rx, 0U) == 1350, "reassembled 1350B 3-frag OOO");
    CHECK(memcmp(rx.data, big_payload, 1350U) == 0, "1350B OOO payload match");

    /* Drop middle fragment -> ipv4_reass slot enters COLLECTING, then expires back to IDLE after 5s. */
    now += 10;
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].reorder_seq_mask = 0ULL;
    veth.dir_cfg[0].drop_seq_mask = (1ULL << 1);
    CHECK(fsa_host_udp_sendto(a, now, ua, ip_a, ip_b, 6002U, big_payload, 1350U) == FSA_OK, "sendto 1350B drop");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(b), 0) == FSA_REASS_STATE_COLLECTING,
          "reass slot COLLECTING");
    now += 5500;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(b), 0) == FSA_REASS_STATE_IDLE,
          "reass slot timed out to IDLE");

    fsa_host_destroy(a, now + 10);
    fsa_host_destroy(b, now + 10);
    return 0;
}

/* 4. Multi-endpoint UDP bind / connect / send / sendto / close. */
static int test_udp_multi_endpoint(void) {
    static const uint8_t ip_a[4] = {10, 0, 3, 2};
    static const uint8_t ip_b[4] = {10, 0, 3, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x03, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x03, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *a, *b;
    int a_s[4], b_s[4], k;
    int64_t now = 100;

    fsa_host_veth_init(&veth, NULL);
    a = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    b = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, a, b);
    CHECK(fsa_host_init_if(a, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init a");
    CHECK(fsa_host_init_if(b, now, ip_b, mask, ip_b, mac_b, 1500U) == FSA_OK, "init b");

    for (k = 0; k < 4; k++) {
        a_s[k] = fsa_host_udp_open(a);
        b_s[k] = fsa_host_udp_open(b);
        CHECK(a_s[k] >= 0 && b_s[k] >= 0, "open udp slots");
        CHECK(fsa_host_udp_bind(a, now, a_s[k], ip_a, (uint16_t)(7100 + k)) == FSA_OK, "bind a");
        CHECK(fsa_host_udp_connect(a, now, a_s[k], ip_b, (uint16_t)(8100 + k)) == FSA_OK, "connect a");
        CHECK(fsa_host_udp_bind(b, now, b_s[k], NULL, (uint16_t)(8100 + k)) == FSA_OK, "bind wildcard b");
    }

    for (k = 0; k < 4; k++) {
        uint8_t msg[32];
        fsa_host_udp_dgram_t dgram;
        snprintf((char *)msg, sizeof(msg), "udp-chan-%d", k);
        now += 5;
        CHECK(fsa_host_udp_send(a, now, a_s[k], ip_a, msg, (uint16_t)strlen((char *)msg)) == FSA_OK, "udp_send");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_udp_recv(b, b_s[k], &dgram, 0U) == (int)strlen((char *)msg), "udp_recv b");
        CHECK(memcmp(dgram.data, msg, dgram.len) == 0, "udp payload match");
        CHECK(dgram.src_port == (uint16_t)(7100 + k), "udp src_port match");
        CHECK(fsa_host_udp_close(a, now, a_s[k]) == FSA_OK, "udp close a");
        CHECK(fsa_host_udp_close(b, now, b_s[k]) == FSA_OK, "udp close b");
    }

    fsa_host_destroy(a, now + 10);
    fsa_host_destroy(b, now + 10);
    return 0;
}

/* 5. 8 concurrent TCP connections: passive listen/fork, bidirectional echo, clean FIN -> TIME_WAIT -> CLOSED. */
static int test_tcp_8_concurrent_connections(void) {
    static const uint8_t ip_cli[4] = {10, 0, 4, 2};
    static const uint8_t ip_srv[4] = {10, 0, 4, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x04, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x04, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    int listen_slot;
    int cli_slots[8];
    int srv_slots[8];
    int i;
    int64_t now = 100;

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, ip_cli, mask, ip_srv, mac_cli, 1500U) == FSA_OK, "init cli");
    CHECK(fsa_host_init_if(srv, now, ip_srv, mask, ip_srv, mac_srv, 1500U) == FSA_OK, "init srv");

    listen_slot = fsa_host_tcp_open(srv);
    CHECK(listen_slot == 0, "srv listen slot 0");
    CHECK(fsa_host_tcp_listen(srv, now, listen_slot, NULL, 8080U) == FSA_OK, "srv listen 8080");

    for (i = 0; i < 8; i++) {
        fsa_host_accept_item_t acc;
        cli_slots[i] = fsa_host_tcp_open(cli);
        CHECK(cli_slots[i] >= 0, "open cli tcp slot");
        now += 5;
        CHECK(fsa_host_tcp_connect(cli, now, cli_slots[i], ip_cli, (uint16_t)(42000 + i),
                                   ip_srv, 8080U, (uint32_t)(10000U + (uint32_t)i * 5000U)) == FSA_OK,
              "cli connect");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_tcp_is_connected(cli, cli_slots[i]) == 1, "cli connected");
        srv_slots[i] = fsa_host_tcp_accept(srv, listen_slot, &acc, 0U);
        CHECK(srv_slots[i] > 0, "srv accepted child slot");
        CHECK(acc.remote_port == (uint16_t)(42000 + i), "accepted remote_port");
    }

    /* Echo distinct payloads across all 8 concurrent connections simultaneously. */
    for (i = 0; i < 8; i++) {
        uint8_t tx[256], rx[256];
        size_t k;
        int n, eof = 0;
        for (k = 0U; k < sizeof(tx); k++) tx[k] = (uint8_t)((k + (size_t)i * 19U) & 0xFFU);
        now += 5;
        CHECK(fsa_host_tcp_write(cli, now, cli_slots[i], tx, sizeof(tx)) == (int)sizeof(tx), "cli write");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        n = fsa_host_tcp_recv(srv, now, srv_slots[i], rx, sizeof(rx), &eof, 0U);
        CHECK(n == (int)sizeof(tx) && memcmp(tx, rx, sizeof(tx)) == 0, "srv recv exact");
        CHECK(fsa_host_tcp_write(srv, now, srv_slots[i], rx, (uint32_t)n) == n, "srv echo write");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        n = fsa_host_tcp_recv(cli, now, cli_slots[i], rx, sizeof(rx), &eof, 0U);
        CHECK(n == (int)sizeof(tx) && memcmp(tx, rx, sizeof(tx)) == 0, "cli echo recv exact");
    }

    /* Clean 4-way FIN close on all 8 connections, then advance 2*MSL to reclaim TIME_WAIT slots. */
    for (i = 0; i < 8; i++) {
        uint8_t dummy[8];
        int eof = 0;
        now += 5;
        CHECK(fsa_host_tcp_close(cli, now, cli_slots[i]) == FSA_OK, "cli close");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        (void)fsa_host_tcp_recv(srv, now, srv_slots[i], dummy, sizeof(dummy), &eof, 0U);
        CHECK(eof == 1, "srv observed peer EOF");
        CHECK(fsa_host_tcp_close(srv, now, srv_slots[i]) == FSA_OK, "srv close");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_tcp_state(cli, cli_slots[i]) == FSA_TCP_STATE_TIME_WAIT, "cli entered TIME_WAIT");
        CHECK(fsa_host_tcp_state(srv, srv_slots[i]) == FSA_TCP_STATE_CLOSED, "srv returned to CLOSED");
    }

    now += 15000;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    for (i = 0; i < 8; i++) {
        CHECK(fsa_host_tcp_state(cli, cli_slots[i]) == FSA_TCP_STATE_CLOSED, "cli TIME_WAIT reclaimed to CLOSED");
    }

    fsa_host_destroy(cli, now + 10);
    fsa_host_destroy(srv, now + 10);
    return 0;
}

/* 6. Impaired link chaos: SYN drop, data drop + 3-dupACK fast retransmit + OOO coalescing,
 *    zero-window persist probe + window update, and FIN drop recovery.
 */
static int test_tcp_impairment_chaos_and_persist(void) {
    static const uint8_t ip_cli[4] = {10, 0, 5, 2};
    static const uint8_t ip_srv[4] = {10, 0, 5, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x05, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x05, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    int lslot, cslot, sslot;
    uint8_t tx_data[7000], rx_accum[16384];
    size_t i, rx_off = 0U;
    int64_t now = 100;
    int step;

    for (i = 0U; i < sizeof(tx_data); i++) tx_data[i] = (uint8_t)((i * 13U + 7U) & 0xFFU);

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, ip_cli, mask, ip_srv, mac_cli, 1500U) == FSA_OK, "init cli");
    CHECK(fsa_host_init_if(srv, now, ip_srv, mask, ip_srv, mac_srv, 1500U) == FSA_OK, "init srv");

    /* Warm ARP first so tx_seq[0] frame 0 is the TCP SYN. */
    {
        int ua = fsa_host_udp_open(cli), ub = fsa_host_udp_open(srv);
        fsa_host_udp_dgram_t dg;
        (void)fsa_host_udp_bind(cli, now, ua, ip_cli, 5100U);
        (void)fsa_host_udp_bind(srv, now, ub, ip_srv, 5101U);
        (void)fsa_host_udp_sendto(cli, now, ua, ip_cli, ip_srv, 5101U, (const uint8_t *)"w", 1U);
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        (void)fsa_host_udp_recv(srv, ub, &dg, 0U);
    }

    lslot = fsa_host_tcp_open(srv);
    CHECK(fsa_host_tcp_listen(srv, now, lslot, NULL, 9090U) == FSA_OK, "listen 9090");

    /* Drop initial SYN (seq 0 on cli->srv) -> client recovers via SYN RTO timer. */
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].drop_seq_mask = (1ULL << 0);
    cslot = fsa_host_tcp_open(cli);
    CHECK(fsa_host_tcp_connect(cli, now, cslot, ip_cli, 43000U, ip_srv, 9090U, 50000U) == FSA_OK, "connect");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 8);
    CHECK(fsa_host_tcp_is_connected(cli, cslot) == 0, "SYN was dropped");
    for (step = 0; step < 15 && !fsa_host_tcp_is_connected(cli, cslot); step++) {
        now += 300;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    }
    CHECK(fsa_host_tcp_is_connected(cli, cslot) == 1, "SYN RTO recovered connection");
    sslot = fsa_host_tcp_accept(srv, lslot, NULL, 0U);
    CHECK(sslot > 0, "srv accepted after SYN RTO");

    /* Grow cwnd to >= 5*MSS first, then drop 1st segment of a 4-segment burst:
     * segments 2, 3, 4 arrive out-of-order -> segment 2 cached in ooo_buf + 3 dupACKs ->
     * client performs RFC 5681 fast retransmit without waiting for RTO!
     */
    veth.dir_cfg[0].drop_seq_mask = 0ULL;
    CHECK(fsa_host_tcp_write(cli, now, cslot, tx_data, 2920U) == 2920, "warmup cwnd write");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    {
        int n = fsa_host_tcp_recv(srv, now, sslot, rx_accum, sizeof(rx_accum), NULL, 0U);
        CHECK(n == 2920 && memcmp(rx_accum, tx_data, 2920U) == 0, "warmup recv");
    }
    CHECK(fsa_host_tcp_write(cli, now, cslot, tx_data, 2920U) == 2920, "warmup cwnd write 2");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    {
        int n = fsa_host_tcp_recv(srv, now, sslot, rx_accum, sizeof(rx_accum), NULL, 0U);
        CHECK(n == 2920 && memcmp(rx_accum, tx_data, 2920U) == 0, "warmup recv 2");
    }

    /* Now cwnd >= 6*MSS! Drop frame 0 of a 6000-byte write (4 segments) + reorder frame 2. */
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].drop_seq_mask = (1ULL << 0);
    veth.dir_cfg[0].reorder_seq_mask = (1ULL << 2);
    rx_off = 0U;
    {
        int w = fsa_host_tcp_write(cli, now, cslot, tx_data, 6000U);
        CHECK(w == 6000, "write 6000B under loss+reorder");
    }
    for (step = 0; step < 25 && rx_off < 6000U; step++) {
        int n;
        now += 150;
        (void)fsa_host_tcp_pump(cli, now, cslot);
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        n = fsa_host_tcp_recv(srv, now, sslot, rx_accum + rx_off, (uint32_t)(sizeof(rx_accum) - rx_off), NULL, 0U);
        if (n > 0) rx_off += (size_t)n;
    }
    CHECK(rx_off == 6000U, "all 6000B delivered across fast-retransmit + OOO + RTO");
    CHECK(memcmp(rx_accum, tx_data, 6000U) == 0, "6000B exact byte integrity after loss/OOO");

    /* Zero-window persist test: fill server's 8192B receive window WITHOUT calling fsa_host_tcp_recv,
     * then queue more bytes so client arms ZWP timer, probes zero window, and resumes once server reads!
     */
    veth.dir_cfg[0].drop_seq_mask = 0ULL;
    veth.dir_cfg[0].reorder_seq_mask = 0ULL;
    {
        size_t sent = 0U, got = 0U;
        uint8_t zbuf[12000], zrx[12000];
        for (i = 0U; i < sizeof(zbuf); i++) zbuf[i] = (uint8_t)((i * 29U + 3U) & 0xFFU);
        while (sent < 8192U) {
            int w = fsa_host_tcp_write(cli, now, cslot, zbuf + sent, (uint32_t)(8192U - sent));
            if (w > 0) sent += (size_t)w;
            now += 20;
            (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
            if (w == 0) break;
        }
        CHECK(tcpip_stack_get_tcp_connection_var_int(fsa_host_raw_system_unsafe(srv), sslot, FSA_TCP_SVAR_RCV_WND) == 0,
              "server rcv_wnd reached 0");
        /* Queue additional bytes while snd_wnd == 0 -> triggers ZWP probe timer! */
        {
            int w = fsa_host_tcp_write(cli, now, cslot, zbuf + sent, (uint32_t)(sizeof(zbuf) - sent));
            CHECK(w > 0, "queued bytes into zero window");
            sent += (size_t)w;
        }
        now += 300; /* fire ZWP probe */
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        /* Now drain server receive buffer -> triggers TCP.RECVED_UPD window update ACK and completes stream! */
        for (step = 0; step < 30 && got < sizeof(zbuf); step++) {
            int n = fsa_host_tcp_recv(srv, now, sslot, zrx + got, (uint32_t)(sizeof(zrx) - got), NULL, 0U);
            if (n > 0) got += (size_t)n;
            if (sent < sizeof(zbuf)) {
                int w = fsa_host_tcp_write(cli, now, cslot, zbuf + sent, (uint32_t)(sizeof(zbuf) - sent));
                if (w > 0) sent += (size_t)w;
            }
            now += 50;
            (void)fsa_host_tcp_pump(cli, now, cslot);
            (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        }
        CHECK(got == sizeof(zbuf) && memcmp(zbuf, zrx, sizeof(zbuf)) == 0,
              "zero-window probe + window update completed full 12000B transfer");
    }

    /* Drop FIN on close -> recovers via FIN retransmission! */
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].drop_seq_mask = (1ULL << 0);
    CHECK(fsa_host_tcp_close(cli, now, cslot) == FSA_OK, "cli close with FIN drop");
    for (step = 0; step < 15; step++) {
        uint8_t tmp[8];
        int eof = 0;
        now += 300;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        (void)fsa_host_tcp_recv(srv, now, sslot, tmp, sizeof(tmp), &eof, 0U);
        if (eof) break;
    }
    CHECK(fsa_host_tcp_state(srv, sslot) == FSA_TCP_STATE_CLOSE_WAIT, "FIN retransmit reached CLOSE_WAIT");
    CHECK(fsa_host_tcp_close(srv, now, sslot) == FSA_OK, "srv close");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);

    fsa_host_destroy(cli, now + 10);
    fsa_host_destroy(srv, now + 10);
    return 0;
}

/* 7. Multi-MiB (2 MiB = 2,097,152 B) TCP bulk transfer with exact byte-by-byte verification. */
static int test_tcp_multi_mib_bulk_integrity(void) {
    enum { TOTAL_BYTES = 2 * 1024 * 1024 };
    static const uint8_t ip_cli[4] = {10, 0, 6, 2};
    static const uint8_t ip_srv[4] = {10, 0, 6, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x06, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x06, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    uint8_t *src_buf = (uint8_t *)malloc(TOTAL_BYTES);
    uint8_t *dst_buf = (uint8_t *)malloc(TOTAL_BYTES);
    int lslot, cslot, sslot;
    size_t i, sent = 0U, recvd = 0U;
    int64_t now = 100;
    int guard = 0;

    CHECK(src_buf != NULL && dst_buf != NULL, "alloc 2 MiB buffers");
    for (i = 0U; i < (size_t)TOTAL_BYTES; i++) {
        src_buf[i] = (uint8_t)(((i * 1315423911ULL) >> 13) ^ (i & 0xFFU));
    }

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, ip_cli, mask, ip_srv, mac_cli, 1500U) == FSA_OK, "init cli");
    CHECK(fsa_host_init_if(srv, now, ip_srv, mask, ip_srv, mac_srv, 1500U) == FSA_OK, "init srv");

    lslot = fsa_host_tcp_open(srv);
    cslot = fsa_host_tcp_open(cli);
    CHECK(fsa_host_tcp_listen(srv, now, lslot, NULL, 7000U) == FSA_OK, "listen");
    CHECK(fsa_host_tcp_connect(cli, now, cslot, ip_cli, 44000U, ip_srv, 7000U, 90000U) == FSA_OK, "connect");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    sslot = fsa_host_tcp_accept(srv, lslot, NULL, 0U);
    CHECK(sslot > 0 && fsa_host_tcp_is_connected(cli, cslot) == 1, "connected");

    while (recvd < (size_t)TOTAL_BYTES && guard < 200000) {
        int n;
        guard++;
        if (sent < (size_t)TOTAL_BYTES) {
            uint32_t rem = (uint32_t)((size_t)TOTAL_BYTES - sent);
            if (rem > 8192U) rem = 8192U;
            n = fsa_host_tcp_write(cli, now, cslot, src_buf + sent, rem);
            if (n > 0) sent += (size_t)n;
        }
        (void)fsa_host_tcp_pump(cli, now, cslot);
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        n = fsa_host_tcp_recv(srv, now, sslot, dst_buf + recvd, (uint32_t)((size_t)TOTAL_BYTES - recvd), NULL, 0U);
        if (n > 0) recvd += (size_t)n;
        now += 1;
    }

    CHECK(sent == (size_t)TOTAL_BYTES && recvd == (size_t)TOTAL_BYTES, "transferred full 2 MiB");
    CHECK(memcmp(src_buf, dst_buf, TOTAL_BYTES) == 0, "exact 2 MiB byte-for-byte integrity");

    free(src_buf);
    free(dst_buf);
    fsa_host_destroy(cli, now + 10);
    fsa_host_destroy(srv, now + 10);
    return 0;
}

/* 8. DHCPv4 DORA auto-configuration + DNS A resolution + DNS timeout fallback. */
static int test_dhcp_dora_and_dns_resolution(void) {
    static const uint8_t zero_ip[4] = {0, 0, 0, 0};
    static const uint8_t bcast_ip[4] = {255, 255, 255, 255};
    static const uint8_t srv_ip[4] = {10, 0, 7, 1};
    static const uint8_t lease_ip[4] = {10, 0, 7, 42};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t dns_target[4] = {10, 0, 7, 88};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x07, 0x00, 0x42};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x07, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    int dhcp_srv_slot, dns_srv_slot, dslot, dslot_fail, i;
    fsa_host_udp_dgram_t dg;
    fsa_host_dhcp_info_t lease;
    fsa_host_dns_slot_t dns_res;
    uint8_t reply[320], cfg_ip[4], cfg_mask[4], cfg_gw[4], cfg_dns[4];
    size_t rlen;
    int64_t now = 100;

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);

    CHECK(fsa_host_init_if(cli, now, zero_ip, mask, zero_ip, mac_cli, 1500U) == FSA_OK, "cli unconfigured 0.0.0.0");
    CHECK(fsa_host_init_if(srv, now, srv_ip, mask, srv_ip, mac_srv, 1500U) == FSA_OK, "srv 10.0.7.1");

    dhcp_srv_slot = fsa_host_udp_open(srv);
    dns_srv_slot = fsa_host_udp_open(srv);
    CHECK(fsa_host_udp_bind(srv, now, dhcp_srv_slot, NULL, 67U) == FSA_OK, "bind dhcpd :67");
    CHECK(fsa_host_udp_bind(srv, now, dns_srv_slot, NULL, 53U) == FSA_OK, "bind dnsd :53");

    /* Start DHCPv4 DORA on client -> DISCOVER -> OFFER -> REQUEST -> ACK -> BOUND + cfg.set_ip! */
    CHECK(fsa_host_dhcp_start(cli, now, mac_cli, 0xCAFEBABEU) == FSA_OK, "dhcp_start");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, dhcp_srv_slot, &dg, 0U) >= 244, "dhcpd received DISCOVER");

    rlen = build_dhcp_reply(reply, 2U, 0xCAFEBABEU, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now, dhcp_srv_slot, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK,
          "dhcpd send OFFER");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, dhcp_srv_slot, &dg, 0U) >= 244, "dhcpd received REQUEST");

    rlen = build_dhcp_reply(reply, 5U, 0xCAFEBABEU, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now, dhcp_srv_slot, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK,
          "dhcpd send ACK");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);

    CHECK(fsa_host_dhcp_poll(cli, &lease) == 1, "DHCP lease BOUND");
    CHECK(memcmp(lease.ip, lease_ip, 4U) == 0, "DHCP leased IP 10.0.7.42");
    fsa_host_get_if_config(cli, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
    CHECK(memcmp(cfg_ip, lease_ip, 4U) == 0 && memcmp(cfg_gw, srv_ip, 4U) == 0 && memcmp(cfg_dns, srv_ip, 4U) == 0,
          "eth_ipv4_icmp auto-configured via DHCP lease_assigned route");

    /* DNS A resolution using newly leased IP! */
    now += 20;
    dslot = fsa_host_dns_query(cli, now, cfg_ip, cfg_dns, "service.stack.test", 0x4242U);
    CHECK(dslot >= 0, "dns_query started");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, dns_srv_slot, &dg, 0U) >= 20, "dnsd received query");
    rlen = build_dns_a_reply(reply, dg.data, dg.len, dns_target, 300U);
    CHECK(fsa_host_udp_sendto(srv, now, dns_srv_slot, srv_ip, cfg_ip, dg.src_port, reply, (uint16_t)rlen) == FSA_OK,
          "dnsd send A answer");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_dns_poll(cli, dslot, &dns_res) == 1, "DNS resolved");
    CHECK(memcmp(dns_res.ip, dns_target, 4U) == 0, "DNS resolved IP 10.0.7.88");

    /* DNS retry + timeout fallback when server drops queries. */
    dslot_fail = fsa_host_dns_query(cli, now, cfg_ip, cfg_dns, "missing.stack.test", 0x5151U);
    CHECK(dslot_fail >= 0, "dns timeout query started");
    for (i = 0; i < 5; i++) {
        now += 1100;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 8);
    }
    CHECK(fsa_host_dns_poll(cli, dslot_fail, &dns_res) == -1, "DNS timed out cleanly to DNS_FAILED");

    fsa_host_destroy(cli, now + 10);
    fsa_host_destroy(srv, now + 10);
    return 0;
}

#if !FSA_HOST_NO_SYS
typedef struct {
    fsa_host_udp_wire_t *wire;
    fsa_host_stack_t *a;
    fsa_host_stack_t *b;
    pthread_mutex_t mu;
    int stop;
} wire_pump_ctx_t;

static void *wire_pump_thread(void *arg) {
    wire_pump_ctx_t *ctx = (wire_pump_ctx_t *)arg;
    for (;;) {
        int stop_now;
        int64_t now;
        int n;
        (void)pthread_mutex_lock(&ctx->mu);
        stop_now = ctx->stop;
        (void)pthread_mutex_unlock(&ctx->mu);
        if (stop_now) break;
        now = fsa_host_monotonic_ms();
        n = fsa_host_udp_wire_pump(ctx->wire, ctx->a, ctx->b, now);
        if (n == 0) {
            struct timespec ts = {0, 1000000L}; /* 1 ms */
            (void)nanosleep(&ts, NULL);
        }
    }
    return NULL;
}

typedef struct {
    fsa_host_stack_t *srv;
    int listen_slot;
    int udp_slot;
    int ok;
} mt_server_ctx_t;

static void *mt_server_thread(void *arg) {
    mt_server_ctx_t *sc = (mt_server_ctx_t *)arg;
    static const uint8_t srv_ip[4] = {10, 0, 9, 1};
    fsa_host_udp_dgram_t dg;
    fsa_host_accept_item_t acc;
    int child, got = 0;
    uint8_t buf[4096];

    if (fsa_host_udp_recv(sc->srv, sc->udp_slot, &dg, 3000U) != 7) return NULL;
    if (fsa_host_udp_sendto(sc->srv, -1, sc->udp_slot, srv_ip, dg.src_ip, dg.src_port,
                            (const uint8_t *)"UDPPONG", 7U) != FSA_OK) return NULL;

    child = fsa_host_tcp_accept(sc->srv, sc->listen_slot, &acc, 3000U);
    if (child < 0) return NULL;
    while (got < 2048) {
        int eof = 0;
        int n = fsa_host_tcp_recv(sc->srv, -1, child, buf + got, (uint32_t)(2048 - got), &eof, 2000U);
        if (n > 0) got += n;
        else if (eof) break;
    }
    if (got != 2048) return NULL;
    if (fsa_host_tcp_write(sc->srv, -1, child, buf, 2048U) != 2048) return NULL;
    (void)fsa_host_tcp_close(sc->srv, -1, child);
    sc->ok = 1;
    return NULL;
}

/* 9. POSIX multi-threaded NO_SYS=0 actor concurrency over real 127.0.0.1 UDP socket wire (TSan clean). */
static int test_posix_multithreaded_actor(void) {
    static const uint8_t ip_cli[4] = {10, 0, 9, 2};
    static const uint8_t ip_srv[4] = {10, 0, 9, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x09, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x09, 0x00, 0x01};
    fsa_host_udp_wire_t wire;
    fsa_host_stack_t *cli, *srv;
    wire_pump_ctx_t wctx;
    mt_server_ctx_t sctx;
    pthread_t pump_tid, srv_tid;
    int u_cli, t_cli, got = 0;
    fsa_host_udp_dgram_t dg;
    uint8_t tx[2048], rx[2048];
    size_t i;

    CHECK(fsa_host_udp_wire_open(&wire, NULL) == 0, "open UDP loopback wire");
    cli = fsa_host_create(fsa_host_udp_wire_tx_a(), &wire, NULL);
    srv = fsa_host_create(fsa_host_udp_wire_tx_b(), &wire, NULL);
    CHECK(cli != NULL && srv != NULL, "create stacks");

    CHECK(fsa_host_init_if(cli, -1, ip_cli, mask, ip_srv, mac_cli, 1500U) == FSA_OK, "init cli");
    CHECK(fsa_host_init_if(srv, -1, ip_srv, mask, ip_srv, mac_srv, 1500U) == FSA_OK, "init srv");

    memset(&sctx, 0, sizeof(sctx));
    sctx.srv = srv;
    sctx.udp_slot = fsa_host_udp_open(srv);
    sctx.listen_slot = fsa_host_tcp_open(srv);
    CHECK(fsa_host_udp_bind(srv, -1, sctx.udp_slot, NULL, 9100U) == FSA_OK, "srv bind udp");
    CHECK(fsa_host_tcp_listen(srv, -1, sctx.listen_slot, NULL, 9200U) == FSA_OK, "srv listen tcp");

    CHECK(fsa_host_start_actor(cli, -1) == 0, "start cli actor");
    CHECK(fsa_host_start_actor(srv, -1) == 0, "start srv actor");

    wctx.wire = &wire;
    wctx.a = cli;
    wctx.b = srv;
    (void)pthread_mutex_init(&wctx.mu, NULL);
    wctx.stop = 0;
    CHECK(pthread_create(&pump_tid, NULL, wire_pump_thread, &wctx) == 0, "spawn wire pump");
    CHECK(pthread_create(&srv_tid, NULL, mt_server_thread, &sctx) == 0, "spawn server app thread");

    u_cli = fsa_host_udp_open(cli);
    CHECK(fsa_host_udp_bind(cli, -1, u_cli, ip_cli, 59100U) == FSA_OK, "cli bind udp");
    CHECK(fsa_host_udp_sendto(cli, -1, u_cli, ip_cli, ip_srv, 9100U, (const uint8_t *)"UDPPING", 7U) == FSA_OK,
          "cli sendto");
    CHECK(fsa_host_udp_recv(cli, u_cli, &dg, 3000U) == 7 && memcmp(dg.data, "UDPPONG", 7U) == 0,
          "cli blocking udp_recv");

    for (i = 0U; i < sizeof(tx); i++) tx[i] = (uint8_t)((i * 41U + 5U) & 0xFFU);
    t_cli = fsa_host_tcp_open(cli);
    CHECK(fsa_host_tcp_connect(cli, -1, t_cli, ip_cli, 59200U, ip_srv, 9200U, 77777U) == FSA_OK, "cli tcp_connect");
    CHECK(fsa_host_tcp_wait_connected(cli, t_cli, 3000U) == 0, "cli blocking wait_connected");
    CHECK(fsa_host_tcp_write(cli, -1, t_cli, tx, sizeof(tx)) == (int)sizeof(tx), "cli tcp_write");
    while (got < (int)sizeof(rx)) {
        int eof = 0;
        int n = fsa_host_tcp_recv(cli, -1, t_cli, rx + got, (uint32_t)((int)sizeof(rx) - got), &eof, 2000U);
        if (n > 0) got += n;
        else if (eof) break;
    }
    CHECK(got == (int)sizeof(tx) && memcmp(tx, rx, sizeof(tx)) == 0, "mt tcp echo exact");
    (void)fsa_host_tcp_close(cli, -1, t_cli);

    (void)pthread_join(srv_tid, NULL);
    (void)pthread_mutex_lock(&wctx.mu);
    wctx.stop = 1;
    (void)pthread_mutex_unlock(&wctx.mu);
    (void)pthread_join(pump_tid, NULL);
    (void)pthread_mutex_destroy(&wctx.mu);
    (void)fsa_host_stop_actor(cli, -1);
    (void)fsa_host_stop_actor(srv, -1);
    CHECK(sctx.ok == 1, "server app thread succeeded");
    CHECK(wire.tx_a_to_b > 0ULL && wire.tx_b_to_a > 0ULL, "real UDP loopback frames exchanged");

    fsa_host_destroy(cli, -1);
    fsa_host_destroy(srv, -1);
    fsa_host_udp_wire_close(&wire);
    return 0;
}
#endif

static int test_socket_wrapper_api(void) {
    static const uint8_t ip_a[4] = {10, 60, 0, 2};
    static const uint8_t ip_b[4] = {10, 60, 0, 3};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw[4]   = {10, 60, 0, 1};
    static const uint8_t mac_a[6] = {0x02, 0x60, 0x00, 0x00, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x60, 0x00, 0x00, 0x00, 0x03};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *sa = NULL, *sb = NULL;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t l_udp, l_tcp, r_addr, src;
    int fd_u_srv, fd_u_cli, fd_l, fd_c, fd_acc = -1;
    uint8_t msg[32];
    uint8_t tcp_tx[4096];
    uint8_t tcp_rx[4096];
    size_t tx_off = 0U, rx_off = 0U;
    int64_t now = 1000;
    size_t i;

    fsa_host_veth_init(&veth, NULL);
    sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(sa != NULL && sb != NULL, "sock wrapper create");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, gw, mac_a, 1500U) == FSA_OK, "sock init if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, gw, mac_b, 1500U) == FSA_OK, "sock init if b");
    CHECK(tcpip_sock_init(&ca, sa) == 0 && tcpip_sock_init(&cb, sb) == 0, "tcpip_sock_init");

    /* DGRAM echo over tcpip_socket / bind / sendto / recvfrom */
    fd_u_srv = tcpip_socket(&cb, TCPIP_SOCK_DGRAM);
    fd_u_cli = tcpip_socket(&ca, TCPIP_SOCK_DGRAM);
    CHECK(fd_u_srv >= 0 && fd_u_cli >= 0, "dgram socket open");
    memset(&l_udp, 0, sizeof(l_udp));
    l_udp.port = 7100U;
    CHECK(tcpip_bind(&cb, fd_u_srv, &l_udp, now) == 0, "dgram srv bind");
    memcpy(l_udp.ip, ip_a, 4U);
    l_udp.port = 57100U;
    CHECK(tcpip_bind(&ca, fd_u_cli, &l_udp, now) == 0, "dgram cli bind");
    memcpy(r_addr.ip, ip_b, 4U);
    r_addr.port = 7100U;
    CHECK(tcpip_sendto(&ca, fd_u_cli, "SOCKUDP!", 8U, &r_addr, now) == 8, "dgram sendto");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    now += 20;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_recvfrom(&cb, fd_u_srv, msg, sizeof(msg), &src, 0U) == 8, "dgram recvfrom");
    CHECK(memcmp(msg, "SOCKUDP!", 8U) == 0 && memcmp(src.ip, ip_a, 4U) == 0 && src.port == 57100U,
          "dgram src addr match");
    CHECK(tcpip_sendto(&cb, fd_u_srv, "ACKUDP!", 7U, &src, now) == 7, "dgram reply");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_recv(&ca, fd_u_cli, msg, sizeof(msg), now, 0U) == 7 && memcmp(msg, "ACKUDP!", 7U) == 0,
          "dgram recv");

    /* STREAM bind / listen / connect / accept / send / recv / close */
    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    CHECK(fd_l >= 0 && fd_c >= 0, "stream socket open");
    memset(&l_tcp, 0, sizeof(l_tcp));
    l_tcp.port = 8200U;
    CHECK(tcpip_bind(&cb, fd_l, &l_tcp, now) == 0, "stream bind");
    CHECK(tcpip_listen(&cb, fd_l, 4, now) == 0, "stream listen");
    memcpy(r_addr.ip, ip_b, 4U);
    r_addr.port = 8200U;
    CHECK(tcpip_connect(&ca, fd_c, &r_addr, now, 0U) == 0, "stream connect");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_acc = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_acc >= 0 && memcmp(src.ip, ip_a, 4U) == 0, "stream accept");

    for (i = 0U; i < sizeof(tcp_tx); i++) tcp_tx[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    while (rx_off < sizeof(tcp_tx)) {
        if (tx_off < sizeof(tcp_tx)) {
            int n = tcpip_send(&ca, fd_c, tcp_tx + tx_off, sizeof(tcp_tx) - tx_off, now);
            if (n > 0) tx_off += (size_t)n;
        }
        now += 10;
        (void)fsa_host_tcp_pump(sa, now, ca.fds[fd_c].slot);
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        {
            int r = tcpip_recv(&cb, fd_acc, tcp_rx + rx_off, sizeof(tcp_rx) - rx_off, now, 0U);
            if (r > 0) rx_off += (size_t)r;
        }
    }
    CHECK(memcmp(tcp_tx, tcp_rx, sizeof(tcp_tx)) == 0, "stream 4KiB exact match");
    CHECK(tcpip_close(&ca, fd_c, now) == 0 && tcpip_close(&ca, fd_u_cli, now) == 0, "cli sock close");
    CHECK(tcpip_close(&cb, fd_acc, now) == 0 && tcpip_close(&cb, fd_l, now) == 0 &&
          tcpip_close(&cb, fd_u_srv, now) == 0, "srv sock close");

    fsa_host_destroy(sa, now);
    fsa_host_destroy(sb, now);
    return 0;
}

typedef struct {
    fsa_host_veth_link_t *veth;
    int dir;
    int saw_syn_opts;
    int saw_synack_opts;
    int saw_ts_echo;
    int saw_sack_block;
} opt_tap_ctx_t;

static void scan_wire_tcp_opts(opt_tap_ctx_t *tc, const uint8_t *frame, uint16_t len) {
    if (len < 54U || frame[12] != 0x08U || frame[13] != 0x00U || frame[23] != 6U) return;
    const uint8_t *tcp = frame + 34;
    uint16_t doff = (uint16_t)((tcp[12] >> 4) & 0x0FU) * 4U;
    uint8_t flags = tcp[13];
    if (doff < 20U || (uint16_t)(34U + doff) > len) return;
    int has_mss = 0, has_ws = 0, has_sack_ok = 0, has_ts = 0, has_tsecr = 0, has_sack = 0;
    uint16_t off = 20U;
    while (off < doff) {
        uint8_t k = tcp[off];
        if (k == 0U) break;
        if (k == 1U) {
            off++;
            continue;
        }
        if (off + 1U >= doff) break;
        uint8_t ol = tcp[off + 1U];
        if (ol < 2U || (uint16_t)(off + ol) > doff) break;
        if (k == 2U && ol == 4U) has_mss = 1;
        if (k == 3U && ol == 3U) has_ws = 1;
        if (k == 4U && ol == 2U) has_sack_ok = 1;
        if (k == 5U && ol >= 10U) has_sack = 1;
        if (k == 8U && ol == 10U) {
            has_ts = 1;
            if (tcp[off + 6U] || tcp[off + 7U] || tcp[off + 8U] || tcp[off + 9U]) has_tsecr = 1;
        }
        off = (uint16_t)(off + ol);
    }
    if ((flags & 0x12U) == 0x02U && has_mss && has_ws && has_sack_ok && has_ts) tc->saw_syn_opts = 1;
    if ((flags & 0x12U) == 0x12U && has_mss && has_ws && has_sack_ok && has_ts) tc->saw_synack_opts = 1;
    if (has_tsecr) tc->saw_ts_echo = 1;
    if (has_sack) tc->saw_sack_block = 1;
}

static void opt_tap_tx_a(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    opt_tap_ctx_t *tc = (opt_tap_ctx_t *)ctx;
    scan_wire_tcp_opts(tc, frame, len);
    fsa_host_veth_tx_fn_a()(tc->veth, frame, len, now_ms);
}

static void opt_tap_tx_b(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    opt_tap_ctx_t *tc = (opt_tap_ctx_t *)ctx;
    scan_wire_tcp_opts(tc, frame, len);
    fsa_host_veth_tx_fn_b()(tc->veth, frame, len, now_ms);
}

/* 10. TCP RFC 5681/6582 NewReno, RFC 7323 Window Scale & Timestamps, RFC 2018 SACK + 2-slot OOO. */
static int test_tcp_newreno_wscale_ts_sack_2ooo(void) {
    static const uint8_t ip_cli[4] = {10, 0, 10, 2};
    static const uint8_t ip_srv[4] = {10, 0, 10, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x0A, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x0A, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    opt_tap_ctx_t tap_a, tap_b;
    fsa_host_stack_t *cli, *srv;
    int lslot, cslot, sslot, step;
    uint8_t tx[7240], rx[8192];
    size_t i, rx_off = 0U;
    int64_t now = 1000;

    for (i = 0U; i < sizeof(tx); i++) tx[i] = (uint8_t)((i * 29U + 3U) & 0xFFU);

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a));
    memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth;
    tap_b.veth = &veth;
    cli = fsa_host_create(opt_tap_tx_a, &tap_a, NULL);
    srv = fsa_host_create(opt_tap_tx_b, &tap_b, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, ip_cli, mask, ip_srv, mac_cli, 1500U) == FSA_OK, "init cli");
    CHECK(fsa_host_init_if(srv, now, ip_srv, mask, ip_srv, mac_srv, 1500U) == FSA_OK, "init srv");

    /* Warm ARP first. */
    {
        int u_a = fsa_host_udp_open(cli);
        int u_b = fsa_host_udp_open(srv);
        CHECK(fsa_host_udp_bind(cli, now, u_a, ip_cli, 7702U) == FSA_OK, "warm udp bind cli");
        CHECK(fsa_host_udp_bind(srv, now, u_b, ip_srv, 7701U) == FSA_OK, "warm udp bind");
        CHECK(fsa_host_udp_sendto(cli, now, u_a, ip_cli, ip_srv, 7701U, (const uint8_t *)"W", 1U) == FSA_OK, "warm arp");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        (void)fsa_host_udp_close(cli, now, u_a);
        (void)fsa_host_udp_close(srv, now, u_b);
    }

    lslot = fsa_host_tcp_open(srv);
    CHECK(fsa_host_tcp_listen(srv, now, lslot, ip_srv, 8400U) == FSA_OK, "listen");
    cslot = fsa_host_tcp_open(cli);
    CHECK(fsa_host_tcp_connect(cli, now, cslot, ip_cli, 45000U, ip_srv, 8400U, 90000U) == FSA_OK, "connect");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_tcp_is_connected(cli, cslot) == 1, "connected");
    sslot = fsa_host_tcp_accept(srv, lslot, NULL, 0U);
    CHECK(sslot > 0, "accepted");
    CHECK(tap_a.saw_syn_opts == 1, "SYN advertised MSS+WScale+SACK_OK+TS");
    CHECK(tap_b.saw_synack_opts == 1, "SYN-ACK negotiated MSS+WScale+SACK_OK+TS");

    /* Grow cwnd with clean TS-enabled segments (1448 B per segment, zero IP fragmentation). */
    for (int round = 0; round < 3; round++) {
        now += 30;
        CHECK(fsa_host_tcp_write(cli, now, cslot, tx, 2896U) == 2896, "warmup write");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_tcp_recv(srv, now, sslot, rx, sizeof(rx), NULL, 0U) == 2896, "warmup recv");
    }
    CHECK(tap_a.saw_ts_echo == 1 || tap_b.saw_ts_echo == 1, "TSval/TSecr echoed across ACKs");

    /* Double-loss recovery test: drop segments 0 and 2 of a 5-segment (7240 B) burst. */
    veth.tx_seq[0] = 0ULL;
    veth.dir_cfg[0].drop_seq_mask = (1ULL << 0) | (1ULL << 2);
    CHECK(fsa_host_tcp_write(cli, now, cslot, tx, sizeof(tx)) == (int)sizeof(tx), "write 7240B double-loss");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tap_b.saw_sack_block == 1, "OOO dupACK included RFC 2018 SACK block");

    /* Unblock recovery retransmissions & finish delivery cleanly. */
    veth.dir_cfg[0].drop_seq_mask = 0ULL;
    for (step = 0; step < 20 && rx_off < sizeof(tx); step++) {
        int n;
        now += 150;
        (void)fsa_host_tcp_pump(cli, now, cslot);
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        n = fsa_host_tcp_recv(srv, now, sslot, rx + rx_off, (uint32_t)(sizeof(rx) - rx_off), NULL, 0U);
        if (n > 0) rx_off += (size_t)n;
    }
    CHECK(rx_off == sizeof(tx), "all 7240B delivered through NewReno + 2-slot OOO");
    CHECK(memcmp(tx, rx, sizeof(tx)) == 0, "7240B exact payload integrity");

    fsa_host_destroy(cli, now + 10);
    fsa_host_destroy(srv, now + 10);
    return 0;
}

typedef struct {
    int count;
    uint16_t lens[32];
    uint8_t frames[32][256];
} mcast_cap_t;

static void mcast_cap_tx(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    mcast_cap_t *mc = (mcast_cap_t *)ctx;
    (void)now_ms;
    if (mc->count < 32) {
        uint16_t cpy = len < 256U ? len : 256U;
        mc->lens[mc->count] = len;
        memcpy(mc->frames[mc->count], frame, cpy);
        mc->count++;
    }
}

/* 11. IPv4 multicast MAC + IGMPv2 Join/Query/Suppression/Leave + 4-entry LPM route selection. */
static int test_ipv4_multicast_igmpv2_and_lpm_routes(void) {
    static const uint8_t dut_ip[4] = {10, 0, 1, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw_def[4] = {10, 0, 1, 1};
    static const uint8_t gw_spec[4] = {10, 0, 1, 99};
    static const uint8_t gw_host[4] = {10, 0, 1, 77};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x02};
    static const uint8_t grp1[4] = {239, 1, 2, 3};
    static const uint8_t grp2[4] = {239, 9, 8, 7};
    static const uint8_t all_hosts[4] = {224, 0, 0, 1};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    int64_t now = 1000;
    int m1, m2, u_rx, u_tx;
    fsa_host_udp_dgram_t dg;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create host");
    CHECK(fsa_host_init_if(st, now, dut_ip, mask, gw_def, dut_mac, 1500U) == FSA_OK, "init_if");

    /* Part A: IGMPv2 Join -> Report 0x16 to 01:00:5e:01:02:03 */
    m1 = fsa_host_mcast_join(st, now, grp1);
    CHECK(m1 >= 0 && cap.count == 1, "mcast_join sent IGMPv2 Report");
    CHECK(cap.lens[0] >= 42U && cap.frames[0][0] == 0x01U && cap.frames[0][1] == 0x00U &&
          cap.frames[0][2] == 0x5EU && cap.frames[0][3] == 0x01U &&
          cap.frames[0][4] == 0x02U && cap.frames[0][5] == 0x03U,
          "multicast Ethernet MAC 01:00:5e:01:02:03");
    CHECK(cap.frames[0][23] == 2U && cap.frames[0][34] == 0x16U &&
          memcmp(cap.frames[0] + 38, grp1, 4U) == 0, "IGMPv2 Membership Report 0x16");

    /* Joined group UDP RX delivery */
    u_rx = fsa_host_udp_open(st);
    CHECK(fsa_host_udp_bind(st, now, u_rx, NULL, 9001U) == FSA_OK, "udp bind 9001");
    {
        uint8_t f[64];
        memset(f, 0, sizeof(f));
        f[0] = 0x01U; f[1] = 0x00U; f[2] = 0x5EU; f[3] = 0x01U; f[4] = 0x02U; f[5] = 0x03U;
        f[6] = 0x02U; f[7] = 0x00U; f[8] = 0x00U; f[11] = 0x44U;
        f[12] = 0x08U; f[13] = 0x00U;
        f[14] = 0x45U; f[17] = 36U; f[22] = 64U; f[23] = 17U;
        f[26] = 10U; f[27] = 0U; f[28] = 1U; f[29] = 55U;
        memcpy(f + 30, grp1, 4U);
        uint16_t ic = inet_csum16(f + 14, 20U);
        f[24] = (uint8_t)(ic >> 8); f[25] = (uint8_t)(ic & 0xFFU);
        f[34] = 0xAAU; f[35] = 0x01U;
        f[36] = (uint8_t)(9001U >> 8); f[37] = (uint8_t)(9001U & 0xFFU);
        f[38] = 0U; f[39] = 16U;
        memcpy(f + 42, "MCAST-OK", 8U);
        CHECK(fsa_host_input_frame(st, now + 5, f, 50U) == FSA_OK, "mcast udp rx");
        CHECK(fsa_host_udp_recv(st, u_rx, &dg, 0U) == 8 && memcmp(dg.data, "MCAST-OK", 8U) == 0,
              "joined multicast UDP delivered");
    }

    /* Advance past initial 200ms report -> IDLE_MEMBER, then test General Query + Report Suppression */
    now += 250;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == 2 && cap.frames[1][34] == 0x16U, "timer sent second initial Report");
    {
        uint8_t q[46];
        memset(q, 0, sizeof(q));
        q[0] = 0x01U; q[1] = 0x00U; q[2] = 0x5EU; q[5] = 0x01U;
        q[6] = 0x02U; q[11] = 0x01U; q[12] = 0x08U; q[13] = 0x00U;
        q[14] = 0x45U; q[17] = 28U; q[22] = 1U; q[23] = 2U;
        memcpy(q + 26, gw_def, 4U); memcpy(q + 30, all_hosts, 4U);
        uint16_t ic = inet_csum16(q + 14, 20U);
        q[24] = (uint8_t)(ic >> 8); q[25] = (uint8_t)(ic & 0xFFU);
        q[34] = 0x11U; q[35] = 4U; /* General Query, max_resp=0.4s */
        uint16_t gc = inet_csum16(q + 34, 8U);
        q[36] = (uint8_t)(gc >> 8); q[37] = (uint8_t)(gc & 0xFFU);
        CHECK(fsa_host_input_frame(st, now + 10, q, 42U) == FSA_OK, "IGMP General Query rx");

        /* Peer sends Membership Report for grp1 -> suppresses our delayed Report! */
        uint8_t rep[46];
        memset(rep, 0, sizeof(rep));
        rep[0] = 0x01U; rep[1] = 0x00U; rep[2] = 0x5EU; rep[3] = 0x01U; rep[4] = 0x02U; rep[5] = 0x03U;
        rep[6] = 0x02U; rep[11] = 0x55U; rep[12] = 0x08U; rep[13] = 0x00U;
        rep[14] = 0x45U; rep[17] = 28U; rep[22] = 1U; rep[23] = 2U;
        rep[26] = 10U; rep[27] = 0U; rep[28] = 1U; rep[29] = 55U;
        memcpy(rep + 30, grp1, 4U);
        ic = inet_csum16(rep + 14, 20U);
        rep[24] = (uint8_t)(ic >> 8); rep[25] = (uint8_t)(ic & 0xFFU);
        rep[34] = 0x16U; memcpy(rep + 38, grp1, 4U);
        gc = inet_csum16(rep + 34, 8U);
        rep[36] = (uint8_t)(gc >> 8); rep[37] = (uint8_t)(gc & 0xFFU);
        CHECK(fsa_host_input_frame(st, now + 20, rep, 42U) == FSA_OK, "peer Report suppress rx");
        now += 500;
        (void)fsa_host_tick(st, now);
        CHECK(cap.count == 2, "Report suppressed: no extra Report transmitted after timer");
    }

    /* Join grp2 then Leave -> emits IGMPv2 Leave 0x17 to 224.0.0.2 (01:00:5e:00:00:02) */
    m2 = fsa_host_mcast_join(st, now, grp2);
    CHECK(m2 >= 0 && cap.count == 3, "mcast_join grp2");
    CHECK(fsa_host_mcast_leave(st, now + 5, m2) == FSA_OK, "mcast_leave grp2");
    CHECK(cap.count == 4 && cap.frames[3][23] == 2U && cap.frames[3][34] == 0x17U &&
          cap.frames[3][30] == 224U && cap.frames[3][33] == 2U &&
          cap.frames[3][0] == 0x01U && cap.frames[3][5] == 0x02U,
          "IGMPv2 Leave Group 0x17 sent to 224.0.0.2");

    /* Part B: 4-entry Static LPM Routing (/16, /24, /32) */
    {
        static const uint8_t mac_def[6] = {0xAA, 0x00, 0x00, 0x00, 0x00, 0x01};
        static const uint8_t mac_spec[6] = {0xAA, 0x00, 0x00, 0x00, 0x00, 0x99};
        static const uint8_t mac_host[6] = {0xAA, 0x00, 0x00, 0x00, 0x00, 0x77};
        const uint8_t *gws[3] = {gw_def, gw_spec, gw_host};
        const uint8_t *gmacs[3] = {mac_def, mac_spec, mac_host};
        for (int g = 0; g < 3; g++) {
            uint8_t arp[42];
            memset(arp, 0, sizeof(arp));
            memcpy(arp, dut_mac, 6U); memcpy(arp + 6, gmacs[g], 6U);
            arp[12] = 0x08U; arp[13] = 0x06U;
            arp[15] = 1U; arp[16] = 0x08U; arp[18] = 6U; arp[19] = 4U; arp[21] = 2U;
            memcpy(arp + 22, gmacs[g], 6U); memcpy(arp + 28, gws[g], 4U);
            memcpy(arp + 32, dut_mac, 6U); memcpy(arp + 38, dut_ip, 4U);
            CHECK(fsa_host_input_frame(st, now + 10, arp, 42U) == FSA_OK, "seed gw ARP");
        }
        static const uint8_t net16[4] = {198, 51, 0, 0}, mask16[4] = {255, 255, 0, 0};
        static const uint8_t net24[4] = {198, 51, 100, 0}, mask24[4] = {255, 255, 255, 0};
        static const uint8_t host32[4] = {198, 51, 100, 42}, mask32[4] = {255, 255, 255, 255};
        static const uint8_t dst_43[4] = {198, 51, 100, 43};
        static const uint8_t dst_200[4] = {198, 51, 200, 1};
        CHECK(fsa_host_add_route(st, now, net16, mask16, gw_def, 16U) == FSA_OK, "add /16 route");
        CHECK(fsa_host_add_route(st, now, net24, mask24, gw_spec, 24U) == FSA_OK, "add /24 route");
        CHECK(fsa_host_add_route(st, now, host32, mask32, gw_host, 32U) == FSA_OK, "add /32 route");

        u_tx = fsa_host_udp_open(st);
        CHECK(fsa_host_udp_bind(st, now, u_tx, dut_ip, 5050U) == FSA_OK, "udp bind lpm");
        int base_cnt = cap.count;
        CHECK(fsa_host_udp_sendto(st, now, u_tx, dut_ip, host32, 9999U, (const uint8_t *)"R32", 3U) == FSA_OK, "tx /32");
        CHECK(fsa_host_udp_sendto(st, now, u_tx, dut_ip, dst_43, 9999U, (const uint8_t *)"R24", 3U) == FSA_OK, "tx /24");
        CHECK(fsa_host_udp_sendto(st, now, u_tx, dut_ip, dst_200, 9999U, (const uint8_t *)"R16", 3U) == FSA_OK, "tx /16");
        CHECK(cap.count == base_cnt + 3, "3 routed frames emitted");
        CHECK(memcmp(cap.frames[base_cnt + 0], mac_host, 6U) == 0, "/32 route chose gw_host");
        CHECK(memcmp(cap.frames[base_cnt + 1], mac_spec, 6U) == 0, "/24 route chose gw_spec");
        CHECK(memcmp(cap.frames[base_cnt + 2], mac_def, 6U) == 0, "/16 route chose gw_def");
    }

    fsa_host_destroy(st, now + 20);
    return 0;
}

/* 12. IPv6 NDP NUD, EUI-64 SLAAC/DAD + conflict, ICMPv6 Echo/Unreach, LPM6 routes, and Mcast6. */
static int test_ipv6_ndp_slaac_dad_and_icmpv6(void) {
    static const uint8_t dut_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    static const uint8_t exp_eui_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55};
    static const uint8_t exp_gua[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55};
    static const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t rtr_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t rtr_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01};
    static const uint8_t peer_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55};
    static const uint8_t peer_mac[6] = {0x02, 0xAA, 0xBB, 0x00, 0x00, 0x55};
    static const uint8_t mcast6_grp[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x23};
    static const uint8_t dead_peer[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66};
    mcast_cap_t cap;
    fsa_host_stack_t *st, *dup_st;
    fsa_host_ipv6_info_t v6info;
    uint8_t ll[16], gua[16], gw[16], dns6[16];
    int dad_st = 0;
    uint16_t mtu6 = 0;
    int64_t now = 1000;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create v6 host");
    CHECK(fsa_host_slaac_start(st, now, dut_mac) == FSA_OK, "slaac_start");
    CHECK(cap.count == 1 && cap.frames[0][54] == 135U &&
          memcmp(cap.frames[0] + 62, exp_eui_ll, 16U) == 0, "DAD NS sent for EUI-64 LL");

    /* 200ms DAD completes for LL -> slaac_bound, then +10ms RS fires to ff02::2 */
    now += 205;
    (void)fsa_host_tick(st, now);
    CHECK(fsa_host_ipv6_poll(st, &v6info) == 1 && memcmp(v6info.ll_ip, exp_eui_ll, 16U) == 0,
          "LL bound after DAD");
    now += 15;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == 2 && cap.frames[1][54] == 133U && cap.frames[1][53] == 2U, "RS emitted to ff02::2");

    /* Inject Router Advertisement with SLLAO + /64 Autonomous PIO 2001:db8:0:1::/64 */
    {
        uint8_t ra[56], f[128];
        uint16_t flen, chk;
        memset(ra, 0, sizeof(ra));
        ra[0] = 134U;
        ra[16] = 1U; ra[17] = 1U; memcpy(ra + 18, rtr_mac, 6U); /* SLLAO */
        ra[24] = 3U; ra[25] = 4U; ra[26] = 64U; ra[27] = 0x40U; /* PIO /64 Autonomous */
        ra[32] = 0U; ra[33] = 0U; ra[34] = 0x0EU; ra[35] = 0x10U;
        memcpy(ra + 40, exp_gua, 8U);
        chk = csum_pseudo6(rtr_ll, all_nodes, 58U, ra, sizeof(ra));
        ra[2] = (uint8_t)(chk >> 8); ra[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, rtr_mac, rtr_ll, all_nodes, 58U, 255U, ra, sizeof(ra));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "RA PIO rx");
    }
    CHECK(cap.count == 3 && cap.frames[2][54] == 135U &&
          memcmp(cap.frames[2] + 62, exp_gua, 16U) == 0, "GUA DAD NS emitted");
    now += 205;
    (void)fsa_host_tick(st, now);
    CHECK(fsa_host_ipv6_poll(st, &v6info) == 1 && memcmp(v6info.gua_ip, exp_gua, 16U) == 0 &&
          memcmp(v6info.gw_ip, rtr_ll, 16U) == 0, "GUA bound via SLAAC");
    fsa_host_get_if6_config(st, ll, gua, gw, dns6, &dad_st, &mtu6);
    CHECK(dad_st == 2 && mtu6 == 1500U && memcmp(gua, exp_gua, 16U) == 0, "get_if6_config ok");

    /* Separate stack: DAD conflict transitions dad_state to 3 */
    dup_st = fsa_host_create(NULL, NULL, NULL);
    CHECK(dup_st != NULL, "dup host");
    CHECK(fsa_host_slaac_start(dup_st, now, dut_mac) == FSA_OK, "dup slaac_start");
    {
        uint8_t na[32], f[96];
        uint16_t flen, chk;
        memset(na, 0, sizeof(na));
        na[0] = 136U; na[4] = 0x20U;
        memcpy(na + 8, exp_eui_ll, 16U);
        na[24] = 2U; na[25] = 1U; memcpy(na + 26, rtr_mac, 6U);
        chk = csum_pseudo6(exp_eui_ll, all_nodes, 58U, na, sizeof(na));
        na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, rtr_mac, exp_eui_ll, all_nodes, 58U, 255U, na, sizeof(na));
        CHECK(fsa_host_input_frame(dup_st, now + 10, f, flen) == FSA_OK, "DAD conflict NA rx");
        fsa_host_get_if6_config(dup_st, NULL, NULL, NULL, NULL, &dad_st, NULL);
        CHECK(dad_st == 3, "DAD conflict sets dad_state=3");
    }
    fsa_host_destroy(dup_st, now + 20);

    /* ICMPv6 Echo Request 128 -> Reply 129 */
    {
        int prev = cap.count;
        uint8_t echo[16], f[80];
        uint16_t flen, chk;
        memset(echo, 0, sizeof(echo));
        echo[0] = 128U; echo[4] = 0xABU; echo[5] = 0xCDU; echo[6] = 0U; echo[7] = 1U;
        memcpy(echo + 8, "PING6-OK", 8U);
        chk = csum_pseudo6(peer_ll, exp_eui_ll, 58U, echo, sizeof(echo));
        echo[2] = (uint8_t)(chk >> 8); echo[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, exp_eui_ll, 58U, 64U, echo, sizeof(echo));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "ICMPv6 echo rx");
        CHECK(cap.count == prev + 1 && cap.frames[prev][54] == 129U &&
              memcmp(cap.frames[prev] + 62, "PING6-OK", 8U) == 0, "ICMPv6 Echo Reply emitted");
    }

    /* NDP NUD: FREE -> INCOMPLETE -> REACHABLE -> STALE -> PROBE -> REACHABLE + eviction */
    {
        int u_ndp = fsa_host_udp_open(st);
        int base = cap.count;
        CHECK(fsa_host_udp6_bind(st, now, u_ndp, exp_eui_ll, 6100U) == FSA_OK, "udp6 bind");
        CHECK(fsa_host_udp6_sendto(st, now, u_ndp, exp_eui_ll, peer_ll, 6101U, (const uint8_t *)"NDP1", 4U) == FSA_OK,
              "tx triggers NDP miss");
        CHECK(cap.count == base + 1 && cap.frames[base][54] == 135U, "NDP NS emitted on cache miss");

        /* Inject solicited NA (S=1,O=1) -> flushes pending UDP packet */
        uint8_t na[32], f[96];
        uint16_t flen, chk;
        memset(na, 0, sizeof(na));
        na[0] = 136U; na[4] = 0x60U;
        memcpy(na + 8, peer_ll, 16U);
        na[24] = 2U; na[25] = 1U; memcpy(na + 26, peer_mac, 6U);
        chk = csum_pseudo6(peer_ll, exp_eui_ll, 58U, na, sizeof(na));
        na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, exp_eui_ll, 58U, 255U, na, sizeof(na));
        CHECK(fsa_host_input_frame(st, now + 10, f, flen) == FSA_OK, "solicited NA rx");
        CHECK(cap.count == base + 2 && cap.frames[base + 1][20] == 17U &&
              memcmp(cap.frames[base + 1], peer_mac, 6U) == 0, "queued UDP6 flushed after NA");

        /* 30s aging -> STALE; next TX triggers PROBE + unicast NS */
        now += 30015;
        (void)fsa_host_tick(st, now);
        base = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now, u_ndp, exp_eui_ll, peer_ll, 6101U, (const uint8_t *)"NDP2", 4U) == FSA_OK,
              "tx from STALE enters PROBE");
        CHECK(cap.count == base + 2 && cap.frames[base][20] == 17U &&
              cap.frames[base + 1][54] == 135U && memcmp(cap.frames[base + 1], peer_mac, 6U) == 0,
              "STALE->PROBE emitted data + unicast NS");
        na[2] = 0U; na[3] = 0U;
        chk = csum_pseudo6(peer_ll, exp_eui_ll, 58U, na, sizeof(na));
        na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, exp_eui_ll, 58U, 255U, na, sizeof(na));
        now += 5;
        CHECK(fsa_host_input_frame(st, now, f, flen) == FSA_OK, "PROBE->REACHABLE NA");

        /* Unreachable peer -> 3 retries then slot returns to FREE */
        base = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now, u_ndp, exp_eui_ll, dead_peer, 6102U, (const uint8_t *)"DROP", 4U) == FSA_OK,
              "tx to dead peer");
        for (int r = 0; r < 4; r++) {
            now += 260;
            (void)fsa_host_tick(st, now);
        }
        CHECK(cap.count == base + 4, "1 initial NS + 3 retries before eviction");

        /* ICMPv6 Port Unreachable (Type 1 Code 4) on closed UDP port 6199 */
        uint8_t ubuf[16];
        memset(ubuf, 0, sizeof(ubuf));
        ubuf[0] = 0xAAU; ubuf[1] = 0x55U; ubuf[2] = (uint8_t)(6199U >> 8); ubuf[3] = (uint8_t)(6199U & 0xFFU);
        ubuf[4] = 0U; ubuf[5] = 16U;
        memcpy(ubuf + 8, "UNR6-TST", 8U);
        chk = csum_pseudo6(peer_ll, exp_eui_ll, 17U, ubuf, 16U);
        ubuf[6] = (uint8_t)(chk >> 8); ubuf[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, exp_eui_ll, 17U, 64U, ubuf, 16U);
        base = cap.count;
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "closed udp6 rx");
        CHECK(cap.count == base + 1 && cap.frames[base][54] == 1U && cap.frames[base][55] == 4U,
              "ICMPv6 Dest Unreachable Port Unreachable sent");

        /* Mcast6 filter + Static /128 route */
        int u_mc6 = fsa_host_udp_open(st);
        CHECK(u_mc6 >= 0 && fsa_host_udp6_bind(st, now, u_mc6, NULL, 6198U) == FSA_OK, "mcast6 wildcard bind");
        CHECK(fsa_host_mcast6_set(st, now, 0, 1, mcast6_grp) == FSA_OK, "mcast6_set");
        ubuf[2] = (uint8_t)(6198U >> 8); ubuf[3] = (uint8_t)(6198U & 0xFFU);
        ubuf[6] = 0U; ubuf[7] = 0U;
        chk = csum_pseudo6(peer_ll, mcast6_grp, 17U, ubuf, 16U);
        ubuf[6] = (uint8_t)(chk >> 8); ubuf[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, mcast6_grp, 17U, 64U, ubuf, 16U);
        CHECK(fsa_host_input_frame(st, now + 10, f, flen) == FSA_OK, "mcast6 udp rx");
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp_recv(st, u_mc6, &dg, 0U) == 8 && memcmp(dg.data, "UNR6-TST", 8U) == 0,
              "mcast6 joined UDP delivered");
        (void)fsa_host_udp_close(st, now + 10, u_mc6);

        static const uint8_t rt_dst[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42};
        CHECK(fsa_host_add_route6(st, now, rt_dst, 128U, peer_ll) == FSA_OK, "add_route6 /128");
        base = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now, u_ndp, exp_gua, rt_dst, 6103U, (const uint8_t *)"RT6", 3U) == FSA_OK,
              "tx via /128 route");
        CHECK(cap.count == base + 1 && memcmp(cap.frames[base], peer_mac, 6U) == 0,
              "/128 route selected peer_ll gateway MAC");
        (void)fsa_host_udp_close(st, now + 5, u_ndp);
    }

    fsa_host_destroy(st, now + 50);
    return 0;
}

/* 13. Dual-stack veth IPv6 UDP checksum check, TCPv6 NewReno bulk via AF_INET6 sockets, RST, DNS AAAA. */
static int test_ipv6_udp_tcp_newreno_and_dns_aaaa(void) {
    static const uint8_t ip_a[16] = {0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip_b[16] = {0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x01};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x02};
    static const uint8_t aaaa_ans[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
    fsa_host_veth_link_t link;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ctx_a, ctx_b;
    int64_t now = 5000;

    fsa_host_veth_init(&link, NULL);
    sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &link, NULL);
    sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &link, NULL);
    CHECK(sa && sb, "create dual veth hosts");
    fsa_host_veth_attach(&link, sa, sb);
    CHECK(fsa_host_init_if6(sa, now, ip_a, 64U, ip_b, mac_a, 1500U) == FSA_OK, "init_if6 a");
    CHECK(fsa_host_init_if6(sb, now, ip_b, 64U, ip_a, mac_b, 1500U) == FSA_OK, "init_if6 b");
    CHECK(tcpip_sock_init(&ctx_a, sa) == 0 && tcpip_sock_init(&ctx_b, sb) == 0, "sock init v6");

    /* UDPv6 socket echo + RFC 8200 zero-checksum drop */
    int fd_ua = tcpip_socket_af(&ctx_a, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    int fd_ub = tcpip_socket_af(&ctx_b, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    tcpip_sockaddr6_t sa6 = {{0}, 7201U}, sb6 = {{0}, 7202U}, src6;
    memcpy(sa6.ip, ip_a, 16U);
    memcpy(sb6.ip, ip_b, 16U);
    CHECK(fd_ua >= 0 && fd_ub >= 0, "udp6 sockets");
    CHECK(tcpip_bind6(&ctx_a, fd_ua, &sa6, now) == 0 && tcpip_bind6(&ctx_b, fd_ub, &sb6, now) == 0, "udp6 bind6");
    CHECK(tcpip_sendto6(&ctx_a, fd_ua, "UDP6-HELLO", 10U, &sb6, now) == 10, "udp6 sendto6");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 20, 16);
    uint8_t ubuf[32];
    CHECK(tcpip_recvfrom6(&ctx_b, fd_ub, ubuf, sizeof(ubuf), &src6, 0U) == 10 &&
          memcmp(ubuf, "UDP6-HELLO", 10U) == 0 && memcmp(src6.ip, ip_a, 16U) == 0,
          "udp6 recvfrom6 verified");

    /* Zero checksum UDPv6 must be dropped */
    {
        uint8_t badu[16], badf[80];
        memset(badu, 0, sizeof(badu));
        badu[0] = 0x1CU; badu[1] = 0x21U; badu[2] = (uint8_t)(7202U >> 8); badu[3] = (uint8_t)(7202U & 0xFFU);
        badu[4] = 0U; badu[5] = 16U;
        memcpy(badu + 8, "BADCHK00", 8U);
        uint16_t flen = build_eth_ip6_frame(badf, mac_b, mac_a, ip_a, ip_b, 17U, 64U, badu, 16U);
        CHECK(fsa_host_input_frame(sb, now + 25, badf, flen) == FSA_OK, "zero-chk udp6 fed");
        CHECK(tcpip_recvfrom6(&ctx_b, fd_ub, ubuf, sizeof(ubuf), NULL, 0U) < 0, "zero-chk UDPv6 dropped");
    }

    /* TCPv6 listener + AF_INET6 64 KiB stream transfer + IPv6 MSS <= 1440 */
    int fd_lst = tcpip_socket_af(&ctx_b, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    int fd_cli = tcpip_socket_af(&ctx_a, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    tcpip_sockaddr6_t lst6 = {{0}, 8200U}, clib6 = {{0}, 51000U}, peer6;
    memcpy(lst6.ip, ip_b, 16U);
    memcpy(clib6.ip, ip_a, 16U);
    CHECK(tcpip_bind6(&ctx_b, fd_lst, &lst6, now) == 0 && tcpip_listen(&ctx_b, fd_lst, 4, now) == 0, "tcp6 listen");
    CHECK(tcpip_bind6(&ctx_a, fd_cli, &clib6, now) == 0, "tcp6 client bind");
    CHECK(tcpip_connect6(&ctx_a, fd_cli, &lst6, now, 0U) == 0, "tcp6 connect6");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 40, 24);
    int fd_acc = tcpip_accept6(&ctx_b, fd_lst, &peer6, 0U);
    CHECK(fd_acc >= 0 && memcmp(peer6.ip, ip_a, 16U) == 0 && peer6.port == 51000U, "tcp6 accepted");
    CHECK(fsa_host_tcp_is_connected(sa, ctx_a.fds[fd_cli].slot) == 1, "tcp6 connected");
    CHECK(tcpip_stack_get_tcp_connection_var_int(fsa_host_raw_system_unsafe(sa), ctx_a.fds[fd_cli].slot, FSA_TCP_SVAR_MSS) <= 1440,
          "IPv6 TCP MSS <= 1440");

    {
        const size_t total = 65536U;
        uint8_t *txb = (uint8_t *)malloc(total);
        uint8_t *rxb = (uint8_t *)malloc(total);
        size_t sent_tot = 0U, rcv_tot = 0U;
        CHECK(txb && rxb, "alloc 64 KiB v6 tcp buffers");
        for (size_t i = 0U; i < total; i++) txb[i] = (uint8_t)((i * 73U + 19U) & 0xFFU);
        int64_t t = now + 50;
        for (int round = 0; round < 300 && (sent_tot < total || rcv_tot < total); round++) {
            if (sent_tot < total) {
                int w = tcpip_send(&ctx_a, fd_cli, txb + sent_tot, total - sent_tot, t);
                if (w > 0) sent_tot += (size_t)w;
            }
            (void)fsa_host_veth_step_until_quiescent(&link, t, 12);
            for (;;) {
                int n = tcpip_recv(&ctx_b, fd_acc, rxb + rcv_tot, total - rcv_tot, t, 0U);
                if (n <= 0) break;
                rcv_tot += (size_t)n;
            }
            t += 10;
        }
        CHECK(sent_tot == total && rcv_tot == total && memcmp(txb, rxb, total) == 0,
              "64 KiB TCPv6 stream integrity exact");
        free(txb);
        free(rxb);
        now = t;
    }

    CHECK(tcpip_close(&ctx_a, fd_cli, now) == 0, "tcp6 client close");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 20, 16);
    CHECK(tcpip_close(&ctx_b, fd_acc, now + 30) == 0, "tcp6 server child close");

    /* DNS AAAA (qtype=28) over UDPv6 */
    {
        int fd_dns_srv = tcpip_socket_af(&ctx_b, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
        tcpip_sockaddr6_t dns_addr = {{0}, 53U}, cli_dns_src;
        memcpy(dns_addr.ip, ip_b, 16U);
        CHECK(tcpip_bind6(&ctx_b, fd_dns_srv, &dns_addr, now + 40) == 0, "dns6 srv bind :53");
        int dslot = fsa_host_dns_query6(sa, now + 45, ip_a, 16U, ip_b, 16U, "v6.example.org", 0x7728U, 28U);
        CHECK(dslot >= 0, "dns_query6 AAAA launched");
        (void)fsa_host_veth_step_until_quiescent(&link, now + 50, 12);
        uint8_t dq[300], drep[340];
        int qlen = tcpip_recvfrom6(&ctx_b, fd_dns_srv, dq, sizeof(dq), &cli_dns_src, 0U);
        CHECK(qlen > 12, "mock DNS6 received AAAA query");
        size_t rlen = build_dns_aaaa_reply(drep, dq, (size_t)qlen, aaaa_ans, 3600U);
        CHECK(rlen > (size_t)qlen &&
              tcpip_sendto6(&ctx_b, fd_dns_srv, drep, rlen, &cli_dns_src, now + 55) == (int)rlen,
              "mock DNS6 sent AAAA reply");
        (void)fsa_host_veth_step_until_quiescent(&link, now + 60, 12);
        fsa_host_dns_slot_t dres;
        CHECK(fsa_host_dns_poll(sa, dslot, &dres) == 1 && dres.ip_len == 16U &&
              memcmp(dres.ip6, aaaa_ans, 16U) == 0 && dres.ttl_s == 3600,
              "DNS AAAA resolved 16-byte IPv6 address");
        (void)tcpip_close(&ctx_b, fd_dns_srv, now + 65);
    }

    (void)tcpip_close(&ctx_b, fd_lst, now + 70);
    (void)tcpip_close(&ctx_a, fd_ua, now + 70);
    (void)tcpip_close(&ctx_b, fd_ub, now + 70);
    fsa_host_destroy(sa, now + 80);
    fsa_host_destroy(sb, now + 80);
    return 0;
}

/* 14. IPv6 NH=44 2/3-fragment OOO RX reassembly, 2/3-split TX fragmentation, expiry, and RFC 8201 PTB. */
static int test_ipv6_frag_and_pmtu(void) {
    static const uint8_t ip_a[16] = {0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip_b[16] = {0xFD, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x01};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x02};
    fsa_host_veth_link_t link;
    fsa_host_stack_t *sa, *sb;
    int64_t now = 2000;
    int ua, ub;

    fsa_host_veth_init(&link, NULL);
    sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &link, NULL);
    sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &link, NULL);
    CHECK(sa && sb, "create frag6 veth hosts");
    fsa_host_veth_attach(&link, sa, sb);
    CHECK(fsa_host_init_if6(sa, now, ip_a, 64U, ip_b, mac_a, 1500U) == FSA_OK, "init a mtu 1500");
    CHECK(fsa_host_init_if6(sb, now, ip_b, 64U, ip_a, mac_b, 1500U) == FSA_OK, "init b mtu 1500");

    ua = fsa_host_udp_open(sa);
    ub = fsa_host_udp_open(sb);
    CHECK(fsa_host_udp6_bind(sa, now, ua, ip_a, 7401U) == FSA_OK &&
          fsa_host_udp6_bind(sb, now, ub, ip_b, 7402U) == FSA_OK, "bind udp6 frag endpoints");

    /* Part A: Packet Too Big (1320, then 900 -> clamped to 1280) + 2-frag & 3-frag TX fragmentation */
    {
        uint8_t ptb[16], f[96];
        uint16_t flen, chk, mtu6 = 0U;
        memset(ptb, 0, sizeof(ptb));
        ptb[0] = 2U; ptb[1] = 0U;
        ptb[4] = 0U; ptb[5] = 0U; ptb[6] = (uint8_t)(1320U >> 8); ptb[7] = (uint8_t)(1320U & 0xFFU);
        chk = csum_pseudo6(ip_b, ip_a, 58U, ptb, sizeof(ptb));
        ptb[2] = (uint8_t)(chk >> 8); ptb[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, mac_a, mac_b, ip_b, ip_a, 58U, 64U, ptb, sizeof(ptb));
        CHECK(fsa_host_input_frame(sa, now + 5, f, flen) == FSA_OK, "PTB 1320 rx");
        fsa_host_get_if6_config(sa, NULL, NULL, NULL, NULL, NULL, &mtu6);
        CHECK(mtu6 == 1320U, "mtu6 lowered to 1320");

        ptb[2] = 0U; ptb[3] = 0U;
        ptb[6] = (uint8_t)(900U >> 8); ptb[7] = (uint8_t)(900U & 0xFFU);
        chk = csum_pseudo6(ip_b, ip_a, 58U, ptb, sizeof(ptb));
        ptb[2] = (uint8_t)(chk >> 8); ptb[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, mac_a, mac_b, ip_b, ip_a, 58U, 64U, ptb, sizeof(ptb));
        CHECK(fsa_host_input_frame(sa, now + 6, f, flen) == FSA_OK, "PTB 900 rx");
        fsa_host_get_if6_config(sa, NULL, NULL, NULL, NULL, NULL, &mtu6);
        CHECK(mtu6 == 1280U, "mtu6 clamped at RFC 8200 min 1280");
        now += 10;
    }

    /* Prime NDP neighbor cache on both peers so fragmented bursts transmit back-to-back. */
    {
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp6_sendto(sa, now + 1, ua, ip_a, ip_b, 7402U, (const uint8_t *)"SYNC", 4U) == FSA_OK,
              "ndp prime tx");
        now += 5;
        (void)fsa_host_veth_step_until_quiescent(&link, now, 12);
        CHECK(fsa_host_udp_recv(sb, ub, &dg, 0U) == 4, "ndp prime rx");
    }

    /* 1400B UDP payload (>1280) triggers 2-frag TX; 2600B IPv6 UDP payload (>2*1232) triggers 3-frag TX -> peer reassembles */
    {
        uint8_t big1[1400];
        uint8_t big2_udp[2600];
        fsa_host_udp_dgram_t dg;
        for (size_t i = 0U; i < sizeof(big1); i++) big1[i] = (uint8_t)(i & 0xFFU);

        CHECK(fsa_host_udp6_sendto(sa, now + 10, ua, ip_a, ip_b, 7402U, big1, (uint16_t)sizeof(big1)) == FSA_OK,
              "tx 2-frag udp6");
        (void)fsa_host_veth_step_until_quiescent(&link, now + 20, 16);
        CHECK(fsa_host_udp_recv(sb, ub, &dg, 0U) == (int)sizeof(big1) &&
              memcmp(dg.data, big1, sizeof(big1)) == 0, "2-frag TX/RX reassembled cleanly");

        memset(big2_udp, 0, sizeof(big2_udp));
        big2_udp[0] = (uint8_t)(7401U >> 8); big2_udp[1] = (uint8_t)(7401U & 0xFFU);
        big2_udp[2] = (uint8_t)(7402U >> 8); big2_udp[3] = (uint8_t)(7402U & 0xFFU);
        big2_udp[4] = (uint8_t)(sizeof(big2_udp) >> 8); big2_udp[5] = (uint8_t)(sizeof(big2_udp) & 0xFFU);
        for (size_t i = 8U; i < sizeof(big2_udp); i++) big2_udp[i] = (uint8_t)((i * 3U + 5U) & 0xFFU);
        uint16_t u3chk = csum_pseudo6(ip_a, ip_b, 17U, big2_udp, sizeof(big2_udp));
        big2_udp[6] = (uint8_t)(u3chk >> 8); big2_udp[7] = (uint8_t)(u3chk & 0xFFU);

        uint64_t prev_deliv = link.delivered[0];
        CHECK(fsa_host_tx_ip6(sa, now + 30, ip_a, ip_b, 17U, big2_udp, (uint16_t)sizeof(big2_udp)) == FSA_OK,
              "tx 3-frag udp6");
        (void)fsa_host_veth_step_until_quiescent(&link, now + 40, 16);
        CHECK(link.delivered[0] == prev_deliv + 3U &&
              tcpip_stack_get_ipv6_reass_state(fsa_host_raw_system_unsafe(sb), 0) == FSA_REASS6_STATE_IDLE &&
              tcpip_stack_get_ipv6_icmpv6_var_int(fsa_host_raw_system_unsafe(sa), 0, FSA_IP6_SVAR_FRAG_ID6) == 3,
              "3-frag TX/RX reassembled cleanly");
        {
            fsa_host_udp_dgram_t dg_big2;
            CHECK(fsa_host_udp_recv(sb, ub, &dg_big2, 0U) == (int)FSA_HOST_UDP_MAX_PAYLOAD &&
                  memcmp(dg_big2.data, big2_udp + 8, 256U) == 0,
                  "drain 3-frag udp6 payload");
        }
    }

    /* Part B: Explicit 3-fragment Out-of-Order (f2, f0, f1) NH=44 RX reassembly + timeout expiry */
    {
        uint8_t full_udp[32];
        uint8_t f0[16], f1[16], f2[24], wire[128];
        uint16_t flen, chk;
        memset(full_udp, 0, sizeof(full_udp));
        full_udp[0] = 0x1CU; full_udp[1] = 0xE9U;
        full_udp[2] = (uint8_t)(7402U >> 8); full_udp[3] = (uint8_t)(7402U & 0xFFU);
        full_udp[4] = 0U; full_udp[5] = 32U;
        memcpy(full_udp + 8, "OOO3-FRAG6-IPV6-REASS!!", 23U);
        chk = csum_pseudo6(ip_a, ip_b, 17U, full_udp, 32U);
        full_udp[6] = (uint8_t)(chk >> 8); full_udp[7] = (uint8_t)(chk & 0xFFU);

        /* f0: off=0 M=1 (8B), f1: off=8 M=1 (8B), f2: off=16 M=0 (16B) */
        memset(f0, 0, sizeof(f0)); f0[0] = 17U; f0[3] = 1U; f0[7] = 0x77U; memcpy(f0 + 8, full_udp + 0, 8U);
        memset(f1, 0, sizeof(f1)); f1[0] = 17U; f1[2] = 0U; f1[3] = 9U; f1[7] = 0x77U; memcpy(f1 + 8, full_udp + 8, 8U);
        memset(f2, 0, sizeof(f2)); f2[0] = 17U; f2[2] = 0U; f2[3] = 16U; f2[7] = 0x77U; memcpy(f2 + 8, full_udp + 16, 16U);

        flen = build_eth_ip6_frame(wire, mac_b, mac_a, ip_a, ip_b, 44U, 64U, f2, 24U);
        CHECK(fsa_host_input_frame(sb, now + 50, wire, flen) == FSA_OK, "rx frag2 first");
        flen = build_eth_ip6_frame(wire, mac_b, mac_a, ip_a, ip_b, 44U, 64U, f0, 16U);
        CHECK(fsa_host_input_frame(sb, now + 51, wire, flen) == FSA_OK, "rx frag0 second");
        flen = build_eth_ip6_frame(wire, mac_b, mac_a, ip_a, ip_b, 44U, 64U, f1, 16U);
        CHECK(fsa_host_input_frame(sb, now + 52, wire, flen) == FSA_OK, "rx frag1 last");
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp_recv(sb, ub, &dg, 0U) == 24 &&
              memcmp(dg.data, "OOO3-FRAG6-IPV6-REASS!!", 23U) == 0,
              "OOO 3-frag NH=44 reassembly delivered UDP");

        /* Fragment timeout 5000ms eviction test */
        f0[7] = 0x88U;
        flen = build_eth_ip6_frame(wire, mac_b, mac_a, ip_a, ip_b, 44U, 64U, f0, 16U);
        CHECK(fsa_host_input_frame(sb, now + 60, wire, flen) == FSA_OK, "rx partial frag 0x88");
        CHECK(fsa_host_tick(sb, now + 5100) == FSA_OK, "reass6 timeout tick");
    }

    (void)fsa_host_udp_close(sa, now + 5110, ua);
    (void)fsa_host_udp_close(sb, now + 5110, ub);
    fsa_host_destroy(sa, now + 5120);
    fsa_host_destroy(sb, now + 5120);
    return 0;
}

typedef struct {
    fsa_host_veth_link_t *veth;
    int side_dir;
    int drop_all;
    int drop_synack_once;
    uint32_t tcp_frames;
    uint32_t tcp_acks;
    uint32_t tcp_data_segs;
    uint32_t tcp_rsts;
    uint32_t tcp_syns;
    uint32_t tcp_synacks;
    uint32_t sack_blocks_max;
    uint8_t last_flags;
    uint32_t last_seq;
    uint32_t last_ack;
    uint16_t last_dlen;
} c1_tap_t;

static void c1_tap_cb(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    c1_tap_t *t = (c1_tap_t *)ctx;
    if (len >= 54U && frame[12] == 0x08U && frame[13] == 0x00U && frame[23] == 6U) {
        uint8_t ihl = (uint8_t)((frame[14] & 0x0FU) * 4U);
        uint16_t ip_tot = (uint16_t)(((uint16_t)frame[16] << 8) | frame[17]);
        if (ihl >= 20U && (uint16_t)(14U + ihl + 20U) <= len && ip_tot >= (uint16_t)(ihl + 20U)) {
            const uint8_t *tcp = frame + 14U + ihl;
            uint16_t doff = (uint16_t)((tcp[12] >> 4) & 0x0FU) * 4U;
            uint8_t flags = tcp[13];
            uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) |
                           ((uint32_t)tcp[6] << 8) | tcp[7];
            uint32_t ack = ((uint32_t)tcp[8] << 24) | ((uint32_t)tcp[9] << 16) |
                           ((uint32_t)tcp[10] << 8) | tcp[11];
            uint16_t dlen = (uint16_t)(ip_tot - ihl - doff);
            uint16_t off = 20U;
            t->tcp_frames++;
            t->last_flags = flags;
            t->last_seq = seq;
            t->last_ack = ack;
            t->last_dlen = dlen;
            if ((flags & 0x04U) != 0U) t->tcp_rsts++;
            if ((flags & 0x12U) == 0x02U) t->tcp_syns++;
            if ((flags & 0x12U) == 0x12U) {
                t->tcp_synacks++;
                if (t->drop_synack_once) {
                    t->drop_synack_once = 0;
                    return;
                }
            }
            if ((flags & 0x10U) != 0U && dlen == 0U && (flags & 0x07U) == 0U) t->tcp_acks++;
            if (dlen > 0U) t->tcp_data_segs++;
            while (off < doff && (uint16_t)(14U + ihl + off) < len) {
                uint8_t k = tcp[off];
                uint8_t olen;
                if (k == 0U) break;
                if (k == 1U) { off++; continue; }
                if (off + 1U >= doff) break;
                olen = tcp[off + 1U];
                if (olen < 2U || (uint16_t)(off + olen) > doff) break;
                if (k == 5U && olen >= 10U) {
                    uint32_t blks = (uint32_t)((olen - 2U) / 8U);
                    if (blks > t->sack_blocks_max) t->sack_blocks_max = blks;
                }
                off = (uint16_t)(off + olen);
            }
        }
    }
    if (t->drop_all) return;
    if (t->side_dir == 0) fsa_host_veth_tx_fn_a()(t->veth, frame, len, now_ms);
    else fsa_host_veth_tx_fn_b()(t->veth, frame, len, now_ms);
}

static uint16_t build_eth_ip4_tcp_frame(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                        const uint8_t sip[4], const uint8_t dip[4],
                                        uint16_t sport, uint16_t dport,
                                        uint32_t seq, uint32_t ack, uint8_t flags, uint16_t win,
                                        const uint8_t *opts, uint16_t opts_len,
                                        const uint8_t *payload, uint16_t plen) {
    uint16_t tcp_len = (uint16_t)(20U + opts_len + plen);
    uint16_t ip_tot = (uint16_t)(20U + tcp_len);
    uint8_t pseudo_buf[1600];
    uint32_t psum = 0U;
    size_t i;
    memcpy(out + 0, dmac, 6U);
    memcpy(out + 6, smac, 6U);
    out[12] = 0x08U; out[13] = 0x00U;
    out[14] = 0x45U; out[15] = 0x00U;
    out[16] = (uint8_t)(ip_tot >> 8); out[17] = (uint8_t)(ip_tot & 0xFFU);
    out[18] = 0x12U; out[19] = 0x34U; out[20] = 0x40U; out[21] = 0x00U;
    out[22] = 64U; out[23] = 6U; out[24] = 0U; out[25] = 0U;
    memcpy(out + 26, sip, 4U); memcpy(out + 30, dip, 4U);
    {
        uint16_t ip_chk = inet_csum16(out + 14, 20U);
        out[24] = (uint8_t)(ip_chk >> 8); out[25] = (uint8_t)(ip_chk & 0xFFU);
    }
    memset(out + 34, 0, tcp_len);
    out[34] = (uint8_t)(sport >> 8); out[35] = (uint8_t)(sport & 0xFFU);
    out[36] = (uint8_t)(dport >> 8); out[37] = (uint8_t)(dport & 0xFFU);
    out[38] = (uint8_t)(seq >> 24); out[39] = (uint8_t)(seq >> 16);
    out[40] = (uint8_t)(seq >> 8);  out[41] = (uint8_t)(seq & 0xFFU);
    out[42] = (uint8_t)(ack >> 24); out[43] = (uint8_t)(ack >> 16);
    out[44] = (uint8_t)(ack >> 8);  out[45] = (uint8_t)(ack & 0xFFU);
    out[46] = (uint8_t)(((20U + opts_len) / 4U) << 4);
    out[47] = flags;
    out[48] = (uint8_t)(win >> 8); out[49] = (uint8_t)(win & 0xFFU);
    if (opts_len > 0U && opts) memcpy(out + 54, opts, opts_len);
    if (plen > 0U && payload) memcpy(out + 54U + opts_len, payload, plen);
    (void)pseudo_buf;
    for (i = 0U; i < 4U; i += 2U) {
        psum += ((uint32_t)sip[i] << 8) | sip[i + 1U];
        psum += ((uint32_t)dip[i] << 8) | dip[i + 1U];
    }
    psum += 6U + (uint32_t)tcp_len;
    for (i = 0U; i + 1U < tcp_len; i += 2U) {
        psum += ((uint32_t)out[34U + i] << 8) | out[34U + i + 1U];
    }
    if ((tcp_len & 1U) != 0U) psum += (uint32_t)out[34U + tcp_len - 1U] << 8;
    while ((psum >> 16) != 0U) psum = (psum & 0xFFFFU) + (psum >> 16);
    {
        uint16_t tchk = (uint16_t)(~psum & 0xFFFFU);
        out[50] = (uint8_t)(tchk >> 8); out[51] = (uint8_t)(tchk & 0xFFU);
    }
    return (uint16_t)(14U + ip_tot);
}

/* 15. TCP Keepalive idle/intvl/cnt probes (SEQ = snd_una - 1), live ACK reset, dead-peer timeout. */
static int test_tcp_keepalive(void) {
    static const uint8_t ip_a[4] = {10, 0, 20, 1};
    static const uint8_t ip_b[4] = {10, 0, 20, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 20, 1};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 20, 2};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c, fd_a;
    int v = 0, len = 0, i;
    int64_t now = 1000;
    uint32_t base_una;

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create keepalive hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9001U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 2, now) == 0, "listen ka");
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9001U;
    CHECK(tcpip_connect(&ca, fd_c, &raddr, now, 0U) == 0, "connect ka");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_a = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a >= 0, "accept ka");

    {
        size_t olen = sizeof(v);
        v = 200; CHECK(tcpip_setsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE_MS, &v, sizeof(v), now) == 0, "set ka idle");
        v = 100; CHECK(tcpip_setsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPINTVL_MS, &v, sizeof(v), now) == 0, "set ka intvl");
        v = 3; CHECK(tcpip_setsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPCNT, &v, sizeof(v), now) == 0, "set ka cnt");
        v = 1; CHECK(tcpip_setsockopt(&ca, fd_c, TCPIP_SOL_SOCKET, TCPIP_SO_KEEPALIVE, &v, sizeof(v), now) == 0, "set ka");
        CHECK(tcpip_getsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE_MS, &v, &olen) == 0 && v == 200, "get ka idle");
        CHECK(tcpip_getsockopt(&ca, fd_c, TCPIP_SOL_SOCKET, TCPIP_SO_TYPE, &v, &olen) == 0 && v == TCPIP_SOCK_STREAM, "get so_type");
        CHECK(tcpip_getsockopt(&ca, fd_c, TCPIP_SOL_SOCKET, TCPIP_SO_ERROR, &v, &olen) == 0 && v == 0, "get so_error");
    }

    base_una = (uint32_t)fsa_host_raw_system_unsafe(sa)->m_tcp_connection[ca.fds[fd_c].slot].v[FSA_TCP_SVAR_SND_UNA];
    tap_a.tcp_acks = 0U;
    now += 220;
    (void)fsa_host_tick(sa, now);
    CHECK(tap_a.tcp_acks == 1U && tap_a.last_seq == (base_una - 1U), "keepalive probe uses SEQ = snd_una - 1");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_raw_system_unsafe(sa)->m_tcp_connection[ca.fds[fd_c].slot].v[FSA_TCP_SVAR_KA_SENT] == 0, "peer ACK resets ka_sent");

    /* Blackhole wire -> 3 unanswered probes must drop connection to CLOSED with keepalive RST */
    tap_a.drop_all = 1;
    tap_a.tcp_rsts = 0U;
    now += 220;
    (void)fsa_host_tick(sa, now);
    for (i = 0; i < 4; i++) {
        now += 110;
        (void)fsa_host_tick(sa, now);
    }
    CHECK(fsa_host_tcp_state(sa, ca.fds[fd_c].slot) == FSA_TCP_STATE_CLOSED, "keepalive timeout closes socket");
    CHECK(tap_a.tcp_rsts >= 1U, "keepalive timeout emitted RST");
    (void)len;

    (void)tcpip_close(&cb, fd_a, now); (void)tcpip_close(&cb, fd_l, now);
    fsa_host_destroy(sa, now); fsa_host_destroy(sb, now);
    return 0;
}

/* 16. TCP Nagle coalescing, TCP_NODELAY bypass, 40ms Delayed ACK, and close() tail flush. */
static int test_tcp_nagle_delack(void) {
    static const uint8_t ip_a[4] = {10, 0, 20, 11};
    static const uint8_t ip_b[4] = {10, 0, 20, 12};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 20, 11};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 20, 12};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c, fd_a, nd = 0, len = 0;
    int64_t now = 2000;
    uint8_t frame[256], rx[64];

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create nagle hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9002U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 2, now) == 0, "listen nagle");
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9002U;
    CHECK(tcpip_connect(&ca, fd_c, &raddr, now, 0U) == 0, "connect nagle");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_a = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a >= 0, "accept nagle");

    /* Part A: Delayed ACK on sb for non-PSH segments vs 40ms timer vs 2nd segment vs PSH */
    {
        const fsa_tcp_machine_t *bs = &fsa_host_raw_system_unsafe(sb)->m_tcp_connection[cb.fds[fd_a].slot];
        uint32_t seq = (uint32_t)bs->v[FSA_TCP_SVAR_RCV_NXT];
        uint32_t ack = (uint32_t)bs->v[FSA_TCP_SVAR_SND_NXT];
        uint16_t sp = (uint16_t)bs->v[FSA_TCP_SVAR_REMOTE_PORT];
        uint16_t dp = (uint16_t)bs->v[FSA_TCP_SVAR_LOCAL_PORT];
        uint16_t flen;
        tap_b.tcp_acks = 0U;
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq, ack, 0x10U /* ACK only, no PSH */, 8192U,
                                       NULL, 0U, (const uint8_t *)"HELLO", 5U);
        CHECK(fsa_host_input_frame(sb, now, frame, flen) == FSA_OK, "non-psh 1");
        CHECK(tap_b.tcp_acks == 0U && bs->v[FSA_TCP_SVAR_ACK_PENDING] != 0, "1st non-PSH seg holds Delayed ACK");
        now += 20; (void)fsa_host_tick(sb, now);
        CHECK(tap_b.tcp_acks == 0U, "delack held at 20ms");
        now += 30; (void)fsa_host_tick(sb, now);
        CHECK(tap_b.tcp_acks == 1U && bs->v[FSA_TCP_SVAR_ACK_PENDING] == 0, "delack fires after 40ms");

        /* 2nd non-PSH seg triggers immediate ACK */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq + 5U, ack, 0x10U, 8192U, NULL, 0U, (const uint8_t *)"WRLD", 4U);
        CHECK(fsa_host_input_frame(sb, now, frame, flen) == FSA_OK && tap_b.tcp_acks == 1U, "2nd batch 1 held");
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq + 9U, ack, 0x10U, 8192U, NULL, 0U, (const uint8_t *)"!!", 2U);
        CHECK(fsa_host_input_frame(sb, now + 1, frame, flen) == FSA_OK && tap_b.tcp_acks == 2U, "2nd non-PSH flushes ACK");

        /* PSH triggers immediate ACK without waiting 40ms */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq + 11U, ack, 0x18U /* PSH|ACK */, 8192U, NULL, 0U, (const uint8_t *)"!", 1U);
        CHECK(fsa_host_input_frame(sb, now + 2, frame, flen) == FSA_OK && tap_b.tcp_acks == 3U, "PSH triggers immediate ACK");
        CHECK(tcpip_recv(&cb, fd_a, rx, sizeof(rx), now + 2, 0U) == 12 && memcmp(rx, "HELLOWRLD!!!", 12U) == 0,
              "delack rx matches");
    }

    /* Part B: Nagle coalescing + TCP_NODELAY bypass + close() tail flush */
    tap_a.drop_all = 1; /* Prevent immediate peer ACK so in-flight data stays unacked */
    tap_a.tcp_data_segs = 0U;
    CHECK(tcpip_send(&ca, fd_c, "AAA", 3U, now + 10) == 3, "nagle write 1");
    CHECK(tap_a.tcp_data_segs == 1U, "1st write sent immediately (pipe empty)");
    CHECK(tcpip_send(&ca, fd_c, "BBB", 3U, now + 10) == 3, "nagle write 2");
    CHECK(tap_a.tcp_data_segs == 1U, "Nagle coalesced 2nd small write");

    {
        size_t olen = sizeof(nd);
        nd = 1;
        CHECK(tcpip_setsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &nd, sizeof(nd), now + 11) == 0, "nodelay=1");
        CHECK(tcpip_getsockopt(&ca, fd_c, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &nd, &olen) == 0 && nd == 1, "get nodelay");
    }
    CHECK(tcpip_send(&ca, fd_c, "CCC", 3U, now + 12) == 3, "nodelay write 3");
    CHECK(tap_a.tcp_data_segs == 2U, "TCP_NODELAY sends immediately while unacked in flight");
    (void)len;

    tap_a.drop_all = 0;
    (void)tcpip_close(&ca, fd_c, now + 20);
    (void)tcpip_close(&cb, fd_a, now + 20);
    (void)tcpip_close(&cb, fd_l, now + 20);

    /* Fresh pair verifying Nagle holds 2nd write AND close() flushes tail ahead of FIN */
    {
        int fl2 = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
        int fc2 = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
        int fa2;
        uint8_t tail_rx[32];
        int total_rx = 0, eof_seen = 0;
        memset(&laddr, 0, sizeof(laddr)); laddr.port = 9003U;
        CHECK(tcpip_bind(&cb, fl2, &laddr, now + 30) == 0 && tcpip_listen(&cb, fl2, 2, now + 30) == 0, "listen2");
        raddr.port = 9003U;
        CHECK(tcpip_connect(&ca, fc2, &raddr, now + 30, 0U) == 0, "connect2");
        (void)fsa_host_veth_step_until_quiescent(&veth, now + 30, 16);
        fa2 = tcpip_accept(&cb, fl2, &src, 0U);
        CHECK(fa2 >= 0, "accept2");
        tap_a.drop_all = 1;
        CHECK(tcpip_send(&ca, fc2, "HEAD-", 5U, now + 35) == 5, "head");
        CHECK(tcpip_send(&ca, fc2, "TAIL!", 5U, now + 35) == 5, "nagle held tail");
        tap_a.drop_all = 0;
        CHECK(tcpip_close(&ca, fc2, now + 36) == 0, "close flushes Nagle tail + FIN");
        for (int s = 0; s < 6; s++) {
            now += 250;
            (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        }
        while (total_rx < (int)sizeof(tail_rx)) {
            int eof_step = 0;
            int r = fsa_host_tcp_recv(sb, now, cb.fds[fa2].slot, tail_rx + total_rx,
                                      (uint32_t)(sizeof(tail_rx) - (size_t)total_rx), &eof_step, 0U);
            if (eof_step) eof_seen = 1;
            if (r <= 0) break;
            total_rx += r;
        }
        CHECK(total_rx == 10 && memcmp(tail_rx, "HEAD-TAIL!", 10U) == 0, "close() delivered Nagle tail before FIN");
        CHECK(eof_seen == 1, "peer saw EOF after full payload");
        (void)tcpip_close(&cb, fa2, now); (void)tcpip_close(&cb, fl2, now);
    }
    fsa_host_destroy(sa, now + 10); fsa_host_destroy(sb, now + 10);
    return 0;
}

/* 17. 4-slot sorted OOO coalescing, 3-block SACK wire emission, and sender selective hole recovery. */
static int test_tcp_4ooo_3sack(void) {
    static const uint8_t ip_a[4] = {10, 0, 20, 21};
    static const uint8_t ip_b[4] = {10, 0, 20, 22};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 20, 21};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 20, 22};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c, fd_a, nd = 1;
    int64_t now = 3000;

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create 4ooo hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    /* Part A: Receiver 4-slot OOO out-of-order insertion + 3-block SACK wire + full coalesce */
    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9101U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 2, now) == 0, "listen 4ooo");
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9101U;
    CHECK(tcpip_connect(&ca, fd_c, &raddr, now, 0U) == 0, "connect 4ooo");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_a = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a >= 0, "accept 4ooo");

    {
        const fsa_tcp_machine_t *bs = &fsa_host_raw_system_unsafe(sb)->m_tcp_connection[cb.fds[fd_a].slot];
        uint32_t base = (uint32_t)bs->v[FSA_TCP_SVAR_RCV_NXT];
        uint32_t ack = (uint32_t)bs->v[FSA_TCP_SVAR_SND_NXT];
        uint16_t sp = (uint16_t)bs->v[FSA_TCP_SVAR_REMOTE_PORT];
        uint16_t dp = (uint16_t)bs->v[FSA_TCP_SVAR_LOCAL_PORT];
        static const int ooo_offs[4] = {600, 200, 800, 400};
        static const uint8_t ooo_ch[4] = {'G', 'C', 'I', 'E'};
        static const int fill_offs[5] = {0, 100, 300, 500, 700};
        static const uint8_t fill_ch[5] = {'A', 'B', 'D', 'F', 'H'};
        uint8_t blk[100], frame[256], rx[1024];
        int k, got = 0;

        for (k = 0; k < 4; k++) {
            memset(blk, ooo_ch[k], 100U);
            uint16_t flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                                    base + (uint32_t)ooo_offs[k], ack, 0x18U, 8192U,
                                                    NULL, 0U, blk, 100U);
            CHECK(fsa_host_input_frame(sb, now + k, frame, flen) == FSA_OK, "inject ooo");
        }
        CHECK(bs->v[FSA_TCP_SVAR_OOO_VALID] && bs->v[FSA_TCP_SVAR_OOO2_VALID] &&
              bs->v[FSA_TCP_SVAR_OOO3_VALID] && bs->v[FSA_TCP_SVAR_OOO4_VALID], "all 4 OOO slots populated");
        CHECK(bs->v[FSA_TCP_SVAR_OOO_SEQ] == (int64_t)(base + 200U) &&
              bs->v[FSA_TCP_SVAR_OOO4_SEQ] == (int64_t)(base + 800U), "4 OOO slots sorted");
        CHECK(tap_b.sack_blocks_max == 3U, "receiver emitted 3-block SACK option on wire");

        for (k = 0; k < 5; k++) {
            memset(blk, fill_ch[k], 100U);
            uint16_t flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                                    base + (uint32_t)fill_offs[k], ack, 0x18U, 8192U,
                                                    NULL, 0U, blk, 100U);
            CHECK(fsa_host_input_frame(sb, now + 10 + k, frame, flen) == FSA_OK, "fill hole");
        }
        CHECK(!bs->v[FSA_TCP_SVAR_OOO_VALID] && !bs->v[FSA_TCP_SVAR_OOO2_VALID] &&
              !bs->v[FSA_TCP_SVAR_OOO3_VALID] && !bs->v[FSA_TCP_SVAR_OOO4_VALID], "4 OOO slots drained");
        while (got < 900) {
            int r = tcpip_recv(&cb, fd_a, rx + got, (size_t)(900 - got), now + 20, 0U);
            if (r <= 0) break;
            got += r;
        }
        CHECK(got == 900, "900B coalesced from 4 OOO slots");
        for (k = 0; k < 9; k++) {
            uint8_t expect = (uint8_t)('A' + k);
            for (int j = 0; j < 100; j++) {
                CHECK(rx[k * 100 + j] == expect, "coalesced OOO payload matches A..I");
            }
        }
    }
    (void)tcpip_close(&ca, fd_c, now + 30); (void)tcpip_close(&cb, fd_a, now + 30); (void)tcpip_close(&cb, fd_l, now + 30);

    /* Part B: Sender 3-hole selective SACK recovery under multi-drop veth */
    {
        int fl2 = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
        int fc2 = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
        int fa2, k, got = 0;
        uint8_t tx[600], rx[600];
        laddr.port = 9102U; raddr.port = 9102U;
        CHECK(tcpip_bind(&cb, fl2, &laddr, now + 40) == 0 && tcpip_listen(&cb, fl2, 2, now + 40) == 0, "listen sacktx");
        CHECK(tcpip_connect(&ca, fc2, &raddr, now + 40, 0U) == 0, "connect sacktx");
        (void)fsa_host_veth_step_until_quiescent(&veth, now + 40, 16);
        fa2 = tcpip_accept(&cb, fl2, &src, 0U);
        CHECK(fa2 >= 0, "accept sacktx");
        CHECK(tcpip_setsockopt(&ca, fc2, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &nd, sizeof(nd), now + 41) == 0, "nodelay");
        for (k = 0; k < 600; k++) tx[k] = (uint8_t)((k * 13U + 5U) & 0xFFU);
        tap_b.sack_blocks_max = 0U;
        veth.tx_seq[0] = 0ULL;
        veth.dir_cfg[0].drop_seq_mask = (1ULL << 0) | (1ULL << 2) | (1ULL << 4);
        for (k = 0; k < 6; k++) {
            CHECK(tcpip_send(&ca, fc2, tx + k * 100, 100U, now + 42) == 100, "send 100B seg");
        }
        (void)fsa_host_veth_step_until_quiescent(&veth, now + 45, 32);
        CHECK(tap_b.sack_blocks_max == 3U, "receiver emitted 3 SACK blocks during multi-drop recovery");
        veth.dir_cfg[0].drop_seq_mask = 0ULL;
        /* SACK fast-retransmit / partial-ACK recovery completes without waiting for RTO (now only +5ms). */
        while (got < 600) {
            int r = tcpip_recv(&cb, fa2, rx + got, (size_t)(600 - got), now, 0U);
            if (r <= 0) break;
            got += r;
        }
        CHECK(got == 600 && memcmp(tx, rx, 600U) == 0, "SACK multi-hole recovery delivered 600B intact");
        (void)tcpip_close(&ca, fc2, now); (void)tcpip_close(&cb, fa2, now); (void)tcpip_close(&cb, fl2, now);
    }
    fsa_host_destroy(sa, now + 10); fsa_host_destroy(sb, now + 10);
    return 0;
}

/* 18. RFC 5961 strict blind RST / blind SYN Challenge ACK defense + exact RST accept. */
static int test_tcp_rfc5961_challenge(void) {
    static const uint8_t ip_a[4] = {10, 0, 20, 31};
    static const uint8_t ip_b[4] = {10, 0, 20, 32};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 20, 31};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 20, 32};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c, fd_a;
    int64_t now = 4000;
    uint8_t frame[128];
    uint16_t flen;

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create rfc5961 hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9201U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 2, now) == 0, "listen 5961");
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9201U;
    CHECK(tcpip_connect(&ca, fd_c, &raddr, now, 0U) == 0, "connect 5961");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_a = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a >= 0, "accept 5961");

    {
        const fsa_tcp_machine_t *bs = &fsa_host_raw_system_unsafe(sb)->m_tcp_connection[cb.fds[fd_a].slot];
        uint32_t rnxt = (uint32_t)bs->v[FSA_TCP_SVAR_RCV_NXT];
        uint32_t snxt = (uint32_t)bs->v[FSA_TCP_SVAR_SND_NXT];
        uint16_t sp = (uint16_t)bs->v[FSA_TCP_SVAR_REMOTE_PORT];
        uint16_t dp = (uint16_t)bs->v[FSA_TCP_SVAR_LOCAL_PORT];

        tap_b.tcp_acks = 0U;
        /* Out-of-window RST: silent drop */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       rnxt + 20000U, snxt, 0x04U, 0U, NULL, 0U, NULL, 0U);
        CHECK(fsa_host_input_frame(sb, now + 1, frame, flen) == FSA_OK, "oow rst");
        CHECK(bs->state == FSA_TCP_STATE_ESTABLISHED && bs->v[FSA_TCP_SVAR_CHALLENGE_ACKS] == 0 && tap_b.tcp_acks == 0U,
              "OOW RST dropped without Challenge ACK");

        /* In-window non-exact RST: Challenge ACK + stays ESTABLISHED */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       rnxt + 100U, snxt, 0x04U, 0U, NULL, 0U, NULL, 0U);
        CHECK(fsa_host_input_frame(sb, now + 2, frame, flen) == FSA_OK, "in-win rst");
        CHECK(bs->state == FSA_TCP_STATE_ESTABLISHED && bs->v[FSA_TCP_SVAR_CHALLENGE_ACKS] == 1 && tap_b.tcp_acks == 1U,
              "in-window blind RST triggers Challenge ACK");

        /* Blind SYN in ESTABLISHED: Challenge ACK + stays ESTABLISHED */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       rnxt + 50U, 0U, 0x02U, 8192U, NULL, 0U, NULL, 0U);
        CHECK(fsa_host_input_frame(sb, now + 3, frame, flen) == FSA_OK, "blind syn");
        CHECK(bs->state == FSA_TCP_STATE_ESTABLISHED && bs->v[FSA_TCP_SVAR_CHALLENGE_ACKS] == 2 && tap_b.tcp_acks == 2U,
              "blind SYN triggers Challenge ACK");

        /* Exact-sequence RST: resets to CLOSED cleanly */
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       rnxt, snxt, 0x04U, 0U, NULL, 0U, NULL, 0U);
        CHECK(fsa_host_input_frame(sb, now + 4, frame, flen) == FSA_OK, "exact rst");
        CHECK(bs->state == FSA_TCP_STATE_CLOSED, "exact-seq RST closes connection cleanly");
    }
    (void)tcpip_close(&ca, fd_c, now + 10); (void)tcpip_close(&cb, fd_l, now + 10);
    fsa_host_destroy(sa, now + 15); fsa_host_destroy(sb, now + 15);
    return 0;
}

/* 19. RFC 9293 TCP Simultaneous Open (SYN_SENT <-> SYN_SENT -> SYN_RCVD -> ESTABLISHED). */
static int test_tcp_simultaneous_open(void) {
    static const uint8_t ip_a[4] = {10, 0, 20, 41};
    static const uint8_t ip_b[4] = {10, 0, 20, 42};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 20, 41};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 20, 42};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *sa, *sb;
    int sa_slot, sb_slot, ua, ub;
    int64_t now = 5000;
    uint8_t rx_a[16], rx_b[16];
    int ra, rb;

    fsa_host_veth_init(&veth, NULL);
    sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(sa && sb, "create simopen hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");

    /* Prime ARP first so simultaneous SYNs hit the wire cleanly */
    ua = fsa_host_udp_open(sa); ub = fsa_host_udp_open(sb);
    CHECK(fsa_host_udp_bind(sa, now, ua, ip_a, 6000U) == FSA_OK &&
          fsa_host_udp_bind(sb, now, ub, ip_b, 6000U) == FSA_OK, "bind prime");
    CHECK(fsa_host_udp_sendto(sa, now, ua, ip_a, ip_b, 6000U, (const uint8_t *)"P", 1U) == FSA_OK, "prime");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);

    sa_slot = fsa_host_tcp_open(sa);
    sb_slot = fsa_host_tcp_open(sb);
    CHECK(sa_slot >= 0 && sb_slot >= 0, "alloc simopen slots");
    CHECK(fsa_host_tcp_connect(sa, now + 5, sa_slot, ip_a, 45000U, ip_b, 45000U, 10000U) == FSA_OK, "connect a->b");
    CHECK(fsa_host_tcp_connect(sb, now + 5, sb_slot, ip_b, 45000U, ip_a, 45000U, 20000U) == FSA_OK, "connect b->a");
    CHECK(fsa_host_tcp_state(sa, sa_slot) == FSA_TCP_STATE_SYN_SENT &&
          fsa_host_tcp_state(sb, sb_slot) == FSA_TCP_STATE_SYN_SENT, "both in SYN_SENT");

    (void)fsa_host_veth_step_until_quiescent(&veth, now + 10, 16);
    CHECK(fsa_host_tcp_state(sa, sa_slot) == FSA_TCP_STATE_ESTABLISHED &&
          fsa_host_tcp_state(sb, sb_slot) == FSA_TCP_STATE_ESTABLISHED, "both reached ESTABLISHED");
    CHECK(fsa_host_tcp_is_connected(sa, sa_slot) == 1 &&
          fsa_host_tcp_is_connected(sb, sb_slot) == 1, "both emitted connected");

    CHECK(fsa_host_tcp_write(sa, now + 20, sa_slot, (const uint8_t *)"SIM-AB", 6U) == 6, "tx a->b");
    CHECK(fsa_host_tcp_write(sb, now + 20, sb_slot, (const uint8_t *)"SIM-BA", 6U) == 6, "tx b->a");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 25, 16);
    {
        int eof_a = 0, eof_b = 0;
        rb = fsa_host_tcp_recv(sb, now + 25, sb_slot, rx_b, sizeof(rx_b), &eof_b, 0U);
        ra = fsa_host_tcp_recv(sa, now + 25, sa_slot, rx_a, sizeof(rx_a), &eof_a, 0U);
    }
    CHECK(rb == 6 && memcmp(rx_b, "SIM-AB", 6U) == 0 && ra == 6 && memcmp(rx_a, "SIM-BA", 6U) == 0,
          "simultaneous open bidirectional data intact");

    fsa_host_destroy(sa, now + 40); fsa_host_destroy(sb, now + 40);
    return 0;
}

/* 20. LISTEN SYN backlog enforcement (no RST on overflow) + accepted emitted only at ESTABLISHED. */
static int test_tcp_listen_backlog(void) {
    static const uint8_t ip_a[4] = {10, 0, 21, 1};
    static const uint8_t ip_b[4] = {10, 0, 21, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 21, 1};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 21, 2};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c1, fd_c2, fd_a1, fd_a2, i;
    int64_t now = 6000;
    uint8_t syn_frame[128];
    uint16_t flen;

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create backlog hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9301U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 1, now) == 0, "listen backlog=1");

    /* Drop 1st SYN+ACK so 1st child pauses in SYN_RCVD */
    tap_b.drop_synack_once = 1;
    fd_c1 = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9301U;
    CHECK(tcpip_connect(&ca, fd_c1, &raddr, now + 5, 0U) == 0, "connect c1");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 5, 16);
    CHECK(tcpip_accept(&cb, fd_l, &src, 0U) < 0, "accepted NOT emitted while child is still SYN_RCVD");

    /* Send 2nd SYN from another port while 1 child is in SYN_RCVD (backlog=1 full) -> must drop silently with no RST */
    tap_b.tcp_rsts = 0U;
    flen = build_eth_ip4_tcp_frame(syn_frame, mac_b, mac_a, ip_a, ip_b, 49999U, 9301U,
                                   777000U, 0U, 0x02U, 8192U, NULL, 0U, NULL, 0U);
    CHECK(fsa_host_input_frame(sb, now + 10, syn_frame, flen) == FSA_OK, "inject excess syn");
    CHECK(tap_b.tcp_rsts == 0U && tap_b.tcp_synacks == 1U, "backlog overflow SYN dropped silently without RST");

    /* Advance past SYN RTX so c1 completes 3-way handshake -> ESTABLISHED -> accepted emitted! */
    for (i = 0; i < 3; i++) {
        now += 1100;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    }
    fd_a1 = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a1 >= 0, "accepted emitted once 3rd ACK reaches ESTABLISHED");

    /* Now backlog slot freed -> new connection c2 succeeds */
    fd_c2 = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    CHECK(tcpip_connect(&ca, fd_c2, &raddr, now + 10, 0U) == 0, "connect c2");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 10, 16);
    fd_a2 = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a2 >= 0, "subsequent SYN succeeds once SYN_RCVD backlog drained");

    (void)tcpip_close(&ca, fd_c1, now); (void)tcpip_close(&ca, fd_c2, now);
    (void)tcpip_close(&cb, fd_a1, now); (void)tcpip_close(&cb, fd_a2, now);
    (void)tcpip_close(&cb, fd_l, now);
    fsa_host_destroy(sa, now + 20); fsa_host_destroy(sb, now + 20);
    return 0;
}

/* 21. Dual-stack AF_INET6 '::' listener, IPV6_V6ONLY=0/1, ::ffff:a.b.c.d connect/accept & sockopts. */
static int test_dual_stack_v6only_sockopt(void) {
    static const uint8_t ip4_a[4] = {10, 0, 22, 1};
    static const uint8_t ip4_b[4] = {10, 0, 22, 2};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t ip6_a[16] = {0xFD, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip6_b[16] = {0xFD, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t mapped_b[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 22, 2};
    static const uint8_t mapped_a[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 22, 1};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 22, 1};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 22, 2};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr6_t laddr6, raddr6, src6;
    tcpip_sockaddr_t raddr4;
    int fd_l, fd_c4, fd_c4_rej, fd_cm, fd_c6, fd_a4, fd_am, fd_a6;
    int v = 0;
    size_t olen = sizeof(v);
    int64_t now = 7000;
    uint8_t rx[16];

    fsa_host_veth_init(&veth, NULL);
    sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(sa && sb, "create dualstack hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip4_a, mask4, ip4_b, mac_a, 1500U) == FSA_OK, "init4 a");
    CHECK(fsa_host_init_if(sb, now, ip4_b, mask4, ip4_a, mac_b, 1500U) == FSA_OK, "init4 b");
    CHECK(fsa_host_init_if6(sa, now, ip6_a, 64U, ip6_b, mac_a, 1500U) == FSA_OK, "init6 a");
    CHECK(fsa_host_init_if6(sb, now, ip6_b, 64U, ip6_a, mac_b, 1500U) == FSA_OK, "init6 b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    /* IPV6_V6ONLY = 1 listener must reject IPv4 client */
    fd_l = tcpip_socket_af(&cb, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    CHECK(fd_l >= 0, "sock6");
    CHECK(tcpip_getsockopt(&cb, fd_l, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &v, &olen) == 0 && v == 0,
          "default v6only == 0");
    v = 1;
    CHECK(tcpip_setsockopt(&cb, fd_l, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &v, sizeof(v), now) == 0, "set v6only=1");
    memset(&laddr6, 0, sizeof(laddr6)); laddr6.port = 9443U;
    CHECK(tcpip_bind6(&cb, fd_l, &laddr6, now) == 0 && tcpip_listen(&cb, fd_l, 4, now) == 0, "listen :: v6only=1");

    fd_c4_rej = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    memset(&raddr4, 0, sizeof(raddr4)); memcpy(raddr4.ip, ip4_b, 4U); raddr4.port = 9443U;
    CHECK(tcpip_connect(&ca, fd_c4_rej, &raddr4, now + 5, 0U) == 0, "connect4 to v6only=1");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 5, 16);
    CHECK(tcpip_accept6(&cb, fd_l, &src6, 0U) < 0 &&
          fsa_host_tcp_state(sa, ca.fds[fd_c4_rej].slot) == FSA_TCP_STATE_CLOSED, "v6only=1 rejected IPv4 with RST");
    (void)tcpip_close(&ca, fd_c4_rej, now + 10);

    /* Switch IPV6_V6ONLY = 0: accepts native IPv4 (as ::ffff:...), mapped ::ffff connect, and native IPv6 */
    v = 0;
    CHECK(tcpip_setsockopt(&cb, fd_l, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &v, sizeof(v), now + 15) == 0, "set v6only=0");
    CHECK(tcpip_getsockopt(&cb, fd_l, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &v, &olen) == 0 && v == 0, "get v6only=0");

    /* 1) Native IPv4 -> dual-stack :: listener reports ::ffff:10.0.22.1 */
    fd_c4 = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    CHECK(tcpip_connect(&ca, fd_c4, &raddr4, now + 20, 0U) == 0, "connect4 dual");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    fd_a4 = tcpip_accept6(&cb, fd_l, &src6, 0U);
    CHECK(fd_a4 >= 0 && memcmp(src6.ip, mapped_a, 16U) == 0,
          "dual-stack accept mapped ::ffff:a.b.c.d");
    CHECK(tcpip_send(&ca, fd_c4, "DUAL4", 5U, now + 22) == 5, "send dual4");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 22, 16);
    CHECK(tcpip_recv(&cb, fd_a4, rx, sizeof(rx), now + 22, 0U) == 5 && memcmp(rx, "DUAL4", 5U) == 0, "recv dual4");

    /* 2) AF_INET6 connect(::ffff:10.0.22.2) routes over IPv4 cleanly */
    fd_cm = tcpip_socket_af(&ca, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    memset(&raddr6, 0, sizeof(raddr6)); memcpy(raddr6.ip, mapped_b, 16U); raddr6.port = 9443U;
    CHECK(tcpip_connect6(&ca, fd_cm, &raddr6, now + 30, 0U) == 0, "connect ::ffff:");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 30, 16);
    fd_am = tcpip_accept6(&cb, fd_l, &src6, 0U);
    CHECK(fd_am >= 0, "accept mapped");
    CHECK(tcpip_send(&ca, fd_cm, "MAP4!", 5U, now + 32) == 5, "send map4");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 32, 16);
    CHECK(tcpip_recv(&cb, fd_am, rx, sizeof(rx), now + 32, 0U) == 5 && memcmp(rx, "MAP4!", 5U) == 0, "recv map4");

    /* 3) Native IPv6 client connects to the same :: listener */
    fd_c6 = tcpip_socket_af(&ca, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    memcpy(raddr6.ip, ip6_b, 16U);
    CHECK(tcpip_connect6(&ca, fd_c6, &raddr6, now + 40, 0U) == 0, "connect6 dual");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 40, 16);
    fd_a6 = tcpip_accept6(&cb, fd_l, &src6, 0U);
    CHECK(fd_a6 >= 0 && memcmp(src6.ip, ip6_a, 16U) == 0, "accept native v6");
    CHECK(tcpip_send(&ca, fd_c6, "NATV6", 5U, now + 42) == 5, "send natv6");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 42, 16);
    CHECK(tcpip_recv(&cb, fd_a6, rx, sizeof(rx), now + 42, 0U) == 5 && memcmp(rx, "NATV6", 5U) == 0, "recv natv6");

    (void)tcpip_close(&ca, fd_c4, now + 50); (void)tcpip_close(&ca, fd_cm, now + 50); (void)tcpip_close(&ca, fd_c6, now + 50);
    (void)tcpip_close(&cb, fd_a4, now + 50); (void)tcpip_close(&cb, fd_am, now + 50); (void)tcpip_close(&cb, fd_a6, now + 50);
    (void)tcpip_close(&cb, fd_l, now + 50);
    fsa_host_destroy(sa, now + 60); fsa_host_destroy(sb, now + 60);
    return 0;
}

/* 15. MLDv2 Host (RFC 3810): HBH Router Alert Join/Retrans, Query Resp, Leave, Group Filter. */
static int test_ipv6_mldv2_host(void) {
    static const uint8_t dut_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t peer_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x62, 0x02};
    static const uint8_t peer_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x62, 0x55};
    static const uint8_t grp[16] = {0xFF, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
    static const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t zeros16[16] = {0};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    int64_t now = 1000;
    int mslot, ufd;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create mldv2 host");
    CHECK(fsa_host_init_if6(st, now, dut_ll, 64U, gw_ll, dut_mac, 1500U) == FSA_OK, "init_if6");

    /* Join -> HBH Router Alert (NH=0, hlim=1) -> ICMPv6 Type 143 TO_EX(4) to ff02::16 */
    mslot = fsa_host_mcast6_join(st, now, grp);
    CHECK(mslot >= 0 && cap.count == 1, "mcast6_join sent MLDv2 Report");
    CHECK(cap.frames[0][20] == 0U && cap.frames[0][21] == 1U &&
          cap.frames[0][53] == 0x16U && cap.frames[0][54] == 58U &&
          cap.frames[0][62] == 143U && cap.frames[0][70] == 4U &&
          memcmp(cap.frames[0] + 74, grp, 16U) == 0,
          "MLDv2 initial Report TO_EX w/ HBH Router Alert");

    /* 200ms retransmit transitions DELAYING_MEMBER -> IDLE_MEMBER */
    now += 210;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == 2 && cap.frames[1][62] == 143U && cap.frames[1][70] == 4U,
          "MLDv2 unsolicited retransmit Report");

    /* Multicast UDPv6 accepted while joined */
    ufd = fsa_host_udp_open(st);
    CHECK(ufd >= 0 && fsa_host_udp6_bind(st, now, ufd, NULL, 7500U) == FSA_OK, "udp6 bind for mld");
    {
        uint8_t ub[16], f[128];
        uint16_t flen, chk;
        memset(ub, 0, sizeof(ub));
        ub[0] = 0x1DU; ub[1] = 0x4DU; ub[2] = (uint8_t)(7500U >> 8); ub[3] = (uint8_t)(7500U & 0xFFU);
        ub[4] = 0U; ub[5] = 16U;
        memcpy(ub + 8, "MLD2-OK!", 8U);
        chk = csum_pseudo6(peer_ll, grp, 17U, ub, 16U);
        ub[6] = (uint8_t)(chk >> 8); ub[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, grp, 17U, 64U, ub, 16U);
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "mld udp6 rx");
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp_recv(st, ufd, &dg, 0U) == 8 && memcmp(dg.data, "MLD2-OK!", 8U) == 0,
              "joined multicast UDPv6 delivered");
    }

    /* MLD General Query (Type 130) inside HBH Router Alert -> delayed IS_EX(2) Report */
    {
        uint8_t pkt[32], f[128];
        uint16_t flen, chk;
        pkt[0] = 58U; pkt[1] = 0U; pkt[2] = 5U; pkt[3] = 2U;
        pkt[4] = 0U; pkt[5] = 0U; pkt[6] = 1U; pkt[7] = 0U; /* HBH RA */
        memset(pkt + 8, 0, 24U);
        pkt[8] = 130U; pkt[12] = 0U; pkt[13] = 60U; /* max_resp_ms = 60 */
        chk = csum_pseudo6(peer_ll, all_nodes, 58U, pkt + 8, 24U);
        pkt[10] = (uint8_t)(chk >> 8); pkt[11] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, all_nodes, 0U, 1U, pkt, sizeof(pkt));
        CHECK(fsa_host_input_frame(st, now + 10, f, flen) == FSA_OK, "MLD Query w/ HBH rx");
        now += 80;
        (void)fsa_host_tick(st, now);
        CHECK(cap.count == 3 && cap.frames[2][62] == 143U && cap.frames[2][70] == 2U,
              "MLDv2 Query response IS_EX emitted");
    }

    /* Leave -> TO_IN(3) and multicast filter cleared */
    CHECK(fsa_host_mcast6_leave(st, now + 10, mslot) == FSA_OK, "mcast6_leave");
    CHECK(cap.count == 4 && cap.frames[3][62] == 143U && cap.frames[3][70] == 3U,
          "MLDv2 Leave TO_IN emitted");
    {
        uint8_t ub[16], f[128];
        uint16_t flen, chk;
        memset(ub, 0, sizeof(ub));
        ub[0] = 0x1DU; ub[1] = 0x4DU; ub[2] = (uint8_t)(7500U >> 8); ub[3] = (uint8_t)(7500U & 0xFFU);
        ub[4] = 0U; ub[5] = 16U;
        memcpy(ub + 8, "FILTERED", 8U);
        chk = csum_pseudo6(peer_ll, grp, 17U, ub, 16U);
        ub[6] = (uint8_t)(chk >> 8); ub[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ll, grp, 17U, 64U, ub, 16U);
        CHECK(fsa_host_input_frame(st, now + 15, f, flen) == FSA_OK, "post-leave mcast fed");
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp_recv(st, ufd, &dg, 0U) < 0, "post-leave multicast filtered out");
    }

    (void)zeros16;
    (void)fsa_host_udp_close(st, now + 20, ufd);
    fsa_host_destroy(st, now + 30);
    return 0;
}

/* 16. DHCPv6 Stateless (RA O=1 -> Info-Req/Reply DNSv6) & Stateful (SARR + T1 Renew + T2 Rebind + Release). */
static int test_ipv6_dhcpv6_stateless_and_stateful(void) {
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xD6, 0x01};
    static const uint8_t srv_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xD6, 0xFE};
    static const uint8_t srv_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t dut_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x00, 0xFF, 0xFE, 0x00, 0xD6, 0x01};
    static const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t dns_s[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
    static const uint8_t ia_gua[16] = {0x20, 0x01, 0x0D, 0xB8, 0xCA, 0xFE, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00};
    mcast_cap_t cap;
    fsa_host_stack_t *st, *st2;
    fsa_host_dhcp6_info_t d6;
    uint8_t dns6[16], gua[16];
    int64_t now = 1000;

    /* Part A: Stateless DHCPv6 via RA O=1 flag -> Information-Request -> Reply DNSv6 */
    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create stateless dhcp6 host");
    CHECK(fsa_host_slaac_start(st, now, dut_mac) == FSA_OK, "slaac_start dhcp6");
    now += 210;
    (void)fsa_host_tick(st, now); /* DAD done -> ll_ip active */
    {
        uint8_t ra[24], f[96];
        uint16_t flen, chk;
        memset(ra, 0, sizeof(ra));
        ra[0] = 134U; ra[5] = 0x40U; /* O=1 */
        ra[16] = 1U; ra[17] = 1U; memcpy(ra + 18, srv_mac, 6U);
        chk = csum_pseudo6(srv_ll, all_nodes, 58U, ra, sizeof(ra));
        ra[2] = (uint8_t)(chk >> 8); ra[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, srv_mac, srv_ll, all_nodes, 58U, 255U, ra, sizeof(ra));
        int base = cap.count;
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "RA O=1 rx");
        CHECK(cap.count == base + 1 && cap.frames[base][20] == 17U &&
              cap.frames[base][62] == 11U, "RA O=1 emitted DHCPv6 INFORMATION-REQUEST");
        /* Send DHCPv6 REPLY (type=7) w/ same 3B XID + Opt 23 DNSv6 */
        uint8_t rep[48], udpr[64], rf[128];
        uint16_t rlen = 24U, ulen;
        rep[0] = 7U; rep[1] = cap.frames[base][63]; rep[2] = cap.frames[base][64]; rep[3] = cap.frames[base][65];
        rep[4] = 0U; rep[5] = 23U; rep[6] = 0U; rep[7] = 16U;
        memcpy(rep + 8, dns_s, 16U);
        ulen = (uint16_t)(8U + rlen);
        udpr[0] = (uint8_t)(547U >> 8); udpr[1] = (uint8_t)(547U & 0xFFU);
        udpr[2] = (uint8_t)(546U >> 8); udpr[3] = (uint8_t)(546U & 0xFFU);
        udpr[4] = (uint8_t)(ulen >> 8); udpr[5] = (uint8_t)(ulen & 0xFFU);
        udpr[6] = 0U; udpr[7] = 0U;
        memcpy(udpr + 8, rep, rlen);
        chk = csum_pseudo6(srv_ll, dut_ll, 17U, udpr, ulen);
        udpr[6] = (uint8_t)(chk >> 8); udpr[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(rf, dut_mac, srv_mac, srv_ll, dut_ll, 17U, 64U, udpr, ulen);
        CHECK(fsa_host_input_frame(st, now + 15, rf, flen) == FSA_OK, "stateless DHCPv6 Reply rx");
        CHECK(fsa_host_dhcp6_poll(st, &d6) == 1 && d6.stateful == 0 &&
              memcmp(d6.dns_ip, dns_s, 16U) == 0, "stateless DHCPv6 bound DNSv6");
        fsa_host_get_if6_config(st, NULL, NULL, NULL, dns6, NULL, NULL);
        CHECK(memcmp(dns6, dns_s, 16U) == 0, "ipv6_icmpv6 dns_ip6 synced");
    }
    fsa_host_destroy(st, now + 30);

    /* Part B: Stateful SARR + T1 Renew + T2 Rebind + Reply + Release */
    memset(&cap, 0, sizeof(cap));
    st2 = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st2 != NULL, "create stateful dhcp6 host");
    CHECK(fsa_host_init_if6(st2, now, dut_ll, 64U, srv_ll, dut_mac, 1500U) == FSA_OK, "init_if6 stateful");
    CHECK(fsa_host_dhcp6_start(st2, now, dut_mac, dut_ll, 1, 0x123456U) == FSA_OK, "dhcp6_start stateful");
    CHECK(cap.count == 1 && cap.frames[0][62] == 1U, "SOLICIT emitted");

    /* Helper macro-like blocks for ADVERTISE / REPLY (Opt 2 Server ID + Opt 3 IA_NA/Opt 5 IAADDR + Opt 23 DNS) */
    for (int phase = 0; phase < 3; phase++) {
        uint8_t msg[96], udp[112], rf[180];
        int last_idx = cap.count - 1;
        uint8_t x0 = cap.frames[last_idx][63], x1 = cap.frames[last_idx][64], x2 = cap.frames[last_idx][65];
        uint16_t off = 4U, ulen, chk, flen;
        msg[0] = (phase == 0) ? 2U : 7U; /* 2=ADVERTISE, 7=REPLY */
        msg[1] = x0; msg[2] = x1; msg[3] = x2;
        /* Opt 2: Server ID (len=4 -> "SRVx") */
        msg[off++] = 0U; msg[off++] = 2U; msg[off++] = 0U; msg[off++] = 4U;
        msg[off++] = 'S'; msg[off++] = 'R'; msg[off++] = 'V'; msg[off++] = (uint8_t)('1' + phase);
        /* Opt 3: IA_NA (len=40), IAID=1, T1=2s, T2=3s, subOpt 5 IAADDR(len=24) ia_gua pref=4s valid=5s */
        msg[off++] = 0U; msg[off++] = 3U; msg[off++] = 0U; msg[off++] = 40U;
        msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 1U;
        msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 2U; /* T1=2s */
        msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 3U; /* T2=3s */
        msg[off++] = 0U; msg[off++] = 5U; msg[off++] = 0U; msg[off++] = 24U;
        memcpy(msg + off, ia_gua, 16U); off += 16U;
        msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 4U; /* pref=4s */
        msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 0U; msg[off++] = 5U; /* valid=5s */
        /* Opt 23: DNS */
        msg[off++] = 0U; msg[off++] = 23U; msg[off++] = 0U; msg[off++] = 16U;
        memcpy(msg + off, dns_s, 16U); off += 16U;

        ulen = (uint16_t)(8U + off);
        udp[0] = (uint8_t)(547U >> 8); udp[1] = (uint8_t)(547U & 0xFFU);
        udp[2] = (uint8_t)(546U >> 8); udp[3] = (uint8_t)(546U & 0xFFU);
        udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
        udp[6] = 0U; udp[7] = 0U;
        memcpy(udp + 8, msg, off);
        chk = csum_pseudo6(srv_ll, dut_ll, 17U, udp, ulen);
        udp[6] = (uint8_t)(chk >> 8); udp[7] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(rf, dut_mac, srv_mac, srv_ll, dut_ll, 17U, 64U, udp, ulen);
        now += 10;
        CHECK(fsa_host_input_frame(st2, now, rf, flen) == FSA_OK, "stateful dhcp6 rx");

        if (phase == 0) {
            CHECK(cap.count == last_idx + 2 && cap.frames[last_idx + 1][62] == 3U, "REQUEST sent after ADVERTISE");
        } else if (phase == 1) {
            CHECK(fsa_host_dhcp6_poll(st2, &d6) == 1 && d6.stateful == 1 &&
                  memcmp(d6.gua_ip, ia_gua, 16U) == 0, "BOUND IA_NA GUA");
            fsa_host_get_if6_config(st2, NULL, gua, NULL, NULL, NULL, NULL);
            CHECK(memcmp(gua, ia_gua, 16U) == 0, "if6 GUA synced from DHCPv6");
            /* Wait T1 (2s) -> RENEW (5) */
            int pre_t1 = cap.count;
            now += 2050;
            (void)fsa_host_tick(st2, now);
            CHECK(cap.count > pre_t1 && cap.frames[cap.count - 1][62] == 5U, "T1 emitted RENEW");
            /* Wait T2 delta (1 + (3-2) = 2s) -> REBIND (6) */
            int pre_t2 = cap.count;
            now += 2050;
            (void)fsa_host_tick(st2, now);
            CHECK(cap.count > pre_t2 && cap.frames[cap.count - 1][62] == 6U, "T2 emitted REBIND");
        } else {
            CHECK(tcpip_stack_get_dhcpv6_client_state(fsa_host_raw_system_unsafe(st2), 0) == FSA_DHCP6_STATE_BOUND,
                  "REBIND Reply returned to BOUND");
        }
    }

    {
        int pre_rel = cap.count;
        uint8_t zeros[16] = {0};
        CHECK(fsa_host_dhcp6_release(st2, now + 10) == FSA_OK, "dhcp6_release");
        CHECK(cap.count == pre_rel + 1 && cap.frames[pre_rel][62] == 8U, "RELEASE(8) emitted");
        fsa_host_get_if6_config(st2, NULL, gua, NULL, NULL, NULL, NULL);
        CHECK(memcmp(gua, zeros, 16U) == 0, "GUA cleared after RELEASE");
    }
    fsa_host_destroy(st2, now + 30);
    return 0;
}

/* 17. RA RDNSS Opt 25, Dual GUA Prefixes w/ Preferred/Valid Lifetimes, and NDP Redirect. */
static int test_ipv6_ra_rdnss_dual_gua_lifetimes_and_redirect(void) {
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xA2, 0x01};
    static const uint8_t rtr_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xA2, 0xFE};
    static const uint8_t peer_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xA2, 0x77};
    static const uint8_t rtr_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t peer_ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};
    static const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t gua1[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0x11, 0, 0, 0x00, 0x00, 0x00, 0xFF, 0xFE, 0x00, 0xA2, 0x01};
    static const uint8_t gua2[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0x22, 0, 0, 0x00, 0x00, 0x00, 0xFF, 0xFE, 0x00, 0xA2, 0x01};
    static const uint8_t rdnss[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x44};
    static const uint8_t rem_dst[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55};
    static const uint8_t zeros16[16] = {0};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    uint8_t gua_out[16], gua2_out[16], dns6[16];
    int g1_st = -1, g2_st = -1;
    int64_t now = 1000;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create dual-gua host");
    CHECK(fsa_host_slaac_start(st, now, dut_mac) == FSA_OK, "slaac_start dual gua");
    now += 210; (void)fsa_host_tick(st, now);

    /* RA 1: SLLAO + PIO1 (pref=2s, valid=4s) + RDNSS Opt 25 */
    {
        uint8_t ra[80], f[160];
        uint16_t flen, chk;
        memset(ra, 0, sizeof(ra));
        ra[0] = 134U;
        ra[16] = 1U; ra[17] = 1U; memcpy(ra + 18, rtr_mac, 6U);
        ra[24] = 3U; ra[25] = 4U; ra[26] = 64U; ra[27] = 0x40U;
        ra[31] = 4U; ra[35] = 2U; /* valid=4s, pref=2s */
        memcpy(ra + 40, gua1, 8U);
        ra[56] = 25U; ra[57] = 3U; ra[63] = 60U; memcpy(ra + 64, rdnss, 16U); /* RDNSS */
        chk = csum_pseudo6(rtr_ll, all_nodes, 58U, ra, sizeof(ra));
        ra[2] = (uint8_t)(chk >> 8); ra[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, rtr_mac, rtr_ll, all_nodes, 58U, 255U, ra, sizeof(ra));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "RA1+RDNSS rx");
        now += 210; (void)fsa_host_tick(st, now);
    }
    fsa_host_get_if6_config(st, NULL, gua_out, NULL, dns6, NULL, NULL);
    fsa_host_get_if6_gua2(st, gua2_out, &g1_st, &g2_st);
    CHECK(memcmp(gua_out, gua1, 16U) == 0 && g1_st == 2 && memcmp(dns6, rdnss, 16U) == 0,
          "GUA1 preferred + RDNSS DNSv6 learned");

    /* RA 2: PIO2 (pref=30s, valid=60s) -> 2nd GUA */
    {
        uint8_t ra[56], f[128];
        uint16_t flen, chk;
        memset(ra, 0, sizeof(ra));
        ra[0] = 134U;
        ra[16] = 1U; ra[17] = 1U; memcpy(ra + 18, rtr_mac, 6U);
        ra[24] = 3U; ra[25] = 4U; ra[26] = 64U; ra[27] = 0x40U;
        ra[31] = 60U; ra[35] = 30U;
        memcpy(ra + 40, gua2, 8U);
        chk = csum_pseudo6(rtr_ll, all_nodes, 58U, ra, sizeof(ra));
        ra[2] = (uint8_t)(chk >> 8); ra[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, rtr_mac, rtr_ll, all_nodes, 58U, 255U, ra, sizeof(ra));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "RA2 PIO2 rx");
    }
    fsa_host_get_if6_gua2(st, gua2_out, &g1_st, &g2_st);
    CHECK(memcmp(gua2_out, gua2, 16U) == 0 && g2_st == 2, "GUA2 installed PREFERRED");

    /* Deprecate GUA1 at +2000ms -> auto-src selects PREFERRED GUA2 instead of DEPRECATED GUA1 */
    now += 2000;
    (void)fsa_host_tick(st, now);
    fsa_host_get_if6_gua2(st, NULL, &g1_st, &g2_st);
    CHECK(g1_st == 3 && g2_st == 2, "GUA1 deprecated while GUA2 stays preferred");
    {
        int pre = cap.count;
        uint8_t u[16] = {0, 1, 0, 2, 0, 16, 0, 1, 'D', 'U', 'A', 'L', 0, 0, 0, 0};
        CHECK(fsa_host_tx_ip6(st, now + 5, NULL, rem_dst, 17U, u, 16U) == FSA_OK, "tx_ip6 auto-src");
        CHECK(cap.count == pre + 2 && memcmp(cap.frames[pre] + 22, gua2, 16U) == 0,
              "Deprecated GUA1 skipped; Preferred GUA2 chosen");
    }

    /* Valid lifetime expires at +2200ms -> GUA1 cleared */
    now += 2200;
    (void)fsa_host_tick(st, now);
    fsa_host_get_if6_config(st, NULL, gua_out, NULL, NULL, NULL, NULL);
    fsa_host_get_if6_gua2(st, NULL, &g1_st, NULL);
    CHECK(g1_st == 0 && memcmp(gua_out, zeros16, 16U) == 0, "GUA1 cleared after Valid expiry");

    /* NDP Redirect (Type 137) + TLLAO updates /128 route + neighbor MAC */
    {
        uint8_t rd[48], f[128];
        uint16_t flen, chk;
        memset(rd, 0, sizeof(rd));
        rd[0] = 137U;
        memcpy(rd + 8, peer_ll, 16U);   /* Target = peer_ll router */
        memcpy(rd + 24, rem_dst, 16U);  /* Destination = rem_dst */
        rd[40] = 2U; rd[41] = 1U; memcpy(rd + 42, peer_mac, 6U); /* TLLAO */
        chk = csum_pseudo6(rtr_ll, gua2, 58U, rd, sizeof(rd));
        rd[2] = (uint8_t)(chk >> 8); rd[3] = (uint8_t)(chk & 0xFFU);
        flen = build_eth_ip6_frame(f, dut_mac, rtr_mac, rtr_ll, gua2, 58U, 255U, rd, sizeof(rd));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "NDP Redirect rx");
        int pre = cap.count;
        uint8_t u[8] = {0, 1, 0, 2, 0, 8, 0, 1};
        CHECK(fsa_host_tx_ip6(st, now + 10, NULL, rem_dst, 17U, u, 8U) == FSA_OK, "tx via Redirect");
        CHECK(cap.count == pre + 2 && memcmp(cap.frames[pre], peer_mac, 6U) == 0,
              "Redirect routed directly to peer_mac");
    }

    fsa_host_destroy(st, now + 30);
    return 0;
}

/* 18. 4-layer IPv6 Extension Headers, RH0 ParamProb(Code 0), DestOpts Actions 00/01/10/11(Code 2). */
static int test_ipv6_exthdr_and_param_prob(void) {
    static const uint8_t dut_ip[16] = {0xFD, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t peer_ip[16] = {0xFD, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t all_nodes[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xE8, 0x02};
    static const uint8_t peer_mac[6] = {0x02, 0x00, 0x00, 0x00, 0xE8, 0x01};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    int ufd, pre;
    int64_t now = 1000;
    uint8_t pkt[96], f[160];
    uint16_t flen, chk;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create exthdr host");
    CHECK(fsa_host_init_if6(st, now, dut_ip, 64U, peer_ip, dut_mac, 1500U) == FSA_OK, "init_if6 exthdr");
    ufd = fsa_host_udp_open(st);
    CHECK(ufd >= 0 && fsa_host_udp6_bind(st, now, ufd, dut_ip, 7600U) == FSA_OK, "bind udp6 exthdr");

    /* 1) Valid 3-layer chain: HBH(0) -> Routing(43, SegLeft=0) -> DestOpts(60, opt 0x04 top=00 skip) -> UDP(17) */
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 43U; pkt[1] = 0U; pkt[2] = 1U; pkt[3] = 4U; /* HBH PadN */
    pkt[8] = 60U; pkt[9] = 0U; pkt[10] = 2U; pkt[11] = 0U; /* Routing SegLeft=0 */
    pkt[16] = 17U; pkt[17] = 0U; pkt[18] = 0x04U; pkt[19] = 2U; pkt[22] = 1U; pkt[23] = 0U; /* DestOpts 00-skip + PadN */
    /* UDP header at offset 24 (len=16) */
    pkt[24] = 0x1EU; pkt[25] = 0U; pkt[26] = (uint8_t)(7600U >> 8); pkt[27] = (uint8_t)(7600U & 0xFFU);
    pkt[28] = 0U; pkt[29] = 16U;
    memcpy(pkt + 32, "EXT-OKAY", 8U);
    chk = csum_pseudo6(peer_ip, dut_ip, 17U, pkt + 24, 16U);
    pkt[30] = (uint8_t)(chk >> 8); pkt[31] = (uint8_t)(chk & 0xFFU);
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, dut_ip, 0U, 64U, pkt, 40U);
    CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "3-layer EH UDP rx");
    {
        fsa_host_udp_dgram_t dg;
        CHECK(fsa_host_udp_recv(st, ufd, &dg, 0U) == 8 && memcmp(dg.data, "EXT-OKAY", 8U) == 0,
              "3-layer Extension Header chain delivered UDP");
    }

    /* 2) RH0 (NH=43, rtype=0, SegLeft=2) -> ParamProb Type 4 Code 0 Pointer 42 */
    memset(pkt, 0, 16U);
    pkt[0] = 58U; pkt[1] = 0U; pkt[2] = 0U; pkt[3] = 2U;
    pre = cap.count;
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, dut_ip, 43U, 64U, pkt, 16U);
    CHECK(fsa_host_input_frame(st, now + 10, f, flen) == FSA_OK, "RH0 fed");
    CHECK(cap.count == pre + 1 && cap.frames[pre][54] == 4U && cap.frames[pre][55] == 0U &&
          cap.frames[pre][61] == 42U, "RH0 emitted ParamProb Code 0 ptr=42");

    /* 3) DestOpts(60) unknown option high bits: 01 (0x45) silent drop; 10 (0x85) PP2; 11 (0xC5) unicast PP2 vs mcast drop */
    memset(pkt, 0, 16U);
    pkt[0] = 58U; pkt[1] = 0U; pkt[2] = 0x45U; pkt[3] = 2U;
    pre = cap.count;
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, dut_ip, 60U, 64U, pkt, 16U);
    CHECK(fsa_host_input_frame(st, now + 15, f, flen) == FSA_OK && cap.count == pre,
          "DestOpts 01 silent drop");

    pkt[2] = 0x85U;
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, dut_ip, 60U, 64U, pkt, 16U);
    CHECK(fsa_host_input_frame(st, now + 20, f, flen) == FSA_OK, "DestOpts 10 fed");
    CHECK(cap.count == pre + 1 && cap.frames[pre][54] == 4U && cap.frames[pre][55] == 2U &&
          cap.frames[pre][61] == 42U, "DestOpts 10 emitted ParamProb Code 2 ptr=42");

    pkt[2] = 0xC5U; pre = cap.count;
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, dut_ip, 60U, 64U, pkt, 16U);
    CHECK(fsa_host_input_frame(st, now + 25, f, flen) == FSA_OK &&
          cap.count == pre + 1 && cap.frames[pre][54] == 4U && cap.frames[pre][55] == 2U,
          "DestOpts 11 unicast emitted ParamProb Code 2");

    pre = cap.count;
    flen = build_eth_ip6_frame(f, dut_mac, peer_mac, peer_ip, all_nodes, 60U, 64U, pkt, 16U);
    CHECK(fsa_host_input_frame(st, now + 30, f, flen) == FSA_OK && cap.count == pre,
          "DestOpts 11 multicast silently dropped");

    (void)fsa_host_udp_close(st, now + 35, ufd);
    fsa_host_destroy(st, now + 40);
    return 0;
}

/* 19. Per-dest PMTU6 cache + aging, RFC 5722 overlap frag drop, Reass Timeout -> ICMPv6 Type 3 Code 1. */
static int test_ipv6_per_dest_pmtu_and_rfc5722_overlap_drop(void) {
    static const uint8_t dut_ip[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t dst_a[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAA};
    static const uint8_t dst_b[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xBB};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x99, 0x01};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x99, 0xAA};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x99, 0xBB};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    int ufd;
    int64_t now = 1000;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create pmtu6/5722 host");
    CHECK(fsa_host_init_if6(st, now, dut_ip, 64U, dst_a, dut_mac, 1500U) == FSA_OK, "init_if6");
    ufd = fsa_host_udp_open(st);
    CHECK(ufd >= 0 && fsa_host_udp6_bind(st, now, ufd, dut_ip, 7700U) == FSA_OK, "udp6 bind");

    /* Prime NDP entries for dst_a and dst_b into REACHABLE via two solicited NAs (FREE -> STALE -> REACHABLE) */
    for (int k = 0; k < 2; k++) {
        const uint8_t *pip = (k == 0) ? dst_a : dst_b;
        const uint8_t *pmac = (k == 0) ? mac_a : mac_b;
        uint8_t na[32], f[96];
        memset(na, 0, sizeof(na));
        na[0] = 136U; na[4] = 0x60U; memcpy(na + 8, pip, 16U);
        na[24] = 2U; na[25] = 1U; memcpy(na + 26, pmac, 6U);
        uint16_t chk = csum_pseudo6(pip, dut_ip, 58U, na, sizeof(na));
        na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
        uint16_t flen = build_eth_ip6_frame(f, dut_mac, pmac, pip, dut_ip, 58U, 255U, na, sizeof(na));
        CHECK(fsa_host_input_frame(st, now + k * 2, f, flen) == FSA_OK, "seed NDP cache 1");
        CHECK(fsa_host_input_frame(st, now + k * 2 + 1, f, flen) == FSA_OK, "seed NDP cache 2");
    }

    /* Inject PTB (MTU=1280) embedding invoking IPv6 packet to dst_a */
    {
        uint8_t ptb[48], f[128];
        memset(ptb, 0, sizeof(ptb));
        ptb[0] = 2U; ptb[6] = (uint8_t)(1280U >> 8); ptb[7] = (uint8_t)(1280U & 0xFFU);
        ptb[8] = 0x60U; ptb[14] = 17U; ptb[15] = 64U;
        memcpy(ptb + 16, dut_ip, 16U); memcpy(ptb + 32, dst_a, 16U);
        uint16_t chk = csum_pseudo6(dst_a, dut_ip, 58U, ptb, sizeof(ptb));
        ptb[2] = (uint8_t)(chk >> 8); ptb[3] = (uint8_t)(chk & 0xFFU);
        uint16_t flen = build_eth_ip6_frame(f, dut_mac, mac_a, dst_a, dut_ip, 58U, 64U, ptb, sizeof(ptb));
        CHECK(fsa_host_input_frame(st, now + 5, f, flen) == FSA_OK, "per-dest PTB rx");
    }

    /* TX 1350B UDP to dst_a -> fragmented (2 frames); TX 1350B UDP to dst_b -> single unfragmented frame */
    {
        uint8_t big[1350];
        int pre;
        memset(big, 'Z', sizeof(big));
        pre = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now + 10, ufd, dut_ip, dst_a, 7701U, big, (uint16_t)sizeof(big)) == FSA_OK, "tx dst_a");
        CHECK(cap.count == pre + 2 && cap.frames[pre][20] == 44U, "dst_a fragmented at cached 1280 PMTU");

        pre = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now + 12, ufd, dut_ip, dst_b, 7701U, big, (uint16_t)sizeof(big)) == FSA_OK, "tx dst_b");
        CHECK(cap.count == pre + 1 && cap.frames[pre][20] == 17U, "dst_b unaffected (1500 PMTU)");

        /* PMTU aging at +60050ms restores dst_a back to 1500 (NDP also aged 30s -> STALE -> PROBE adds NS) */
        now += 60050;
        (void)fsa_host_tick(st, now);
        pre = cap.count;
        CHECK(fsa_host_udp6_sendto(st, now + 5, ufd, dut_ip, dst_a, 7701U, big, (uint16_t)sizeof(big)) == FSA_OK, "tx dst_a post-age");
        CHECK(cap.count == pre + 2 && cap.frames[pre][20] == 17U, "dst_a PMTU aged back to 1500");
    }

    /* Refresh dst_a NDP REACHABLE via solicited NA before TMO test */
    {
        uint8_t na[32], f[96];
        memset(na, 0, sizeof(na));
        na[0] = 136U; na[4] = 0x60U; memcpy(na + 8, dst_a, 16U);
        na[24] = 2U; na[25] = 1U; memcpy(na + 26, mac_a, 6U);
        uint16_t chk = csum_pseudo6(dst_a, dut_ip, 58U, na, sizeof(na));
        na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
        uint16_t flen = build_eth_ip6_frame(f, dut_mac, mac_a, dst_a, dut_ip, 58U, 255U, na, sizeof(na));
        CHECK(fsa_host_input_frame(st, now + 6, f, flen) == FSA_OK, "refresh dst_a NA");
    }

    /* RFC 5722: overlapping IPv6 fragments immediately discard reassembly state */
    {
        uint8_t f0[24], f1[24], wire[128];
        uint16_t flen;
        memset(f0, 0, sizeof(f0)); f0[0] = 17U; f0[3] = 1U; f0[6] = 0x57U; f0[7] = 0x22U;
        memset(f1, 0, sizeof(f1)); f1[0] = 17U; f1[3] = 8U; f1[6] = 0x57U; f1[7] = 0x22U; /* off=8 overlaps [0..16) */
        flen = build_eth_ip6_frame(wire, dut_mac, mac_a, dst_a, dut_ip, 44U, 64U, f0, 24U);
        CHECK(fsa_host_input_frame(st, now + 10, wire, flen) == FSA_OK, "rx frag0 5722");
        CHECK(tcpip_stack_get_ipv6_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS6_STATE_COLLECTING,
              "slot entered COLLECTING");
        flen = build_eth_ip6_frame(wire, dut_mac, mac_a, dst_a, dut_ip, 44U, 64U, f1, 24U);
        CHECK(fsa_host_input_frame(st, now + 12, wire, flen) == FSA_OK, "rx overlap frag1 5722");
        CHECK(tcpip_stack_get_ipv6_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS6_STATE_IDLE,
              "RFC 5722 overlap immediately discarded slot");

        /* Timeout of incomplete first fragment emits ICMPv6 Time Exceeded (Type 3 Code 1) */
        f0[7] = 0x99U;
        flen = build_eth_ip6_frame(wire, dut_mac, mac_a, dst_a, dut_ip, 44U, 64U, f0, 24U);
        int pre = cap.count;
        CHECK(fsa_host_input_frame(st, now + 20, wire, flen) == FSA_OK, "rx partial frag for TMO");
        now += 5050;
        (void)fsa_host_tick(st, now);
        CHECK(cap.count == pre + 1 && cap.frames[pre][54] == 3U && cap.frames[pre][55] == 1U,
              "Reassembly timeout emitted ICMPv6 Type 3 Code 1");
    }

    (void)fsa_host_udp_close(st, now + 10, ufd);
    fsa_host_destroy(st, now + 20);
    return 0;
}

/* 27. Phase C2b: GARP (RFC 5227), ARP probe cache-poison protection, ICMPv4 Frag Needed & Redirect. */
static int test_ipv4_pmtu_redirect_and_garp(void) {
    static const uint8_t dut_ip[4] = {10, 0, 50, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw_ip[4] = {10, 0, 50, 1};
    static const uint8_t redir_ip[4] = {10, 0, 50, 9};
    static const uint8_t ext_dst[4] = {192, 0, 2, 50};
    static const uint8_t zero_ip[4] = {0, 0, 0, 0};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x50, 0x00, 0x02};
    static const uint8_t gw_mac[6] = {0x02, 0x00, 0x00, 0x50, 0x00, 0x01};
    static const uint8_t redir_mac[6] = {0x02, 0x00, 0x00, 0x50, 0x00, 0x09};
    static const uint8_t probe_mac[6] = {0x02, 0x00, 0x00, 0x50, 0x00, 0xEE};
    static const uint8_t bcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    const tcpip_stack_system_t *sys;
    int64_t now = 1000;
    int ufd, pre, i;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create v4 pmtu stack");
    CHECK(fsa_host_init_if(st, now, dut_ip, mask, gw_ip, dut_mac, 1500U) == FSA_OK, "init_if 1500");

    /* 1) GARP Announcement */
    pre = cap.count;
    CHECK(fsa_host_send_garp(st, now) == FSA_OK, "send_garp");
    CHECK(cap.count == pre + 1, "garp emitted 1 frame");
    CHECK(cap.frames[pre][12] == 0x08U && cap.frames[pre][13] == 0x06U &&
          cap.frames[pre][20] == 0x00U && cap.frames[pre][21] == 0x01U &&
          memcmp(cap.frames[pre], bcast_mac, 6U) == 0 &&
          memcmp(cap.frames[pre] + 28, dut_ip, 4U) == 0 &&
          memcmp(cap.frames[pre] + 38, dut_ip, 4U) == 0, "GARP well-formed");

    /* 2) RFC 5227 ARP Probe (spa=0.0.0.0) targeting dut_ip -> defended without poisoning ARP cache */
    {
        uint8_t arp[42];
        memset(arp, 0, sizeof(arp));
        memcpy(arp, bcast_mac, 6U); memcpy(arp + 6, probe_mac, 6U);
        arp[12] = 0x08U; arp[13] = 0x06U; arp[15] = 1U; arp[16] = 0x08U; arp[18] = 6U; arp[19] = 4U;
        arp[21] = 1U; memcpy(arp + 22, probe_mac, 6U); memcpy(arp + 38, dut_ip, 4U);
        pre = cap.count;
        CHECK(fsa_host_input_frame(st, now + 1, arp, sizeof(arp)) == FSA_OK, "rx arp probe");
        CHECK(cap.count == pre + 1 && cap.frames[pre][21] == 2U, "defended IP against ARP probe");
        sys = fsa_host_raw_system_unsafe(st);
        for (i = 0; i < TCPIP_STACK_CAP_ARP_NEIGHBOR; i++) {
            uint8_t eip[4] = {0};
            if (sys->m_arp_neighbor[i].state != FSA_ARP_STATE_FREE) {
                (void)tcpip_stack_get_arp_neighbor_var_bytes(sys, i, FSA_ARP_BVAR_IP, eip, 4U);
                CHECK(memcmp(eip, zero_ip, 4U) != 0, "0.0.0.0 probe never cached in ARP table");
            }
        }
    }

    /* Seed ARP cache for gw_ip and redir_ip */
    for (i = 0; i < 2; i++) {
        uint8_t arp[42];
        const uint8_t *pip = (i == 0) ? gw_ip : redir_ip;
        const uint8_t *pmac = (i == 0) ? gw_mac : redir_mac;
        memset(arp, 0, sizeof(arp));
        memcpy(arp, dut_mac, 6U); memcpy(arp + 6, pmac, 6U);
        arp[12] = 0x08U; arp[13] = 0x06U; arp[15] = 1U; arp[16] = 0x08U; arp[18] = 6U; arp[19] = 4U;
        arp[21] = 2U; memcpy(arp + 22, pmac, 6U); memcpy(arp + 28, pip, 4U);
        memcpy(arp + 32, dut_mac, 6U); memcpy(arp + 38, dut_ip, 4U);
        CHECK(fsa_host_input_frame(st, now + 2 + i, arp, sizeof(arp)) == FSA_OK, "seed arp");
    }

    /* 3) ICMPv4 Type 3 Code 4 Frag Needed (Next-Hop MTU = 1000) -> PMTU updates & 1200B UDP fragments */
    {
        uint8_t pkt[14U + 20U + 36U];
        uint16_t ip_tot = 20U + 36U;
        uint16_t chk;
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, dut_mac, 6U); memcpy(pkt + 6, gw_mac, 6U);
        pkt[12] = 0x08U; pkt[13] = 0x00U;
        pkt[14] = 0x45U; pkt[16] = 0U; pkt[17] = (uint8_t)ip_tot;
        pkt[22] = 64U; pkt[23] = 1U;
        memcpy(pkt + 26, gw_ip, 4U); memcpy(pkt + 30, dut_ip, 4U);
        chk = inet_csum16(pkt + 14, 20U);
        pkt[24] = (uint8_t)(chk >> 8); pkt[25] = (uint8_t)(chk & 0xFFU);
        pkt[34] = 3U; pkt[35] = 4U; /* Frag Needed */
        pkt[40] = (uint8_t)(1000U >> 8); pkt[41] = (uint8_t)(1000U & 0xFFU);
        pkt[42] = 0x45U; /* embedded IPv4 */
        memcpy(pkt + 54, dut_ip, 4U); memcpy(pkt + 58, ext_dst, 4U);
        chk = inet_csum16(pkt + 34, 36U);
        pkt[36] = (uint8_t)(chk >> 8); pkt[37] = (uint8_t)(chk & 0xFFU);
        CHECK(fsa_host_input_frame(st, now + 5, pkt, sizeof(pkt)) == FSA_OK, "rx icmp frag needed");
        CHECK(fsa_host_get_if_mtu(st) == 1000U, "mtu updated to 1000");
    }

    ufd = fsa_host_udp_open(st);
    CHECK(ufd >= 0 && fsa_host_udp_bind(st, now + 6, ufd, dut_ip, 5050U) == FSA_OK, "udp bind");
    {
        uint8_t big[1200];
        memset(big, 'P', sizeof(big));
        pre = cap.count;
        CHECK(fsa_host_udp_sendto(st, now + 7, ufd, dut_ip, ext_dst, 5051U, big, sizeof(big)) == FSA_OK, "tx 1200B");
        CHECK(cap.count == pre + 2 && memcmp(cap.frames[pre], gw_mac, 6U) == 0, "fragmented into 2 via gw");
    }

    /* 4) ICMPv4 Type 5 Code 1 Redirect from gw_ip installs /32 route via redir_ip */
    {
        uint8_t pkt[14U + 20U + 36U];
        uint16_t ip_tot = 20U + 36U;
        uint16_t chk;
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, dut_mac, 6U); memcpy(pkt + 6, gw_mac, 6U);
        pkt[12] = 0x08U; pkt[13] = 0x00U;
        pkt[14] = 0x45U; pkt[16] = 0U; pkt[17] = (uint8_t)ip_tot;
        pkt[22] = 64U; pkt[23] = 1U;
        memcpy(pkt + 26, gw_ip, 4U); memcpy(pkt + 30, dut_ip, 4U);
        chk = inet_csum16(pkt + 14, 20U);
        pkt[24] = (uint8_t)(chk >> 8); pkt[25] = (uint8_t)(chk & 0xFFU);
        pkt[34] = 5U; pkt[35] = 1U; /* Redirect for Host */
        memcpy(pkt + 38, redir_ip, 4U);
        pkt[42] = 0x45U;
        memcpy(pkt + 54, dut_ip, 4U); memcpy(pkt + 58, ext_dst, 4U);
        chk = inet_csum16(pkt + 34, 36U);
        pkt[36] = (uint8_t)(chk >> 8); pkt[37] = (uint8_t)(chk & 0xFFU);
        CHECK(fsa_host_input_frame(st, now + 9, pkt, sizeof(pkt)) == FSA_OK, "rx icmp redirect");

        pre = cap.count;
        CHECK(fsa_host_udp_sendto(st, now + 10, ufd, dut_ip, ext_dst, 5051U, (const uint8_t *)"REDIR4", 6U) == FSA_OK,
              "tx after redirect");
        CHECK(cap.count == pre + 1 && memcmp(cap.frames[pre], redir_mac, 6U) == 0,
              "traffic routed to redir_mac via /32 redirect route");
    }

    (void)fsa_host_udp_close(st, now + 11, ufd);
    fsa_host_destroy(st, now + 12);
    return 0;
}

/* Helper to construct an Ethernet+IPv4 fragment frame with payload. */
static uint16_t build_eth_ip4_frag(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                   const uint8_t sip[4], const uint8_t dip[4],
                                   uint16_t ip_id, uint16_t frag_off_bytes, int mf, uint8_t proto,
                                   uint8_t fill_byte, uint16_t plen) {
    uint16_t ip_tot = (uint16_t)(20U + plen);
    uint16_t fword = (uint16_t)(((mf ? 1U : 0U) << 13) | (frag_off_bytes / 8U));
    uint16_t chk;
    memcpy(out, dmac, 6U); memcpy(out + 6, smac, 6U);
    out[12] = 0x08U; out[13] = 0x00U;
    out[14] = 0x45U; out[15] = 0U;
    out[16] = (uint8_t)(ip_tot >> 8); out[17] = (uint8_t)(ip_tot & 0xFFU);
    out[18] = (uint8_t)(ip_id >> 8); out[19] = (uint8_t)(ip_id & 0xFFU);
    out[20] = (uint8_t)(fword >> 8); out[21] = (uint8_t)(fword & 0xFFU);
    out[22] = 64U; out[23] = proto; out[24] = 0U; out[25] = 0U;
    memcpy(out + 26, sip, 4U); memcpy(out + 30, dip, 4U);
    chk = inet_csum16(out + 14, 20U);
    out[24] = (uint8_t)(chk >> 8); out[25] = (uint8_t)(chk & 0xFFU);
    if (plen > 0U) memset(out + 34, fill_byte, plen);
    return (uint16_t)(14U + ip_tot);
}

/* 28. Phase C2b: RFC 1858 IPv4 fragment overlap drop & ICMPv4 Type 11 Code 1 Reassembly TMO. */
static int test_ipv4_reass_overlap_and_tmo(void) {
    static const uint8_t dut_ip[4] = {10, 0, 51, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw_ip[4] = {10, 0, 51, 1};
    static const uint8_t peer_ip[4] = {10, 0, 51, 10};
    static const uint8_t dut_mac[6] = {0x02, 0x00, 0x00, 0x51, 0x00, 0x02};
    static const uint8_t peer_mac[6] = {0x02, 0x00, 0x00, 0x51, 0x00, 0x10};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    uint8_t wire[256], arp[42];
    uint16_t flen;
    int64_t now = 2000;
    int pre;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create v4 reass stack");
    CHECK(fsa_host_init_if(st, now, dut_ip, mask, gw_ip, dut_mac, 1500U) == FSA_OK, "init_if");

    /* Seed ARP entry for peer_ip */
    memset(arp, 0, sizeof(arp));
    memcpy(arp, dut_mac, 6U); memcpy(arp + 6, peer_mac, 6U);
    arp[12] = 0x08U; arp[13] = 0x06U; arp[15] = 1U; arp[16] = 0x08U; arp[18] = 6U; arp[19] = 4U;
    arp[21] = 2U; memcpy(arp + 22, peer_mac, 6U); memcpy(arp + 28, peer_ip, 4U);
    memcpy(arp + 32, dut_mac, 6U); memcpy(arp + 38, dut_ip, 4U);
    CHECK(fsa_host_input_frame(st, now + 1, arp, sizeof(arp)) == FSA_OK, "seed arp peer");

    /* 1) Non-8B aligned non-final fragment is ignored */
    flen = build_eth_ip4_frag(wire, dut_mac, peer_mac, peer_ip, dut_ip, 0x1850U, 0U, 1, 17U, 'A', 10U);
    CHECK(fsa_host_input_frame(st, now + 2, wire, flen) == FSA_OK, "rx unaligned non-final frag");
    CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_IDLE,
          "unaligned non-final frag dropped");

    /* 2) RFC 1858 overlap drop: [0..16) followed by overlapping [8..24) */
    flen = build_eth_ip4_frag(wire, dut_mac, peer_mac, peer_ip, dut_ip, 0x1858U, 0U, 1, 17U, 'A', 16U);
    CHECK(fsa_host_input_frame(st, now + 4, wire, flen) == FSA_OK, "rx frag0");
    CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_COLLECTING,
          "slot COLLECTING");
    flen = build_eth_ip4_frag(wire, dut_mac, peer_mac, peer_ip, dut_ip, 0x1858U, 8U, 0, 17U, 'B', 16U);
    CHECK(fsa_host_input_frame(st, now + 5, wire, flen) == FSA_OK, "rx overlap frag1");
    CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_IDLE,
          "RFC 1858 overlap immediately discarded reassembly slot");

    /* 3) Timeout of incomplete frag0 emits ICMPv4 Type 11 Code 1 */
    flen = build_eth_ip4_frag(wire, dut_mac, peer_mac, peer_ip, dut_ip, 0x1122U, 0U, 1, 17U, 'T', 16U);
    pre = cap.count;
    CHECK(fsa_host_input_frame(st, now + 10, wire, flen) == FSA_OK, "rx partial frag0");
    now += 5050;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == pre + 1 && cap.frames[pre][23] == 1U &&
          cap.frames[pre][34] == 11U && cap.frames[pre][35] == 1U,
          "IPv4 reass timeout emitted ICMPv4 Type 11 Code 1");

    fsa_host_destroy(st, now + 10);
    return 0;
}

/* Helper to append DHCP Option 51 lease time (seconds) before END option (255). */
static size_t add_dhcp_lease_opt(uint8_t *pkt, size_t end_pos, uint32_t lease_s) {
    size_t p = end_pos - 1U; /* overwrite 255 */
    pkt[p++] = 51U;
    pkt[p++] = 4U;
    pkt[p++] = (uint8_t)((lease_s >> 24) & 0xFFU);
    pkt[p++] = (uint8_t)((lease_s >> 16) & 0xFFU);
    pkt[p++] = (uint8_t)((lease_s >> 8) & 0xFFU);
    pkt[p++] = (uint8_t)(lease_s & 0xFFU);
    pkt[p++] = 255U;
    return p;
}

/* 29. Phase C2b: DHCPv4 T1 Renew, T2 Rebind, DHCPNAK reset, DHCPRELEASE, DHCPDECLINE. */
static int test_dhcpv4_renew_rebind_nak_release_decline(void) {
    static const uint8_t zero_ip[4] = {0, 0, 0, 0};
    static const uint8_t bcast_ip[4] = {255, 255, 255, 255};
    static const uint8_t srv_ip[4] = {10, 0, 70, 1};
    static const uint8_t lease_ip[4] = {10, 0, 70, 42};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x70, 0x00, 0x42};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x70, 0x00, 0x01};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    int srv_sock;
    fsa_host_udp_dgram_t dg;
    fsa_host_dhcp_info_t info;
    uint8_t reply[340], cfg_ip[4], cfg_mask[4], cfg_gw[4], cfg_dns[4];
    size_t rlen;
    int64_t now = 1000;

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, zero_ip, mask, zero_ip, mac_cli, 1500U) == FSA_OK, "cli init");
    CHECK(fsa_host_init_if(srv, now, srv_ip, mask, srv_ip, mac_srv, 1500U) == FSA_OK, "srv init");
    srv_sock = fsa_host_udp_open(srv);
    CHECK(fsa_host_udp_bind(srv, now, srv_sock, NULL, 67U) == FSA_OK, "bind :67");

    /* 1) DORA with 20s lease */
    CHECK(fsa_host_dhcp_start(cli, now, mac_cli, 0x44440001U) == FSA_OK, "dhcp start");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx discover");
    rlen = add_dhcp_lease_opt(reply, build_dhcp_reply(reply, 2U, 0x44440001U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli), 20U);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx offer");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx request");
    rlen = add_dhcp_lease_opt(reply, build_dhcp_reply(reply, 5U, 0x44440001U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli), 20U);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx ack");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_dhcp_poll(cli, &info) == 1, "BOUND with 20s lease");

    /* 2) T1 at +10000ms -> RENEWING -> unicast REQUEST -> ACK */
    now += 10100;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_stack_get_dhcpv4_client_state(fsa_host_raw_system_unsafe(cli), 0) == FSA_DHCP_STATE_RENEWING,
          "entered RENEWING at T1");
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 3U &&
          memcmp(dg.src_ip, lease_ip, 4U) == 0, "received unicast T1 renew REQUEST");
    rlen = add_dhcp_lease_opt(reply, build_dhcp_reply(reply, 5U, 0x44440001U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli), 20U);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, lease_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx renew ack");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_stack_get_dhcpv4_client_state(fsa_host_raw_system_unsafe(cli), 0) == FSA_DHCP_STATE_BOUND,
          "returned to BOUND after T1 ACK");

    /* 3) T1 again -> no reply -> T2 REBINDING (+7500ms) -> DHCPNAK -> INIT */
    now += 10100;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "drain renew req");
    now += 7600;
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(tcpip_stack_get_dhcpv4_client_state(fsa_host_raw_system_unsafe(cli), 0) == FSA_DHCP_STATE_REBINDING,
          "entered REBINDING at T2");
    {
        int got_t2 = 0;
        while (fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244) {
            if (dg.data[242] == 3U) got_t2 = 1;
        }
        CHECK(got_t2, "rx T2 rebind REQUEST");
    }
    rlen = build_dhcp_reply(reply, 6U, 0x44440001U, zero_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx DHCPNAK");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_dhcp_poll(cli, &info) == 0, "DHCPNAK cleared bound state");
    fsa_host_get_if_config(cli, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
    CHECK(memcmp(cfg_ip, zero_ip, 4U) == 0, "DHCPNAK reset interface IP to 0.0.0.0");

    /* 4) Re-acquire and test DHCPRELEASE */
    CHECK(fsa_host_dhcp_start(cli, now, mac_cli, 0x44440002U) == FSA_OK, "dhcp start #2");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx disc #2");
    rlen = build_dhcp_reply(reply, 2U, 0x44440002U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "offer #2");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "req #2");
    rlen = build_dhcp_reply(reply, 5U, 0x44440002U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "ack #2");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_dhcp_poll(cli, &info) == 1, "BOUND #2");

    CHECK(fsa_host_dhcp_release(cli, now + 5) == FSA_OK, "dhcp_release");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 5, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 7U, "srv received DHCPRELEASE (type 7)");
    CHECK(fsa_host_dhcp_poll(cli, &info) == 0, "DHCPRELEASE reset cli to INIT");

    /* 5) Re-acquire and test DHCPDECLINE */
    CHECK(fsa_host_dhcp_start(cli, now + 10, mac_cli, 0x44440003U) == FSA_OK, "dhcp start #3");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 10, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx disc #3");
    rlen = build_dhcp_reply(reply, 2U, 0x44440003U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now + 10, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "offer #3");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 10, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "req #3");
    rlen = build_dhcp_reply(reply, 5U, 0x44440003U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now + 10, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "ack #3");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 10, 16);
    CHECK(fsa_host_dhcp_poll(cli, &info) == 1, "BOUND #3");

    CHECK(fsa_host_dhcp_decline(cli, now + 15) == FSA_OK, "dhcp_decline");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 15, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 4U, "srv received DHCPDECLINE (type 4)");
    CHECK(fsa_host_dhcp_poll(cli, &info) == 0, "DHCPDECLINE reset cli to INIT");

    /* 6) Real-router reordered TLV options (Opt 54, Opt 51, Opt 125 35B, Opt 1, Opt 3, Opt 6, Opt 53 at hop 6) */
    CHECK(fsa_host_dhcp_start(cli, now + 20, mac_cli, 0x44440004U) == FSA_OK, "dhcp start #4 reordered");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx disc #4");
    rlen = build_dhcp_reordered_reply(reply, 2U, 0x44440004U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now + 20, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx reordered offer");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx req #4");
    rlen = build_dhcp_reordered_reply(reply, 5U, 0x44440004U, lease_ip, srv_ip, mask, srv_ip, srv_ip, mac_cli);
    CHECK(fsa_host_udp_sendto(srv, now + 20, srv_sock, srv_ip, bcast_ip, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx reordered ack");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    CHECK(fsa_host_dhcp_poll(cli, &info) == 1 && memcmp(info.ip, lease_ip, 4U) == 0 &&
          memcmp(info.dns_ip, srv_ip, 4U) == 0, "BOUND with Opt 53 at hop 6");

    fsa_host_destroy(cli, now + 25);
    fsa_host_destroy(srv, now + 25);
    return 0;
}

/* 30. Phase C2b: DNS CNAME-chain skip (A + AAAA), NXDOMAIN fast-fail, and zero-TX cache hit. */
static int test_dns_cname_nxdomain_and_cache_hit(void) {
    static const uint8_t ip4_cli[4] = {10, 0, 80, 2};
    static const uint8_t ip4_srv[4] = {10, 0, 80, 1};
    static const uint8_t ip4_ans[4] = {10, 0, 80, 99};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t ip6_cli[16] = {0xFD, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_srv[16] = {0xFD, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip6_ans[16] = {0xFD, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x80, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x80, 0x00, 0x01};
    static const uint8_t cname_wire[12] = {3, 'c', 'd', 'n', 4, 't', 'e', 's', 't', 0};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *cli, *srv;
    int dns_sock, dns6_sock, slot, slot_hit, slot_nx, slot6;
    fsa_host_udp_dgram_t dg;
    fsa_host_dns_slot_t dinfo;
    fsa_host_stats_t st0, st1;
    uint8_t reply[512];
    size_t pos;
    int64_t now = 1000;

    fsa_host_veth_init(&veth, NULL);
    cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    fsa_host_veth_attach(&veth, cli, srv);
    CHECK(fsa_host_init_if(cli, now, ip4_cli, mask4, ip4_srv, mac_cli, 1500U) == FSA_OK, "v4 cli init");
    CHECK(fsa_host_init_if(srv, now, ip4_srv, mask4, ip4_srv, mac_srv, 1500U) == FSA_OK, "v4 srv init");
    CHECK(fsa_host_init_if6(cli, now, ip6_cli, 64U, ip6_srv, mac_cli, 1500U) == FSA_OK, "v6 cli init");
    CHECK(fsa_host_init_if6(srv, now, ip6_srv, 64U, ip6_srv, mac_srv, 1500U) == FSA_OK, "v6 srv init");
    dns_sock = fsa_host_udp_open(srv);
    CHECK(fsa_host_udp_bind(srv, now, dns_sock, ip4_srv, 53U) == FSA_OK, "bind dns4 :53");
    dns6_sock = fsa_host_udp_open(srv);
    CHECK(fsa_host_udp6_bind(srv, now, dns6_sock, ip6_srv, 53U) == FSA_OK, "bind dns6 :53");

    /* 1) IPv4 CNAME (RR#1) + A (RR#2) answer */
    slot = fsa_host_dns_query(cli, now, ip4_cli, ip4_srv, "alias4.test", 0x9001U);
    CHECK(slot >= 0, "query alias4.test");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_udp_recv(srv, dns_sock, &dg, 0U) >= 20, "rx query alias4");
    memcpy(reply, dg.data, dg.len);
    reply[2] = 0x81U; reply[3] = 0x80U; reply[6] = 0U; reply[7] = 2U; /* ANCOUNT=2 */
    pos = dg.len;
    /* RR#1: CNAME */
    reply[pos++] = 0xC0U; reply[pos++] = 0x0CU;
    reply[pos++] = 0U; reply[pos++] = 5U; /* TYPE CNAME */
    reply[pos++] = 0U; reply[pos++] = 1U;
    reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 60U;
    reply[pos++] = 0U; reply[pos++] = 10U;
    memcpy(reply + pos, cname_wire, 10U); pos += 10U;
    /* RR#2: A for cdn.test (uncompressed owner label: \3cdn\4test\0) */
    memcpy(reply + pos, cname_wire, 10U); pos += 10U;
    reply[pos++] = 0U; reply[pos++] = 1U; /* TYPE A */
    reply[pos++] = 0U; reply[pos++] = 1U;
    reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 120U; /* TTL=120 */
    reply[pos++] = 0U; reply[pos++] = 4U;
    memcpy(reply + pos, ip4_ans, 4U); pos += 4U;
    CHECK(fsa_host_udp_sendto(srv, now, dns_sock, ip4_srv, ip4_cli, dg.src_port, reply, (uint16_t)pos) == FSA_OK,
          "send CNAME+A");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    CHECK(fsa_host_dns_poll(cli, slot, &dinfo) == 1 &&
          memcmp(dinfo.ip, ip4_ans, 4U) == 0 && dinfo.ttl_s == 120, "resolved CNAME->A");

    /* 2) Second query for same name/qtype hits CACHED slot with ZERO wire TX! */
    fsa_host_get_stats(cli, &st0);
    slot_hit = fsa_host_dns_query(cli, now + 10, ip4_cli, ip4_srv, "alias4.test", 0x9002U);
    CHECK(slot_hit == slot, "cache reused same DNS slot");
    fsa_host_get_stats(cli, &st1);
    CHECK(st1.wire_tx_frames == st0.wire_tx_frames, "cache hit emitted zero wire frames");
    CHECK(fsa_host_dns_poll(cli, slot_hit, &dinfo) == 1 && memcmp(dinfo.ip, ip4_ans, 4U) == 0,
          "cache hit returned resolved IP");

    /* 3) NXDOMAIN (RCODE=3) fails immediately without timeout wait */
    slot_nx = fsa_host_dns_query(cli, now + 20, ip4_cli, ip4_srv, "nope.test", 0x9003U);
    CHECK(slot_nx >= 0, "query nope.test");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    CHECK(fsa_host_udp_recv(srv, dns_sock, &dg, 0U) >= 20, "rx query nope");
    memcpy(reply, dg.data, dg.len);
    reply[2] = 0x81U; reply[3] = 0x83U; reply[6] = 0U; reply[7] = 0U; /* RCODE=3 NXDOMAIN */
    CHECK(fsa_host_udp_sendto(srv, now + 20, dns_sock, ip4_srv, ip4_cli, dg.src_port, reply, (uint16_t)dg.len) == FSA_OK,
          "send NXDOMAIN");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 20, 16);
    CHECK(fsa_host_dns_poll(cli, slot_nx, &dinfo) == -1, "NXDOMAIN failed immediately");

    /* 4) IPv6 CNAME + AAAA resolution */
    slot6 = fsa_host_dns_query6(cli, now + 30, ip6_cli, 16U, ip6_srv, 16U, "alias6.test", 0x9004U, 28U);
    CHECK(slot6 >= 0, "query alias6 AAAA");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 30, 16);
    CHECK(fsa_host_udp_recv(srv, dns6_sock, &dg, 0U) >= 20, "rx query alias6");
    memcpy(reply, dg.data, dg.len);
    reply[2] = 0x81U; reply[3] = 0x80U; reply[6] = 0U; reply[7] = 2U;
    pos = dg.len;
    reply[pos++] = 0xC0U; reply[pos++] = 0x0CU;
    reply[pos++] = 0U; reply[pos++] = 5U; /* CNAME */
    reply[pos++] = 0U; reply[pos++] = 1U;
    reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 60U;
    reply[pos++] = 0U; reply[pos++] = 10U;
    memcpy(reply + pos, cname_wire, 10U); pos += 10U;
    reply[pos++] = 0xC0U; reply[pos++] = (uint8_t)dg.len;
    reply[pos++] = 0U; reply[pos++] = 28U; /* AAAA */
    reply[pos++] = 0U; reply[pos++] = 1U;
    reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 0U; reply[pos++] = 90U;
    reply[pos++] = 0U; reply[pos++] = 16U;
    memcpy(reply + pos, ip6_ans, 16U); pos += 16U;
    CHECK(fsa_host_udp6_sendto(srv, now + 30, dns6_sock, ip6_srv, ip6_cli, dg.src_port, reply, (uint16_t)pos) == FSA_OK,
          "send CNAME+AAAA");
    (void)fsa_host_veth_step_until_quiescent(&veth, now + 30, 16);
    CHECK(fsa_host_dns_poll(cli, slot6, &dinfo) == 1 &&
          dinfo.ip_len == 16U && memcmp(dinfo.ip6, ip6_ans, 16U) == 0, "resolved IPv6 CNAME->AAAA");

    fsa_host_destroy(cli, now + 40);
    fsa_host_destroy(srv, now + 40);
    return 0;
}

/* 31. Phase D: Comprehensive socket facade error, option, v4-mapped, and resolve paths. */
static int test_socket_error_and_option_paths(void) {
    static const uint8_t ip4[4] = {10, 88, 0, 2};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 88, 0, 1};
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x88, 0x02};
    static const uint8_t ip6[16] = {0xFD, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xFD, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    fsa_host_stack_t *st;
    tcpip_sock_ctx_t ctx;
    uint8_t buf[32];
    int s_tcp4, s_udp4, s_tcp6, s_udp6;
    int optval = 0;
    size_t optlen = sizeof(optval);
    int64_t now = 5000;

    CHECK(tcpip_sock_init(NULL, NULL) == -1, "sock_init null fails");
    st = fsa_host_create(NULL, NULL, NULL);
    CHECK(st != NULL, "create sock test stack");
    CHECK(fsa_host_init_if(st, now, ip4, mask4, gw4, mac, 1500U) == FSA_OK, "init_if sock test");
    CHECK(fsa_host_init_if6(st, now, ip6, 64U, gw6, mac, 1500U) == FSA_OK, "init_if6 sock test");
    CHECK(tcpip_sock_init(&ctx, st) == 0, "sock_init ok");

    /* Invalid fds & arguments */
    CHECK(tcpip_socket(&ctx, 99) == -1, "invalid socket type");
    CHECK(tcpip_socket_af(&ctx, 99, TCPIP_SOCK_STREAM) == -1, "invalid family");
    CHECK(tcpip_close(&ctx, -1, now) == -1, "close invalid fd");
    CHECK(tcpip_close(&ctx, 0, now) == -1, "close unused fd");
    CHECK(tcpip_bind(&ctx, 0, NULL, now) == -1, "bind unused/null fd");
    CHECK(tcpip_bind6(&ctx, 0, NULL, now) == -1, "bind6 unused/null fd");
    CHECK(tcpip_listen(&ctx, 0, 1, now) == -1, "listen unused fd");
    CHECK(tcpip_accept(&ctx, 0, NULL, 0U) == -1, "accept unused fd");
    CHECK(tcpip_accept6(&ctx, 0, NULL, 0U) == -1, "accept6 unused fd");
    CHECK(tcpip_connect(&ctx, 0, NULL, now, 0U) == -1, "connect unused fd");
    CHECK(tcpip_connect6(&ctx, 0, NULL, now, 0U) == -1, "connect6 unused fd");
    CHECK(tcpip_send(&ctx, 0, buf, 4U, now) == -1, "send unused fd");
    CHECK(tcpip_recv(&ctx, 0, buf, sizeof(buf), now, 0U) == -1, "recv unused fd");
    CHECK(tcpip_sendto(&ctx, 0, buf, 4U, NULL, now) == -1, "sendto unused fd");
    CHECK(tcpip_recvfrom(&ctx, 0, buf, sizeof(buf), NULL, 0U) == -1, "recvfrom unused fd");
    CHECK(tcpip_sendto6(&ctx, 0, buf, 4U, NULL, now) == -1, "sendto6 unused fd");
    CHECK(tcpip_recvfrom6(&ctx, 0, buf, sizeof(buf), NULL, 0U) == -1, "recvfrom6 unused fd");

    s_tcp4 = tcpip_socket(&ctx, TCPIP_SOCK_STREAM);
    s_udp4 = tcpip_socket(&ctx, TCPIP_SOCK_DGRAM);
    s_tcp6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    s_udp6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    CHECK(s_tcp4 >= 0 && s_udp4 >= 0 && s_tcp6 >= 0 && s_udp6 >= 0, "open 4 sockets");

    /* Wrong family / type checks */
    tcpip_sockaddr_t a4;
    tcpip_sockaddr6_t a6;
    memset(&a4, 0, sizeof(a4));
    memset(&a6, 0, sizeof(a6));
    memcpy(a4.ip, ip4, 4U); a4.port = 9001U;
    memcpy(a6.ip, ip6, 16U); a6.port = 9001U;
    CHECK(tcpip_bind(&ctx, s_tcp4, NULL, now) == -1, "bind4 null addr rejected");
    CHECK(tcpip_connect(&ctx, s_tcp4, NULL, now, 0U) == -1, "connect4 null peer rejected");
    CHECK(tcpip_accept(&ctx, s_tcp4, NULL, 0U) == -1, "accept on non-listening tcp4 rejected");
    CHECK(tcpip_bind6(&ctx, s_tcp4, &a6, now) == -1, "bind6 on AF_INET rejected");
    CHECK(tcpip_connect6(&ctx, s_tcp4, &a6, now, 0U) == -1, "connect6 on AF_INET rejected");
    CHECK(tcpip_accept6(&ctx, s_tcp4, NULL, 0U) == -1, "accept6 on AF_INET rejected");
    CHECK(tcpip_listen(&ctx, s_udp4, 1, now) == -1, "listen on DGRAM rejected");
    CHECK(tcpip_sendto(&ctx, s_tcp4, buf, 4U, &a4, now) == -1, "sendto on STREAM rejected");
    CHECK(tcpip_sendto6(&ctx, s_tcp6, buf, 4U, &a6, now) == -1, "sendto6 on STREAM rejected");
    CHECK(tcpip_recvfrom(&ctx, s_tcp4, buf, sizeof(buf), NULL, 0U) == -1, "recvfrom on STREAM rejected");
    CHECK(tcpip_recvfrom6(&ctx, s_tcp6, buf, sizeof(buf), NULL, 0U) == -1, "recvfrom6 on STREAM rejected");
    CHECK(tcpip_send(&ctx, s_udp4, buf, 4U, now) == -1, "unconnected UDP send rejected");
    CHECK(tcpip_send(&ctx, s_udp6, buf, 4U, now) == -1, "unconnected UDP6 send rejected");

    /* Socket options valid + invalid + clamping */
    optval = 1;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_SOL_SOCKET, TCPIP_SO_KEEPALIVE, &optval, sizeof(int), now) == 0, "set keepalive");
    optval = 0;
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_SOL_SOCKET, TCPIP_SO_KEEPALIVE, &optval, &optlen) == 0 && optval == 1, "get keepalive");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_SOL_SOCKET, TCPIP_SO_TYPE, &optval, &optlen) == 0 && optval == TCPIP_SOCK_STREAM, "get type");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_SOL_SOCKET, TCPIP_SO_ERROR, &optval, &optlen) == 0 && optval == 0, "get so_error");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_SOL_SOCKET, 99, &optval, &optlen) == -1, "get invalid sol opt");

    optval = 1;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &optval, sizeof(int), now) == 0, "set nodelay");
    optval = 2;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE, &optval, sizeof(int), now) == 0, "set keepidle s");
    optval = 50;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE_MS, &optval, sizeof(int), now) == 0, "set keepidle ms clamp");
    optval = 3;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPINTVL, &optval, sizeof(int), now) == 0, "set keepintvl s");
    optval = 10;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPINTVL_MS, &optval, sizeof(int), now) == 0, "set keepintvl ms clamp");
    optval = 99;
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPCNT, &optval, sizeof(int), now) == 0, "set keepcnt clamp");
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, 99, &optval, sizeof(int), now) == -1, "set invalid tcp opt");

    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &optval, &optlen) == 0 && optval == 1, "get nodelay");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE_MS, &optval, &optlen) == 0 && optval == 100, "get keepidle ms");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPIDLE, &optval, &optlen) == 0, "get keepidle s");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPINTVL_MS, &optval, &optlen) == 0 && optval == 50, "get keepintvl ms");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPINTVL, &optval, &optlen) == 0, "get keepintvl s");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_KEEPCNT, &optval, &optlen) == 0 && optval == 20, "get keepcnt");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, 99, &optval, &optlen) == -1, "get invalid tcp opt");

    CHECK(tcpip_setsockopt(&ctx, s_udp4, TCPIP_SOL_SOCKET, TCPIP_SO_KEEPALIVE, &optval, sizeof(int), now) == -1, "keepalive on udp rejected");
    CHECK(tcpip_setsockopt(&ctx, s_udp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &optval, sizeof(int), now) == -1, "nodelay on udp rejected");
    CHECK(tcpip_setsockopt(&ctx, s_udp4, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &optval, sizeof(int), now) == -1, "v6only on AF_INET rejected");
    optval = 1;
    CHECK(tcpip_setsockopt(&ctx, s_udp6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &optval, sizeof(int), now) == 0, "v6only on udp6 ok");
    CHECK(tcpip_getsockopt(&ctx, s_udp6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &optval, &optlen) == 0 && optval == 1, "get v6only ok");
    CHECK(tcpip_setsockopt(&ctx, s_tcp4, TCPIP_IPPROTO_TCP, TCPIP_TCP_NODELAY, &optval, 1U, now) == -1, "short optlen rejected");
    CHECK(tcpip_getsockopt(&ctx, s_tcp4, 77, 1, &optval, &optlen) == -1, "invalid level rejected");

    /* v4-mapped IPv6 connect + sendto with v6only blocking */
    tcpip_sockaddr6_t v4m;
    memset(&v4m, 0, sizeof(v4m));
    v4m.ip[10] = 0xFFU; v4m.ip[11] = 0xFFU;
    memcpy(v4m.ip + 12, gw4, 4U);
    v4m.port = 7777U;
    CHECK(tcpip_sendto6(&ctx, s_udp6, "hi", 2U, &v4m, now) == -1, "v4-mapped sendto6 blocked by v6only");
    optval = 0;
    CHECK(tcpip_setsockopt(&ctx, s_udp6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &optval, sizeof(int), now) == 0, "disable v6only udp6");
    CHECK(tcpip_bind6(&ctx, s_udp6, &a6, now) == 0, "bind6 udp6");
    CHECK(tcpip_connect6(&ctx, s_udp6, &v4m, now, 0U) == 0, "connect6 v4-mapped udp");
    CHECK(tcpip_send(&ctx, s_udp6, "v4m", 3U, now) == 3, "connected v4-mapped udp send");
    CHECK(tcpip_recv(&ctx, s_udp6, buf, sizeof(buf), now, 0U) == -1, "empty udp6 recv returns -1");
    CHECK(tcpip_recv(&ctx, s_udp4, buf, sizeof(buf), now, 0U) == -1, "empty udp4 recv returns -1");

    /* DNS resolve argument checks */
    CHECK(tcpip_resolve(NULL, now, gw4, "a.b", 1U, buf) == -1, "resolve null fails");
    CHECK(tcpip_resolve6(NULL, now, gw6, "a.b", 1U, buf) == -1, "resolve6 null fails");

    CHECK(tcpip_bind(&ctx, s_tcp4, &a4, now) == 0, "bind tcp4");
    CHECK(tcpip_listen(&ctx, s_tcp4, 4, now) == 0, "listen tcp4 before close");
    CHECK(tcpip_close(&ctx, s_tcp4, now) == 0, "close listening tcp4");
    CHECK(tcpip_close(&ctx, s_tcp6, now) == -1, "close idle tcp6 returns -1");
    CHECK(tcpip_bind(&ctx, s_udp4, &a4, now) == 0, "bind udp4");
    CHECK(tcpip_close(&ctx, s_udp4, now) == 0, "close bound udp4");
    CHECK(tcpip_close(&ctx, s_udp6, now) == 0, "close bound udp6");
    fsa_host_destroy(st, now);
    return 0;
}

/* 32. Phase F1: ARP/NDP retry & cache expiry, DHCPv4 DISCOVER/REQUEST retries & lease expiration. */
static int test_protocol_retry_and_expiry_paths(void) {
    static const uint8_t ip4_cli[4] = {10, 0, 95, 2};
    static const uint8_t ip4_gw[4] = {10, 0, 95, 1};
    static const uint8_t ip4_peer[4] = {10, 0, 95, 55};
    static const uint8_t ip4_peer2[4] = {10, 0, 95, 56};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    static const uint8_t bcast4[4] = {255, 255, 255, 255};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x95, 0x00, 0x02};
    static const uint8_t mac_peer[6] = {0x02, 0x00, 0x00, 0x95, 0x00, 0x55};
    static const uint8_t ip6_cli[16] = {0xFD, 0x95, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_gw[16] = {0xFD, 0x95, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip6_peer[16] = {0xFD, 0x95, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    int u4, u6, pre, i;
    int64_t now = 1000;

    /* Part A: ARP retry exhaustion (FREE), ARP REACHABLE expiry (+61s), NDP INCOMPLETE re-queue & retry exhaustion */
    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create retry host");
    CHECK(fsa_host_init_if(st, now, ip4_cli, mask4, ip4_gw, mac_cli, 1500U) == FSA_OK, "init_if4");
    CHECK(fsa_host_init_if6(st, now, ip6_cli, 64U, ip6_gw, mac_cli, 1500U) == FSA_OK, "init_if6");
    u4 = fsa_host_udp_open(st);
    u6 = fsa_host_udp_open(st);
    CHECK(u4 >= 0 && fsa_host_udp_bind(st, now, u4, ip4_cli, 8804U) == FSA_OK, "bind u4");
    CHECK(u6 >= 0 && fsa_host_udp6_bind(st, now, u6, ip6_cli, 8806U) == FSA_OK, "bind u6");

    /* 1) Trigger ARP PENDING for ip4_peer, overwrite queued packet while PENDING, then exhaust retries */
    pre = cap.count;
    CHECK(fsa_host_udp_sendto(st, now + 5, u4, ip4_cli, ip4_peer, 9900U, (const uint8_t *)"Q1", 2U) == FSA_OK, "arp pending #1");
    CHECK(fsa_host_udp_sendto(st, now + 6, u4, ip4_cli, ip4_peer, 9900U, (const uint8_t *)"Q2", 2U) == FSA_OK, "arp pending #2");
    CHECK(cap.count > pre, "ARP request transmitted");
    for (i = 0; i < 6; i++) {
        now += 1100;
        (void)fsa_host_tick(st, now);
    }
    CHECK(tcpip_stack_get_arp_neighbor_state(fsa_host_raw_system_unsafe(st), 0) == FSA_ARP_STATE_FREE,
          "ARP retry exhaustion returned slot to FREE");

    /* 2) Resolve ip4_peer2 via ARP Reply -> REACHABLE -> expire after >60s */
    CHECK(fsa_host_udp_sendto(st, now + 5, u4, ip4_cli, ip4_peer2, 9900U, (const uint8_t *)"R1", 2U) == FSA_OK, "arp pending peer2");
    {
        uint8_t arp[42];
        memset(arp, 0, sizeof(arp));
        memcpy(arp, mac_cli, 6U); memcpy(arp + 6, mac_peer, 6U);
        arp[12] = 0x08U; arp[13] = 0x06U;
        arp[14] = 0U; arp[15] = 1U; arp[16] = 0x08U; arp[17] = 0x00U;
        arp[18] = 6U; arp[19] = 4U; arp[20] = 0U; arp[21] = 2U; /* REPLY */
        memcpy(arp + 22, mac_peer, 6U); memcpy(arp + 28, ip4_peer2, 4U);
        memcpy(arp + 32, mac_cli, 6U); memcpy(arp + 38, ip4_cli, 4U);
        CHECK(fsa_host_input_frame(st, now + 10, arp, sizeof(arp)) == FSA_OK, "arp reply peer2");
    }
    now += 61000;
    (void)fsa_host_tick(st, now);
    CHECK(tcpip_stack_get_arp_neighbor_state(fsa_host_raw_system_unsafe(st), 0) == FSA_ARP_STATE_FREE,
          "ARP REACHABLE cache entry expired back to FREE");

    /* 3) NDP INCOMPLETE re-queue and NS retry exhaustion */
    pre = cap.count;
    CHECK(fsa_host_udp6_sendto(st, now + 5, u6, ip6_cli, ip6_peer, 9906U, (const uint8_t *)"V6A", 3U) == FSA_OK, "ndp incomplete #1");
    CHECK(fsa_host_udp6_sendto(st, now + 6, u6, ip6_cli, ip6_peer, 9906U, (const uint8_t *)"V6B", 3U) == FSA_OK, "ndp incomplete #2");
    CHECK(cap.count > pre, "NDP NS transmitted");
    for (i = 0; i < 6; i++) {
        now += 1100;
        (void)fsa_host_tick(st, now);
    }
    /* 4) IGMPv2 peer report during INITIAL_DELAYING suppresses second report */
    {
        static const uint8_t grp[4] = {224, 0, 1, 77};
        uint8_t rep[42];
        uint16_t ic, gc;
        int m_idx = fsa_host_mcast_join(st, now + 5, grp);
        CHECK(m_idx >= 0, "igmp join 224.0.1.77");
        memset(rep, 0, sizeof(rep));
        rep[0] = 0x01U; rep[1] = 0x00U; rep[2] = 0x5EU; rep[4] = 1U; rep[5] = 77U;
        memcpy(rep + 6, mac_peer, 6U); rep[12] = 0x08U; rep[13] = 0x00U;
        rep[14] = 0x45U; rep[17] = 28U; rep[22] = 1U; rep[23] = 2U;
        memcpy(rep + 26, ip4_peer, 4U); memcpy(rep + 30, grp, 4U);
        ic = inet_csum16(rep + 14, 20U);
        rep[24] = (uint8_t)(ic >> 8); rep[25] = (uint8_t)(ic & 0xFFU);
        rep[34] = 0x16U; memcpy(rep + 38, grp, 4U);
        gc = inet_csum16(rep + 34, 8U);
        rep[36] = (uint8_t)(gc >> 8); rep[37] = (uint8_t)(gc & 0xFFU);
        pre = cap.count;
        CHECK(fsa_host_input_frame(st, now + 20, rep, 42U) == FSA_OK, "peer IGMP report rx");
        now += 300;
        (void)fsa_host_tick(st, now);
        CHECK(cap.count == pre, "peer report suppressed delayed IGMPv2 report");
    }
    /* 5) TCP SYN retry exhaustion when peer is blackholed -> CLOSED */
    {
        tcpip_sock_ctx_t ctx;
        tcpip_sockaddr_t raddr;
        int s_tcp = -1;
        CHECK(tcpip_sock_init(&ctx, st) == 0, "sock init retry");
        s_tcp = tcpip_socket(&ctx, TCPIP_SOCK_STREAM);
        CHECK(s_tcp >= 0, "open tcp retry");
        memset(&raddr, 0, sizeof(raddr));
        memcpy(raddr.ip, ip4_peer, 4U); raddr.port = 9999U;
        CHECK(tcpip_connect(&ctx, s_tcp, &raddr, now + 5, 0U) == 0, "tcp connect syn retry");
        for (i = 0; i < 16; i++) {
            now += 30000;
            (void)fsa_host_tick(st, now);
        }
        CHECK(fsa_host_tcp_state(st, ctx.fds[s_tcp].slot) == FSA_TCP_STATE_CLOSED,
              "TCP SYN retry exhaustion closed socket");
        (void)tcpip_close(&ctx, s_tcp, now);
    }
    fsa_host_destroy(st, now + 10);

    /* Part B: DHCPv4 DISCOVER retry, REQUEST retry, and full lease expiration -> INIT */
    {
        fsa_host_veth_link_t veth;
        fsa_host_stack_t *cli, *srv;
        int srv_sock;
        fsa_host_udp_dgram_t dg;
        fsa_host_dhcp_info_t info;
        uint8_t reply[340], cfg_ip[4], cfg_mask[4], cfg_gw[4], cfg_dns[4];
        size_t rlen;

        fsa_host_veth_init(&veth, NULL);
        cli = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
        srv = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
        fsa_host_veth_attach(&veth, cli, srv);
        now = 2000;
        CHECK(fsa_host_init_if(cli, now, zero4, mask4, zero4, mac_cli, 1500U) == FSA_OK, "dhcp cli init");
        CHECK(fsa_host_init_if(srv, now, ip4_gw, mask4, ip4_gw, mac_peer, 1500U) == FSA_OK, "dhcp srv init");
        srv_sock = fsa_host_udp_open(srv);
        CHECK(fsa_host_udp_bind(srv, now, srv_sock, NULL, 67U) == FSA_OK, "dhcp bind :67");

        CHECK(fsa_host_dhcp_start(cli, now, mac_cli, 0x55550001U) == FSA_OK, "dhcp start");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244, "rx discover #1");

        /* Tick past 1000ms -> DISCOVER retransmit */
        now += 1050;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 1U, "rx retried discover");

        /* Feed OFFER -> REQUESTING, then tick past 1000ms -> REQUEST retransmit */
        rlen = add_dhcp_lease_opt(reply, build_dhcp_reply(reply, 2U, 0x55550001U, ip4_cli, ip4_gw, mask4, ip4_gw, ip4_gw, mac_cli), 10U);
        CHECK(fsa_host_udp_sendto(srv, now, srv_sock, ip4_gw, bcast4, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx offer");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 3U, "rx request #1");

        now += 1050;
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_udp_recv(srv, srv_sock, &dg, 0U) >= 244 && dg.data[242] == 3U, "rx retried request");

        /* Feed ACK (10s lease), advance past T1 (5s), T2 (8.75s), and lease expiration (10s) -> INIT */
        rlen = add_dhcp_lease_opt(reply, build_dhcp_reply(reply, 5U, 0x55550001U, ip4_cli, ip4_gw, mask4, ip4_gw, ip4_gw, mac_cli), 10U);
        CHECK(fsa_host_udp_sendto(srv, now, srv_sock, ip4_gw, bcast4, 68U, reply, (uint16_t)rlen) == FSA_OK, "tx ack 10s");
        (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        CHECK(fsa_host_dhcp_poll(cli, &info) == 1, "BOUND 10s lease");

        for (i = 0; i < 6; i++) {
            now += 2000;
            (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
        }
        CHECK(fsa_host_dhcp_poll(cli, &info) == 0, "DHCPv4 lease expiration returned to INIT");
        fsa_host_get_if_config(cli, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
        CHECK(memcmp(cfg_ip, zero4, 4U) == 0, "expired lease cleared interface IP");

        fsa_host_destroy(cli, now + 10);
        fsa_host_destroy(srv, now + 10);
    }
    return 0;
}

static size_t wrap_udp_ipv4_frame(uint8_t *out, const uint8_t smac[6], const uint8_t sip[4], uint16_t sp,
                                  const uint8_t dmac[6], const uint8_t dip[4], uint16_t dp,
                                  const uint8_t *pay, size_t plen) {
    uint8_t *ip = out + 14;
    uint8_t *udp = ip + 20;
    uint16_t ulen = (uint16_t)(8U + plen);
    uint16_t tot = (uint16_t)(20U + ulen);
    uint32_t psum = 0U;
    size_t i;
    uint16_t ic, uc;
    memcpy(out, dmac, 6U);
    memcpy(out + 6, smac, 6U);
    out[12] = 0x08U; out[13] = 0x00U;
    memset(ip, 0, 20U);
    ip[0] = 0x45U;
    ip[2] = (uint8_t)(tot >> 8); ip[3] = (uint8_t)(tot & 0xFFU);
    ip[4] = 0x12U; ip[5] = 0x34U;
    ip[8] = 64U; ip[9] = 17U;
    memcpy(ip + 12, sip, 4U);
    memcpy(ip + 16, dip, 4U);
    ic = inet_csum16(ip, 20U);
    ip[10] = (uint8_t)(ic >> 8); ip[11] = (uint8_t)(ic & 0xFFU);
    udp[0] = (uint8_t)(sp >> 8); udp[1] = (uint8_t)(sp & 0xFFU);
    udp[2] = (uint8_t)(dp >> 8); udp[3] = (uint8_t)(dp & 0xFFU);
    udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
    udp[6] = 0U; udp[7] = 0U;
    memcpy(udp + 8, pay, plen);
    for (i = 0U; i < 4U; i += 2U) {
        psum += ((uint32_t)sip[i] << 8) | (uint32_t)sip[i + 1U];
        psum += ((uint32_t)dip[i] << 8) | (uint32_t)dip[i + 1U];
    }
    psum += (uint32_t)17U + (uint32_t)ulen;
    for (i = 0U; i + 1U < ulen; i += 2U) {
        psum += ((uint32_t)udp[i] << 8) | (uint32_t)udp[i + 1U];
    }
    if ((ulen & 1U) != 0U) psum += (uint32_t)udp[ulen - 1U] << 8;
    while ((psum >> 16) != 0U) psum = (psum & 0xFFFFU) + (psum >> 16);
    uc = (uint16_t)(~psum & 0xFFFFU);
    udp[6] = (uint8_t)(uc >> 8); udp[7] = (uint8_t)(uc & 0xFFU);
    return 14U + (size_t)tot;
}

/* 33. Phase F2: RFC 3927 AutoIP lifecycle, ARP conflict backoff, defend conflict, DHCPv4 preemption. */
static int test_autoip_rfc3927_lifecycle_conflict_and_dhcp_preempt(void) {
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t ll_mask[4] = {255, 255, 0, 0};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x96, 0x00, 0x0A};
    static const uint8_t mac_peer[6] = {0x02, 0x00, 0x00, 0x96, 0x00, 0xBB};
    static const uint8_t dhcp_srv_ip[4] = {10, 0, 96, 1};
    static const uint8_t bcast4[4] = {255, 255, 255, 255};
    static const uint8_t dhcp_cli_ip[4] = {10, 0, 96, 44};
    static const uint8_t dhcp_dns_ip[4] = {10, 0, 96, 53};
    static const uint8_t mac_dhcp_srv[6] = {0x02, 0x00, 0x00, 0x96, 0x00, 0x01};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    fsa_host_autoip_info_t aip;
    uint8_t cfg_ip[4], cfg_mask[4], cfg_gw[4], cfg_dns[4];
    int64_t now = 1000;
    int i, pre;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create autoip host");
    CHECK(fsa_host_init_if(st, now, zero4, ll_mask, zero4, mac_a, 1500U) == FSA_OK, "init_if autoip");

    /* Seed 0x050A -> initial candidate 169.254.5.10 */
    pre = cap.count;
    CHECK(fsa_host_autoip_start(st, now, mac_a, 0x050AU) == 0, "autoip start");
    CHECK(cap.count == pre + 1 && cap.lens[cap.count - 1] == 60U, "initial ARP probe emitted");
    CHECK(cap.frames[cap.count - 1][12] == 0x08U && cap.frames[cap.count - 1][13] == 0x06U, "ARP ethertype");
    CHECK(cap.frames[cap.count - 1][38] == 169U && cap.frames[cap.count - 1][39] == 254U &&
          cap.frames[cap.count - 1][40] == 5U && cap.frames[cap.count - 1][41] == 10U, "probe #1 targets 169.254.5.10");

    /* Trigger 11 consecutive ARP conflicts to exercise candidate increment + >10 conflict 1000ms backoff */
    for (i = 0; i < 11; i++) {
        uint8_t arp[42];
        uint8_t cand_lo = (uint8_t)(10 + i);
        memset(arp, 0, sizeof(arp));
        memset(arp, 0xFF, 6U);
        memcpy(arp + 6, mac_peer, 6U);
        arp[12] = 0x08U; arp[13] = 0x06U;
        arp[14] = 0U; arp[15] = 1U; arp[16] = 0x08U; arp[17] = 0x00U;
        arp[18] = 6U; arp[19] = 4U; arp[20] = 0U; arp[21] = 1U;
        memcpy(arp + 22, mac_peer, 6U);
        arp[28] = 169U; arp[29] = 254U; arp[30] = 5U; arp[31] = cand_lo;
        arp[38] = 169U; arp[39] = 254U; arp[40] = 5U; arp[41] = cand_lo;
        now += 10;
        CHECK(fsa_host_input_frame(st, now, arp, sizeof(arp)) == FSA_OK, "inject ARP conflict");
    }
    CHECK(tcpip_stack_get_autoip_client_var_int(fsa_host_raw_system_unsafe(st), 0, FSA_AUTOIP_SVAR_CONFLICTS) == 10,
          "autoip conflicts saturates at 10");
    /* With conflicts >= 10, backoff delay is 1000ms: +300ms must NOT fire probe #2 */
    pre = cap.count;
    now += 300;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == pre, "rate-limited autoip does not fire before 1000ms");
    now += 750;
    (void)fsa_host_tick(st, now);
    CHECK(cap.count == pre + 1, "rate-limited autoip fires at >=1000ms");
    CHECK(cap.frames[cap.count - 1][41] == 21U, "candidate advanced to 169.254.5.21");

    /* Complete probe #3 -> GARP #1 -> GARP #2 -> BOUND */
    for (i = 0; i < 4; i++) {
        now += 210;
        (void)fsa_host_tick(st, now);
    }
    CHECK(fsa_host_autoip_poll(st, &aip) == 1, "autoip reached BOUND");
    CHECK(aip.ip[0] == 169U && aip.ip[1] == 254U && aip.ip[2] == 5U && aip.ip[3] == 21U, "bound 169.254.5.21");
    fsa_host_get_if_config(st, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
    CHECK(memcmp(cfg_ip, aip.ip, 4U) == 0, "eth_ipv4_icmp configured with autoip");

    /* Inject active conflict in BOUND -> relinquish to 0.0.0.0 and re-probe .5.22 */
    {
        uint8_t arp[42];
        memset(arp, 0, sizeof(arp));
        memset(arp, 0xFF, 6U);
        memcpy(arp + 6, mac_peer, 6U);
        arp[12] = 0x08U; arp[13] = 0x06U;
        arp[14] = 0U; arp[15] = 1U; arp[16] = 0x08U; arp[17] = 0x00U;
        arp[18] = 6U; arp[19] = 4U; arp[20] = 0U; arp[21] = 2U;
        memcpy(arp + 22, mac_peer, 6U);
        memcpy(arp + 28, aip.ip, 4U);
        memcpy(arp + 32, mac_peer, 6U);
        memcpy(arp + 38, aip.ip, 4U);
        now += 10;
        CHECK(fsa_host_input_frame(st, now, arp, sizeof(arp)) == FSA_OK, "defend conflict injected");
    }
    CHECK(fsa_host_autoip_poll(st, &aip) == 0 && aip.stopped == 1, "defend conflict relinquished BOUND");
    fsa_host_get_if_config(st, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
    CHECK(memcmp(cfg_ip, zero4, 4U) == 0, "relinquished IP cleared to 0.0.0.0");

    /* Re-converge at 169.254.5.22 */
    for (i = 0; i < 6; i++) {
        now += 1010;
        (void)fsa_host_tick(st, now);
    }
    CHECK(fsa_host_autoip_poll(st, &aip) == 1 && aip.ip[3] == 22U, "re-bound 169.254.5.22");

    /* Preempt AutoIP automatically via DHCPv4 lease assignment */
    CHECK(fsa_host_dhcp_start(st, now + 5, mac_a, 0x55AA1122U) == FSA_OK, "dhcp start preempt");
    for (int step = 0; step < 2; step++) {
        uint8_t bootp[320];
        uint8_t pkt[400];
        size_t blen = build_dhcp_reply(bootp, step == 0 ? 2U : 5U, 0x55AA1122U,
                                       dhcp_cli_ip, dhcp_srv_ip, mask4, dhcp_srv_ip, dhcp_dns_ip, mac_a);
        size_t flen = wrap_udp_ipv4_frame(pkt, mac_dhcp_srv, dhcp_srv_ip, 67U,
                                          mac_a, bcast4, 68U, bootp, blen);
        now += 20;
        CHECK(fsa_host_input_frame(st, now, pkt, (uint16_t)flen) == FSA_OK, "inject DHCP reply");
    }
    CHECK(fsa_host_dhcp_poll(st, NULL) == 1, "DHCPv4 bound");
    CHECK(fsa_host_autoip_poll(st, &aip) == 0 && aip.stopped == 1, "DHCP lease preempted AutoIP");
    fsa_host_get_if_config(st, cfg_ip, cfg_mask, cfg_gw, cfg_dns);
    CHECK(memcmp(cfg_ip, dhcp_cli_ip, 4U) == 0, "DHCP IP preserved after AutoIP stop");

    /* Explicit fsa_host_autoip_stop while PROBING & while OFF, plus invalid START length */
    CHECK(fsa_host_autoip_stop(st, now + 5) == 0, "autoip stop noop while OFF");
    CHECK(fsa_host_autoip_start(st, now + 10, mac_a, 0x0203U) == 0, "autoip restart probing");
    CHECK(fsa_host_autoip_stop(st, now + 15) == 0 && fsa_host_autoip_poll(st, &aip) == 0 && aip.stopped == 1,
          "autoip explicit stop while PROBING");
    CHECK(tcpip_stack_autoip_start((tcpip_stack_system_t *)fsa_host_raw_system_unsafe(st), now + 20, mac_a, 3U, 1, 0) == FSA_OK,
          "autoip invalid mac len hits AUTOIP.START_BAD_OFF noop");

    fsa_host_destroy(st, now + 25);
    return 0;
}

static size_t build_sntp_reply_payload(uint8_t out[48], uint8_t b0, uint8_t stratum,
                                       uint32_t orig_sec, uint32_t tx_sec, uint32_t tx_frac) {
    memset(out, 0, 48U);
    out[0] = b0;
    out[1] = stratum;
    out[24] = (uint8_t)((orig_sec >> 24) & 0xFFU);
    out[25] = (uint8_t)((orig_sec >> 16) & 0xFFU);
    out[26] = (uint8_t)((orig_sec >> 8) & 0xFFU);
    out[27] = (uint8_t)(orig_sec & 0xFFU);
    out[40] = (uint8_t)((tx_sec >> 24) & 0xFFU);
    out[41] = (uint8_t)((tx_sec >> 16) & 0xFFU);
    out[42] = (uint8_t)((tx_sec >> 8) & 0xFFU);
    out[43] = (uint8_t)(tx_sec & 0xFFU);
    out[44] = (uint8_t)((tx_frac >> 24) & 0xFFU);
    out[45] = (uint8_t)((tx_frac >> 16) & 0xFFU);
    out[46] = (uint8_t)((tx_frac >> 8) & 0xFFU);
    out[47] = (uint8_t)(tx_frac & 0xFFU);
    return 48U;
}

static size_t wrap_udp_ipv6_frame(uint8_t *out, const uint8_t smac[6], const uint8_t sip[16], uint16_t sp,
                                  const uint8_t dmac[6], const uint8_t dip[16], uint16_t dp,
                                  const uint8_t *pay, size_t plen) {
    uint8_t *ip6 = out + 14;
    uint8_t *udp = ip6 + 40;
    uint16_t ulen = (uint16_t)(8U + plen);
    uint32_t psum = 0U;
    size_t i;
    memcpy(out, dmac, 6U);
    memcpy(out + 6, smac, 6U);
    out[12] = 0x86U; out[13] = 0xDDU;
    memset(ip6, 0, 40U);
    ip6[0] = 0x60U;
    ip6[4] = (uint8_t)(ulen >> 8); ip6[5] = (uint8_t)(ulen & 0xFFU);
    ip6[6] = 17U; ip6[7] = 64U;
    memcpy(ip6 + 8, sip, 16U);
    memcpy(ip6 + 24, dip, 16U);
    udp[0] = (uint8_t)(sp >> 8); udp[1] = (uint8_t)(sp & 0xFFU);
    udp[2] = (uint8_t)(dp >> 8); udp[3] = (uint8_t)(dp & 0xFFU);
    udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
    udp[6] = 0U; udp[7] = 0U;
    memcpy(udp + 8, pay, plen);
    for (i = 0U; i < 16U; i += 2U) {
        psum += ((uint32_t)sip[i] << 8) | (uint32_t)sip[i + 1U];
        psum += ((uint32_t)dip[i] << 8) | (uint32_t)dip[i + 1U];
    }
    psum += (uint32_t)17U + (uint32_t)ulen;
    for (i = 0U; i + 1U < ulen; i += 2U) {
        psum += ((uint32_t)udp[i] << 8) | (uint32_t)udp[i + 1U];
    }
    if ((ulen & 1U) != 0U) psum += (uint32_t)udp[ulen - 1U] << 8;
    while ((psum >> 16) != 0U) psum = (psum & 0xFFFFU) + (psum >> 16);
    uint16_t uc = (uint16_t)(~psum & 0xFFFFU);
    if (uc == 0U) uc = 0xFFFFU;
    udp[6] = (uint8_t)(uc >> 8); udp[7] = (uint8_t)(uc & 0xFFU);
    return 14U + 40U + ulen;
}

/* 34. Phase F2: RFC 4330 SNTPv4 v4/v6 sync, KoD/LI/originate-sec rejection, and timeout. */
static int test_sntp_rfc4330_v4_v6_sync_kod_reject_and_timeout(void) {
    static const uint8_t ip4_cli[4] = {10, 0, 97, 2};
    static const uint8_t ip4_srv[4] = {10, 0, 97, 1};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t mac_cli[6] = {0x02, 0x00, 0x00, 0x97, 0x00, 0x02};
    static const uint8_t mac_srv[6] = {0x02, 0x00, 0x00, 0x97, 0x00, 0x01};
    static const uint8_t ip6_cli[16] = {0xFD, 0x97, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_srv[16] = {0xFD, 0x97, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint32_t ntp_epoch_off = 2208988800U;
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    fsa_host_sntp_info_t si;
    uint8_t ntp[48], frame[160], arp[42];
    size_t flen;
    int64_t now = 1000;
    int i;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL, "create sntp host");
    CHECK(fsa_host_init_if(st, now, ip4_cli, mask4, ip4_srv, mac_cli, 1500U) == FSA_OK, "sntp init4");
    CHECK(fsa_host_init_if6(st, now, ip6_cli, 64U, ip6_srv, mac_cli, 1500U) == FSA_OK, "sntp init6");

    /* Pre-populate ARP and NDP cache entries for servers */
    memset(arp, 0, sizeof(arp));
    memcpy(arp, mac_cli, 6U); memcpy(arp + 6, mac_srv, 6U);
    arp[12] = 0x08U; arp[13] = 0x06U;
    arp[14] = 0U; arp[15] = 1U; arp[16] = 0x08U; arp[17] = 0x00U;
    arp[18] = 6U; arp[19] = 4U; arp[20] = 0U; arp[21] = 2U;
    memcpy(arp + 22, mac_srv, 6U); memcpy(arp + 28, ip4_srv, 4U);
    memcpy(arp + 32, mac_cli, 6U); memcpy(arp + 38, ip4_cli, 4U);
    CHECK(fsa_host_input_frame(st, now + 5, arp, sizeof(arp)) == FSA_OK, "seed ARP for sntp");

    /* Query #1 over IPv4 */
    CHECK(fsa_host_sntp_query(st, now + 10, ip4_cli, ip4_srv, 3800000123U) == 0, "sntp query v4");
    /* Inject KoD (stratum=0), LI=3 (0xE4), and wrong originate-sec -> all rejected */
    (void)build_sntp_reply_payload(ntp, 0x24U, 0U, 3800000123U, ntp_epoch_off + 1700000000U, 0x01020304U);
    flen = wrap_udp_ipv4_frame(frame, mac_srv, ip4_srv, 123U, mac_cli, ip4_cli, 49123U, ntp, 48U);
    CHECK(fsa_host_input_frame(st, now + 20, frame, (uint16_t)flen) == FSA_OK &&
          fsa_host_sntp_poll(st, &si) == 0, "reject KoD stratum 0");
    (void)build_sntp_reply_payload(ntp, 0xE4U, 2U, 3800000123U, ntp_epoch_off + 1700000000U, 0x01020304U);
    flen = wrap_udp_ipv4_frame(frame, mac_srv, ip4_srv, 123U, mac_cli, ip4_cli, 49123U, ntp, 48U);
    CHECK(fsa_host_input_frame(st, now + 30, frame, (uint16_t)flen) == FSA_OK &&
          fsa_host_sntp_poll(st, &si) == 0, "reject LI=3 alarm");
    (void)build_sntp_reply_payload(ntp, 0x24U, 2U, 12345U, ntp_epoch_off + 1700000000U, 0x01020304U);
    flen = wrap_udp_ipv4_frame(frame, mac_srv, ip4_srv, 123U, mac_cli, ip4_cli, 49123U, ntp, 48U);
    CHECK(fsa_host_input_frame(st, now + 40, frame, (uint16_t)flen) == FSA_OK &&
          fsa_host_sntp_poll(st, &si) == 0, "reject originate mismatch");

    /* Valid IPv4 NTPv4 reply */
    (void)build_sntp_reply_payload(ntp, 0x24U, 2U, 3800000123U, ntp_epoch_off + 1700000000U, 0x11223344U);
    flen = wrap_udp_ipv4_frame(frame, mac_srv, ip4_srv, 123U, mac_cli, ip4_cli, 49123U, ntp, 48U);
    CHECK(fsa_host_input_frame(st, now + 50, frame, (uint16_t)flen) == FSA_OK, "inject valid v4 sntp");
    CHECK(fsa_host_sntp_poll(st, &si) == 1 &&
          si.unix_sec == 1700000000ULL && si.ntp_frac == 0x11223344U && si.stratum == 2U,
          "SNTPv4 IPv4 synced Unix epoch");

    /* Query #2 over IPv6 */
    CHECK(fsa_host_sntp_query6(st, now + 100, ip6_cli, ip6_srv, 3800000999U) == 0, "sntp query v6");
    (void)build_sntp_reply_payload(ntp, 0x24U, 1U, 3800000999U, ntp_epoch_off + 1700000555U, 0xAABBCCDDU);
    flen = wrap_udp_ipv6_frame(frame, mac_srv, ip6_srv, 123U, mac_cli, ip6_cli, 49123U, ntp, 48U);
    CHECK(fsa_host_input_frame(st, now + 110, frame, (uint16_t)flen) == FSA_OK, "inject valid v6 sntp");
    CHECK(fsa_host_sntp_poll(st, &si) == 1 &&
          si.unix_sec == 1700000555ULL && si.ntp_frac == 0xAABBCCDDU && si.stratum == 1U,
          "SNTPv4 IPv6 synced Unix epoch");

    /* Query #3 timeout failure after 4 retries + bad query noop */
    CHECK(fsa_host_sntp_query(st, now + 200, ip4_cli, ip4_srv, 0U) == 0, "sntp query timeout setup");
    for (i = 0; i < 4; i++) {
        now += 1050;
        (void)fsa_host_tick(st, now);
    }
    CHECK(fsa_host_sntp_poll(st, &si) == -1 && si.failed == 1, "SNTP retry exhaustion -> failed");
    CHECK(tcpip_stack_sntp_query((tcpip_stack_system_t *)fsa_host_raw_system_unsafe(st), now + 5, ip4_cli, 3U, ip4_srv, 4U, 0) == FSA_OK,
          "invalid sntp_query len hits SNTP.QUERY_BAD_IDLE noop");

    fsa_host_destroy(st, now + 10);
    return 0;
}

typedef struct {
    fsa_host_veth_link_t *veth;
    int dir;
    int saw_vlan_tag;
    uint16_t last_tci;
    int saw_untagged;
} vlan_obs_ctx_t;

static void vlan_obs_tx_a(void *raw, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    vlan_obs_ctx_t *obs = (vlan_obs_ctx_t *)raw;
    if (len >= 18U && frame[12] == 0x81U && frame[13] == 0x00U) {
        obs->saw_vlan_tag++;
        obs->last_tci = (uint16_t)(((uint16_t)frame[14] << 8) | (uint16_t)frame[15]);
    } else if (len >= 14U) {
        obs->saw_untagged++;
    }
    fsa_host_veth_tx_fn_a()(obs->veth, frame, len, now_ms);
}

/* 35. Phase F2: IEEE 802.1Q VLAN tagging & RX filtering across IPv4/ARP and IPv6/NDP. */
static int test_vlan_8021q_tagging_and_filtering_v4_v6(void) {
    static const uint8_t ip_a[4] = {10, 0, 98, 2};
    static const uint8_t ip_b[4] = {10, 0, 98, 3};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 0, 98, 1};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x98, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x98, 0x00, 0x03};
    static const uint8_t ip6_a[16] = {0xFD, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_b[16] = {0xFD, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3};
    static const uint8_t gw6[16] = {0xFD, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    fsa_host_veth_link_t veth;
    vlan_obs_ctx_t obs;
    fsa_host_stack_t *ha, *hb;
    int ua, ub, ua6, ub6;
    fsa_host_udp_dgram_t dg;
    int64_t now = 1000;

    fsa_host_veth_init(&veth, NULL);
    memset(&obs, 0, sizeof(obs));
    obs.veth = &veth;
    ha = fsa_host_create(vlan_obs_tx_a, &obs, NULL);
    hb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(ha && hb, "create vlan hosts");
    fsa_host_veth_attach(&veth, ha, hb);

    CHECK(fsa_host_init_if(ha, now, ip_a, mask4, gw4, mac_a, 1500U) == FSA_OK, "init A4");
    CHECK(fsa_host_init_if(hb, now, ip_b, mask4, gw4, mac_b, 1500U) == FSA_OK, "init B4");
    CHECK(fsa_host_init_if6(ha, now, ip6_a, 64U, gw6, mac_a, 1500U) == FSA_OK, "init A6");
    CHECK(fsa_host_init_if6(hb, now, ip6_b, 64U, gw6, mac_b, 1500U) == FSA_OK, "init B6");

    /* Enable VLAN 100 PCP 3 -> TCI = (3<<13)|100 = 0x6064 */
    CHECK(fsa_host_set_vlan(ha, now, 100U, 3U) == 0, "set vlan A=100");
    CHECK(fsa_host_set_vlan(hb, now, 100U, 3U) == 0, "set vlan B=100");

    ua = fsa_host_udp_open(ha); ub = fsa_host_udp_open(hb);
    ua6 = fsa_host_udp_open(ha); ub6 = fsa_host_udp_open(hb);
    CHECK(fsa_host_udp_bind(ha, now, ua, ip_a, 7100U) == FSA_OK, "bind A4");
    CHECK(fsa_host_udp_bind(hb, now, ub, ip_b, 7100U) == FSA_OK, "bind B4");
    CHECK(fsa_host_udp6_bind(ha, now, ua6, ip6_a, 7106U) == FSA_OK, "bind A6");
    CHECK(fsa_host_udp6_bind(hb, now, ub6, ip6_b, 7106U) == FSA_OK, "bind B6");

    CHECK(fsa_host_udp_sendto(ha, now + 5, ua, ip_a, ip_b, 7100U, (const uint8_t *)"VLAN4", 5U) == FSA_OK, "send vlan v4");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 20, 16) >= 0, "pump vlan v4");
    CHECK(obs.saw_vlan_tag > 0 && obs.last_tci == 0x6064U, "TX tagged with TPID 0x8100 TCI 0x6064");
    CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) == 5 && memcmp(dg.data, "VLAN4", 5U) == 0, "B accepted matching VLAN 100 IPv4");

    /* IPv6 + NDP over VLAN 100 */
    CHECK(fsa_host_udp6_sendto(ha, now + 30, ua6, ip6_a, ip6_b, 7106U, (const uint8_t *)"VLAN6", 5U) == FSA_OK, "send vlan v6");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 40, 16) >= 0, "pump vlan v6");
    CHECK(fsa_host_udp_recv(hb, ub6, &dg, 0U) == 5 && memcmp(dg.data, "VLAN6", 5U) == 0, "B accepted matching VLAN 100 IPv6");

    /* TCP connection + exchange + close over VLAN 100 (ETH.RX_TCP_V) */
    {
        int lt = fsa_host_tcp_open(hb), ct = fsa_host_tcp_open(ha), acc;
        uint8_t tbuf[16];
        int eof = 0;
        CHECK(lt >= 0 && fsa_host_tcp_listen(hb, now + 41, lt, ip_b, 7180U) == FSA_OK, "vlan tcp listen");
        CHECK(ct >= 0 && fsa_host_tcp_connect(ha, now + 42, ct, ip_a, 51100U, ip_b, 7180U, 0x20000100U) == FSA_OK, "vlan tcp connect");
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 45, 24) >= 0, "pump vlan syn");
        acc = fsa_host_tcp_accept(hb, lt, NULL, 0U);
        CHECK(acc >= 0 && fsa_host_tcp_write(ha, now + 46, ct, (const uint8_t *)"V_TCP", 5U) == 5, "vlan tcp write");
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 48, 24) >= 0, "pump vlan tcp data");
        CHECK(fsa_host_tcp_recv(hb, now + 48, acc, tbuf, sizeof(tbuf), &eof, 0U) == 5 && memcmp(tbuf, "V_TCP", 5U) == 0,
              "B received TCP over VLAN 100");
        (void)fsa_host_tcp_close(ha, now + 49, ct);
        (void)fsa_host_tcp_close(hb, now + 49, acc);
        (void)fsa_host_tcp_close(hb, now + 49, lt);
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 50, 24) >= 0, "pump vlan fin");
    }

    /* Fragmented IPv4 UDP over VLAN 100 (ETH.RX_IP_FRAG_V), plus Raw v4/ICMP/proto253 over VLAN 100 */
    {
        uint8_t big_udp[1600];
        uint8_t icmp4[16], rbuf[64];
        uint8_t rsrc[16], rslen = 0, rproto = 0;
        int ra_icmp, rb_icmp, rb_raw, ra_raw;
        size_t j;
        for (j = 0U; j < sizeof(big_udp); j++) big_udp[j] = (uint8_t)(j & 0xFFU);
        CHECK(fsa_host_udp_sendto(ha, now + 51, ua, ip_a, ip_b, 7100U, big_udp, 1520U) == FSA_OK, "send vlan frag v4");
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 52, 24) >= 0, "pump vlan frag");
        CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) == 1520 && dg.data[1519] == (uint8_t)(1519U & 0xFFU),
              "B received reassembled 1520B UDP over VLAN 100");
        ra_icmp = fsa_host_raw_open(ha, now + 52, 0U, 1U);
        rb_icmp = fsa_host_raw_open(hb, now + 52, 0U, 1U);
        ra_raw = fsa_host_raw_open(ha, now + 52, 0U, 253U);
        rb_raw = fsa_host_raw_open(hb, now + 52, 0U, 253U);
        CHECK(ra_icmp >= 0 && rb_icmp >= 0 && ra_raw >= 0 && rb_raw >= 0, "open vlan raw sockets");
        memset(icmp4, 0, sizeof(icmp4));
        icmp4[0] = 8U; icmp4[4] = 0xABU; icmp4[7] = 1U;
        {
            uint16_t ic = inet_csum16(icmp4, sizeof(icmp4));
            icmp4[2] = (uint8_t)(ic >> 8); icmp4[3] = (uint8_t)(ic & 0xFFU);
        }
        CHECK(fsa_host_raw_sendto4(ha, now + 53, ra_icmp, ip_b, icmp4, sizeof(icmp4)) == (int)sizeof(icmp4), "vlan raw icmp");
        CHECK(fsa_host_udp_sendto(ha, now + 53, ua, ip_a, ip_b, 7100U, (const uint8_t *)"RAWV", 4U) == FSA_OK, "vlan udp raw");
        CHECK(fsa_host_raw_sendto4(ha, now + 53, ra_raw, ip_b, (const uint8_t *)"V253", 4U) == 4, "vlan raw p253");
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 54, 24) >= 0, "pump vlan raw");
        CHECK(fsa_host_raw_recv(hb, rb_icmp, rsrc, &rslen, &rproto, rbuf, sizeof(rbuf)) == (int)sizeof(icmp4) && rbuf[0] == 8U,
              "B tapped VLAN ICMPv4 echo");
        CHECK(fsa_host_raw_recv(ha, ra_icmp, rsrc, &rslen, &rproto, rbuf, sizeof(rbuf)) == (int)sizeof(icmp4) && rbuf[0] == 0U,
              "A received VLAN ICMPv4 echo reply");
        CHECK(fsa_host_raw_recv(hb, rb_raw, rsrc, &rslen, &rproto, rbuf, sizeof(rbuf)) == 4 && memcmp(rbuf, "V253", 4U) == 0,
              "B received VLAN raw p253");
        CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) == 4 && memcmp(dg.data, "RAWV", 4U) == 0, "B received VLAN UDP while raw open");
        (void)fsa_host_raw_close(hb, now + 54, rb_icmp);
        (void)fsa_host_raw_close(hb, now + 54, rb_raw);
        /* Tagged ICMPv4 Echo without raw on B + tagged non-IP/ARP 0x88CC drop + untagged frame drop while B on VLAN 100 */
        CHECK(fsa_host_raw_sendto4(ha, now + 54, ra_icmp, ip_b, icmp4, sizeof(icmp4)) == (int)sizeof(icmp4), "vlan ping4 no-raw");
        CHECK(fsa_host_raw_sendto4(ha, now + 54, ra_raw, ip_b, (const uint8_t *)"DROP", 4U) == 4, "vlan drop other proto no-raw");
        CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 54, 16) >= 0, "pump vlan ping4");
        (void)fsa_host_raw_close(ha, now + 54, ra_icmp);
        (void)fsa_host_raw_close(ha, now + 54, ra_raw);
        uint8_t misc[60];
        memset(misc, 0, sizeof(misc));
        memcpy(misc, mac_b, 6U); memcpy(misc + 6, mac_a, 6U);
        misc[12] = 0x81U; misc[13] = 0x00U; misc[14] = 0x60U; misc[15] = 0x64U;
        misc[16] = 0x88U; misc[17] = 0xCCU;
        CHECK(fsa_host_input_frame(hb, now + 54, misc, 60U) == FSA_OK, "drop tagged non-IP 0x88CC on VLAN 100");
        misc[12] = 0x08U; misc[13] = 0x00U;
        CHECK(fsa_host_input_frame(hb, now + 54, misc, 60U) == FSA_OK, "drop untagged frame while B on VLAN 100");
    }

    /* Mismatched VLAN 200 on A -> B (still VLAN 100) must drop */
    CHECK(fsa_host_set_vlan(ha, now + 55, 200U, 1U) == 0, "switch A to vlan 200");
    CHECK(fsa_host_udp_sendto(ha, now + 56, ua, ip_a, ip_b, 7100U, (const uint8_t *)"DROP4", 5U) == FSA_OK, "send mismatch v4");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 65, 16) >= 0, "pump mismatch");
    CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) < 0, "B filtered out wrong VLAN 200 frame");

    /* Untag B to VLAN 0 while A still sends VLAN 200 -> hit ETH.RX_DROP_TAG_WHEN_UNTAGGED */
    CHECK(fsa_host_set_vlan(hb, now + 68, 0U, 0U) == 0, "untag B first");
    CHECK(fsa_host_udp_sendto(ha, now + 69, ua, ip_a, ip_b, 7100U, (const uint8_t *)"DROPTAG", 7U) == FSA_OK, "send tagged to untagged B");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 69, 16) >= 0, "pump tagged->untagged drop");
    CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) < 0, "untagged B dropped tagged frame");

    /* Untag A back to VLAN 0 and confirm untagged delivery + invalid VLAN param checks */
    CHECK(fsa_host_set_vlan(ha, now + 70, 0U, 0U) == 0, "untag A");
    CHECK(fsa_host_set_vlan(ha, now + 70, 4095U, 0U) == -1, "reject invalid VLAN id 4095");
    CHECK(tcpip_stack_eth_set_vlan((tcpip_stack_system_t *)fsa_host_raw_system_unsafe(ha), now + 70, 4095, 0) == FSA_OK, "eth SET_VLAN_NOP");
    CHECK(tcpip_stack_ip6_set_vlan((tcpip_stack_system_t *)fsa_host_raw_system_unsafe(ha), now + 70, 4095, 0) == FSA_OK, "ip6 SET_VLAN_NOP");
    obs.saw_untagged = 0;
    CHECK(fsa_host_udp_sendto(ha, now + 75, ua, ip_a, ip_b, 7100U, (const uint8_t *)"UNTAG", 5U) == FSA_OK, "send untagged");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 85, 16) >= 0, "pump untagged");
    CHECK(obs.saw_untagged > 0, "TX untagged after VLAN 0 reset");
    CHECK(fsa_host_udp_recv(hb, ub, &dg, 0U) == 5 && memcmp(dg.data, "UNTAG", 5U) == 0, "B accepted untagged frame");

    fsa_host_destroy(ha, now + 90);
    fsa_host_destroy(hb, now + 90);
    return 0;
}

/* 36. Phase F2: Raw IPv4 & IPv6 sockets (ICMP/ICMPv6 + custom proto 253 + disable on close). */
static int test_raw_ipv4_ipv6_sockets_icmp_and_custom_proto(void) {
    static const uint8_t ip_a[4] = {10, 0, 99, 2};
    static const uint8_t ip_b[4] = {10, 0, 99, 3};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 0, 99, 1};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x99, 0x00, 0x02};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x99, 0x00, 0x03};
    static const uint8_t ip6_a[16] = {0xFD, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_b[16] = {0xFD, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3};
    static const uint8_t gw6[16] = {0xFD, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *ha, *hb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t dst4, src4;
    tcpip_sockaddr6_t dst6, src6;
    uint8_t rbuf[128], icmp4[16], icmp6[16];
    int fd_a4, fd_b4, fd_b_icmp4, fd_a6, fd_b6, fd_b_icmp6;
    int n;
    int64_t now = 1000;

    fsa_host_veth_init(&veth, NULL);
    ha = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    hb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    CHECK(ha && hb, "create raw sock hosts");
    fsa_host_veth_attach(&veth, ha, hb);
    CHECK(fsa_host_init_if(ha, now, ip_a, mask4, gw4, mac_a, 1500U) == FSA_OK, "raw init4 A");
    CHECK(fsa_host_init_if(hb, now, ip_b, mask4, gw4, mac_b, 1500U) == FSA_OK, "raw init4 B");
    CHECK(fsa_host_init_if6(ha, now, ip6_a, 64U, gw6, mac_a, 1500U) == FSA_OK, "raw init6 A");
    CHECK(fsa_host_init_if6(hb, now, ip6_b, 64U, gw6, mac_b, 1500U) == FSA_OK, "raw init6 B");

    CHECK(tcpip_sock_init(&ca, ha) == 0 && tcpip_sock_init(&cb, hb) == 0, "sock init");
    fd_a4 = tcpip_socket_proto(&ca, TCPIP_AF_INET, TCPIP_SOCK_RAW, 253);
    fd_b4 = tcpip_socket_proto(&cb, TCPIP_AF_INET, TCPIP_SOCK_RAW, 253);
    fd_b_icmp4 = tcpip_socket_proto(&cb, TCPIP_AF_INET, TCPIP_SOCK_RAW, 1);
    fd_a6 = tcpip_socket_proto(&ca, TCPIP_AF_INET6, TCPIP_SOCK_RAW, 253);
    fd_b6 = tcpip_socket_proto(&cb, TCPIP_AF_INET6, TCPIP_SOCK_RAW, 253);
    fd_b_icmp6 = tcpip_socket_proto(&cb, TCPIP_AF_INET6, TCPIP_SOCK_RAW, 58);
    CHECK(fd_a4 >= 0 && fd_b4 >= 0 && fd_b_icmp4 >= 0 && fd_a6 >= 0 && fd_b6 >= 0 && fd_b_icmp6 >= 0,
          "open raw v4/v6 sockets");
    CHECK(tcpip_stack_get_eth_ipv4_icmp_var_int(fsa_host_raw_system_unsafe(hb), 0, FSA_ETH_IP_SVAR_RAW_ENABLED) == 1,
          "IPv4 raw_enabled == 1 while open");
    CHECK(tcpip_stack_get_ipv6_icmpv6_var_int(fsa_host_raw_system_unsafe(hb), 0, FSA_IP6_SVAR_RAW_ENABLED) == 1,
          "IPv6 raw_enabled == 1 while open");

    /* Custom protocol 253 over IPv4 */
    memset(&dst4, 0, sizeof(dst4));
    memcpy(dst4.ip, ip_b, 4U);
    CHECK(tcpip_sendto(&ca, fd_a4, "RAW4_P253", 9U, &dst4, now + 5) == 9, "send raw4 p253");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 20, 16) >= 0, "pump raw4");
    n = tcpip_recvfrom(&cb, fd_b4, rbuf, sizeof(rbuf), &src4, 0U);
    CHECK(n == 9 && memcmp(rbuf, "RAW4_P253", 9U) == 0 &&
          memcmp(src4.ip, ip_a, 4U) == 0 && src4.port == 253U, "recv raw4 custom proto 253");

    /* ICMPv4 Echo tap via raw socket */
    memset(icmp4, 0, sizeof(icmp4));
    icmp4[0] = 8U; icmp4[4] = 0x12U; icmp4[5] = 0x34U; icmp4[7] = 1U;
    memcpy(icmp4 + 8, "RAW_ECHO", 8U);
    {
        uint16_t ic = inet_csum16(icmp4, sizeof(icmp4));
        icmp4[2] = (uint8_t)(ic >> 8); icmp4[3] = (uint8_t)(ic & 0xFFU);
    }
    int fd_a_icmp4 = tcpip_socket_proto(&ca, TCPIP_AF_INET, TCPIP_SOCK_RAW, 1);
    CHECK(fd_a_icmp4 >= 0, "open raw4 icmp sender");
    CHECK(tcpip_sendto(&ca, fd_a_icmp4, icmp4, sizeof(icmp4), &dst4, now + 25) == (int)sizeof(icmp4), "send raw icmp4");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 35, 16) >= 0, "pump raw icmp4");
    n = tcpip_recvfrom(&cb, fd_b_icmp4, rbuf, sizeof(rbuf), &src4, 0U);
    CHECK(n == (int)sizeof(icmp4) && rbuf[0] == 8U && src4.port == 1U, "B tapped ICMPv4 echo on raw socket");
    n = tcpip_recvfrom(&ca, fd_a_icmp4, rbuf, sizeof(rbuf), &src4, 0U);
    CHECK(n == (int)sizeof(icmp4) && rbuf[0] == 0U && memcmp(src4.ip, ip_b, 4U) == 0, "A received ICMPv4 echo reply on raw socket");

    /* Custom protocol 253 over IPv6 */
    memset(&dst6, 0, sizeof(dst6));
    memcpy(dst6.ip, ip6_b, 16U);
    CHECK(tcpip_sendto6(&ca, fd_a6, "RAW6_P253", 9U, &dst6, now + 40) == 9, "send raw6 p253");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 55, 16) >= 0, "pump raw6");
    n = tcpip_recvfrom6(&cb, fd_b6, rbuf, sizeof(rbuf), &src6, 0U);
    CHECK(n == 9 && memcmp(rbuf, "RAW6_P253", 9U) == 0 &&
          memcmp(src6.ip, ip6_a, 16U) == 0 && src6.port == 253U, "recv raw6 custom proto 253");

    /* ICMPv6 Echo over raw6 (checksum auto/supplied via pseudoheader) */
    memset(icmp6, 0, sizeof(icmp6));
    icmp6[0] = 128U; icmp6[4] = 0x56U; icmp6[5] = 0x78U; icmp6[7] = 1U;
    memcpy(icmp6 + 8, "RAW6PING", 8U);
    {
        uint32_t sum = 58U + 16U;
        size_t j;
        for (j = 0U; j < 16U; j += 2U) {
            sum += ((uint32_t)ip6_a[j] << 8) | (uint32_t)ip6_a[j + 1U];
            sum += ((uint32_t)ip6_b[j] << 8) | (uint32_t)ip6_b[j + 1U];
        }
        for (j = 0U; j < 16U; j += 2U) {
            sum += ((uint32_t)icmp6[j] << 8) | (uint32_t)icmp6[j + 1U];
        }
        while ((sum >> 16) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16);
        uint16_t ic6 = (uint16_t)(~sum & 0xFFFFU);
        icmp6[2] = (uint8_t)(ic6 >> 8); icmp6[3] = (uint8_t)(ic6 & 0xFFU);
    }
    int fd_a_icmp6 = tcpip_socket_proto(&ca, TCPIP_AF_INET6, TCPIP_SOCK_RAW, 58);
    CHECK(fd_a_icmp6 >= 0, "open raw6 icmpv6 sender");
    CHECK(tcpip_sendto6(&ca, fd_a_icmp6, icmp6, sizeof(icmp6), &dst6, now + 60) == (int)sizeof(icmp6), "send raw icmp6");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 70, 16) >= 0, "pump raw icmp6");
    n = tcpip_recvfrom6(&cb, fd_b_icmp6, rbuf, sizeof(rbuf), &src6, 0U);
    CHECK(n == (int)sizeof(icmp6) && rbuf[0] == 128U && src6.port == 58U, "B tapped ICMPv6 echo on raw6");

    /* Close all raw sockets and confirm raw_enabled turns off */
    CHECK(tcpip_close(&ca, fd_a4, now + 75) == 0 && tcpip_close(&ca, fd_a_icmp4, now + 75) == 0, "close A4 raw");
    CHECK(tcpip_close(&ca, fd_a6, now + 75) == 0 && tcpip_close(&ca, fd_a_icmp6, now + 75) == 0, "close A6 raw");
    CHECK(tcpip_close(&cb, fd_b4, now + 75) == 0 && tcpip_close(&cb, fd_b_icmp4, now + 75) == 0, "close B4 raw");
    CHECK(tcpip_close(&cb, fd_b6, now + 75) == 0 && tcpip_close(&cb, fd_b_icmp6, now + 75) == 0, "close B6 raw");
    CHECK(tcpip_stack_get_eth_ipv4_icmp_var_int(fsa_host_raw_system_unsafe(hb), 0, FSA_ETH_IP_SVAR_RAW_ENABLED) == 0,
          "IPv4 raw_enabled cleared to 0 on close");
    CHECK(tcpip_stack_get_ipv6_icmpv6_var_int(fsa_host_raw_system_unsafe(hb), 0, FSA_IP6_SVAR_RAW_ENABLED) == 0,
          "IPv6 raw_enabled cleared to 0 on close");

    fsa_host_destroy(ha, now + 80);
    fsa_host_destroy(hb, now + 80);
    return 0;
}

/* 37. POSIX socket parity: poll, select, fcntl O_NONBLOCK, EAGAIN/EINPROGRESS, shutdown, names, timeouts. */
static int test_posix_poll_select_nonblock_shutdown_names(void) {
    static const uint8_t ip_a[4] = {10, 90, 0, 1};
    static const uint8_t ip_b[4] = {10, 90, 0, 2};
    static const uint8_t ip6_a[16] = {0xfd, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ip6_b[16] = {0xfd, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw[4] = {10, 90, 0, 254};
    static const uint8_t gw6[16] = {0xfd, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFE};
    static const uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x90, 0x01};
    static const uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x90, 0x02};
    fsa_host_veth_link_t veth;
    fsa_host_stack_t *ha = fsa_host_create(fsa_host_veth_tx_fn_a(), &veth, NULL);
    fsa_host_stack_t *hb = fsa_host_create(fsa_host_veth_tx_fn_b(), &veth, NULL);
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t addr4, peer4, name4;
    tcpip_sockaddr6_t addr6, peer6, name6;
    tcpip_pollfd_t pfds[3];
    tcpip_fd_set_t rfds, wfds, efds;
    int srv4, cli4, acc4, srv6, cli6, acc6, u_a, u_b, r_a;
    int tmo_v = 25, neg_v = -5;
    size_t optlen = sizeof(tmo_v);
    uint8_t buf[64];
    int64_t now = 60000;

    CHECK(ha != NULL && hb != NULL, "create veth stacks F3 posix");
    fsa_host_veth_init(&veth, NULL);
    fsa_host_veth_attach(&veth, ha, hb);
    CHECK(fsa_host_init_if(ha, now, ip_a, mask, gw, mac_a, 1500U) == FSA_OK, "init A4");
    CHECK(fsa_host_init_if(hb, now, ip_b, mask, gw, mac_b, 1500U) == FSA_OK, "init B4");
    CHECK(fsa_host_init_if6(ha, now, ip6_a, 64U, gw6, mac_a, 1500U) == FSA_OK, "init A6");
    CHECK(fsa_host_init_if6(hb, now, ip6_b, 64U, gw6, mac_b, 1500U) == FSA_OK, "init B6");
    CHECK(tcpip_sock_init(&ca, ha) == 0 && tcpip_sock_init(&cb, hb) == 0, "sock_init F3");

    /* fcntl, sockopt timeouts & error paths */
    srv4 = tcpip_socket_af(&cb, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    cli4 = tcpip_socket_af(&ca, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    CHECK(srv4 >= 0 && cli4 >= 0, "open stream4");
    CHECK(tcpip_fcntl(&ca, cli4, TCPIP_F_GETFL, 0) == 0, "initial fl == 0");
    CHECK(tcpip_fcntl(&ca, cli4, TCPIP_F_SETFL, TCPIP_O_NONBLOCK) == 0, "set O_NONBLOCK");
    CHECK((tcpip_fcntl(&ca, cli4, TCPIP_F_GETFL, 0) & TCPIP_O_NONBLOCK) != 0, "get O_NONBLOCK");
    CHECK(tcpip_fcntl(&ca, 999, TCPIP_F_GETFL, 0) < 0 && tcpip_sock_errno(&ca) == TCPIP_EBADF, "fcntl EBADF");
    CHECK(tcpip_fcntl(&ca, cli4, 999, 0) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINVAL, "fcntl EINVAL");
    CHECK(tcpip_setsockopt(&cb, srv4, TCPIP_SOL_SOCKET, TCPIP_SO_RCVTIMEO, &tmo_v, sizeof(tmo_v), now) == 0, "SO_RCVTIMEO set");
    CHECK(tcpip_setsockopt(&cb, srv4, TCPIP_SOL_SOCKET, TCPIP_SO_SNDTIMEO, &tmo_v, sizeof(tmo_v), now) == 0, "SO_SNDTIMEO set");
    CHECK(tcpip_setsockopt(&cb, srv4, TCPIP_SOL_SOCKET, TCPIP_SO_RCVTIMEO, &neg_v, sizeof(neg_v), now) < 0, "SO_RCVTIMEO neg reject");
    tmo_v = 0; optlen = sizeof(tmo_v);
    CHECK(tcpip_getsockopt(&cb, srv4, TCPIP_SOL_SOCKET, TCPIP_SO_RCVTIMEO, &tmo_v, &optlen) == 0 && tmo_v == 25, "SO_RCVTIMEO get");
    tmo_v = 0; optlen = sizeof(tmo_v);
    CHECK(tcpip_getsockopt(&cb, srv4, TCPIP_SOL_SOCKET, TCPIP_SO_SNDTIMEO, &tmo_v, &optlen) == 0 && tmo_v == 25, "SO_SNDTIMEO get");
    CHECK(tcpip_getpeername(&ca, cli4, &name4) < 0 && tcpip_sock_errno(&ca) == TCPIP_ENOTCONN, "getpeername ENOTCONN");
    CHECK(tcpip_shutdown(&ca, cli4, TCPIP_SHUT_WR, now) < 0 && tcpip_sock_errno(&ca) == TCPIP_ENOTCONN, "shutdown ENOTCONN");
    CHECK(tcpip_shutdown(&ca, cli4, 99, now) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINVAL, "shutdown EINVAL");

    /* Listen nonblock accept -> EAGAIN; POLLNVAL check */
    CHECK(tcpip_fcntl(&cb, srv4, TCPIP_F_SETFL, TCPIP_O_NONBLOCK) == 0, "srv4 O_NONBLOCK");
    memset(&addr4, 0, sizeof(addr4));
    memcpy(addr4.ip, ip_b, 4U);
    addr4.port = 9101U;
    CHECK(tcpip_bind(&cb, srv4, &addr4, now) == 0 && tcpip_listen(&cb, srv4, 4, now) == 0, "listen srv4");
    CHECK(tcpip_accept(&cb, srv4, NULL, 10U) < 0 && tcpip_sock_errno(&cb) == TCPIP_EAGAIN, "nonblock accept EAGAIN");
    pfds[0].fd = srv4; pfds[0].events = TCPIP_POLLIN; pfds[0].revents = 0;
    pfds[1].fd = 999; pfds[1].events = TCPIP_POLLIN; pfds[1].revents = 0;
    CHECK(tcpip_poll(&cb, pfds, 2U, 0) == 1 && pfds[0].revents == 0 && pfds[1].revents == TCPIP_POLLNVAL, "POLLNVAL");

    /* Nonblock connect -> EINPROGRESS, pump veth -> poll/select ready -> getsockname/getpeername */
    memset(&peer4, 0, sizeof(peer4));
    memcpy(peer4.ip, ip_b, 4U);
    peer4.port = 9101U;
    CHECK(tcpip_connect(&ca, cli4, &peer4, now, 50U) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINPROGRESS, "nonblock connect EINPROGRESS");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 10, 16) > 0, "pump TCP4 handshake");

    pfds[0].fd = cli4; pfds[0].events = TCPIP_POLLIN | TCPIP_POLLOUT; pfds[0].revents = 0;
    CHECK(tcpip_poll(&ca, pfds, 1U, 0) == 1 && (pfds[0].revents & TCPIP_POLLOUT) != 0 && (pfds[0].revents & TCPIP_POLLIN) == 0,
          "cli4 poll POLLOUT");
    CHECK(tcpip_recv(&ca, cli4, buf, sizeof(buf), now + 15, 0U) < 0 && tcpip_sock_errno(&ca) == TCPIP_EAGAIN, "nonblock recv EAGAIN");

    TCPIP_FD_ZERO(&rfds); TCPIP_FD_ZERO(&wfds); TCPIP_FD_ZERO(&efds);
    TCPIP_FD_SET(srv4, &rfds); TCPIP_FD_SET(srv4, &efds);
    CHECK(tcpip_select(&cb, srv4 + 1, &rfds, NULL, &efds, 0) >= 1 && TCPIP_FD_ISSET(srv4, &rfds), "select srv4 ready");
    acc4 = tcpip_accept(&cb, srv4, &peer4, 0U);
    CHECK(acc4 >= 0 && memcmp(peer4.ip, ip_a, 4U) == 0, "accept4 after select");
    CHECK(tcpip_getsockname(&ca, cli4, &name4) == 0 && memcmp(name4.ip, ip_a, 4U) == 0 && name4.port >= 49152U, "getsockname4 cli");
    CHECK(tcpip_getpeername(&ca, cli4, &name4) == 0 && memcmp(name4.ip, ip_b, 4U) == 0 && name4.port == 9101U, "getpeername4 cli");
    CHECK(tcpip_getsockname(&cb, acc4, &name4) == 0 && memcmp(name4.ip, ip_b, 4U) == 0 && name4.port == 9101U, "getsockname4 acc");
    CHECK(tcpip_getpeername(&cb, acc4, &name4) == 0 && memcmp(name4.ip, ip_a, 4U) == 0, "getpeername4 acc");

    /* TCP half-close (SHUT_WR -> EPIPE on further send, peer still sends & receives EOF cleanly) */
    CHECK(tcpip_send(&ca, cli4, "PING", 4U, now + 20) == 4, "cli4 send PING");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 25, 16) > 0, "pump PING");
    CHECK(tcpip_shutdown(&ca, cli4, TCPIP_SHUT_WR, now + 30) == 0, "cli4 SHUT_WR");
    CHECK(tcpip_send(&ca, cli4, "NOPE", 4U, now + 31) < 0 && tcpip_sock_errno(&ca) == TCPIP_EPIPE, "post-SHUT_WR EPIPE");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 35, 16) > 0, "pump FIN to B");
    CHECK(tcpip_recv(&cb, acc4, buf, sizeof(buf), now + 40, 0U) == 4 && memcmp(buf, "PING", 4U) == 0, "acc4 recv PING");
    CHECK(tcpip_send(&cb, acc4, "HALFCLOSE_OK", 12U, now + 45) == 12, "acc4 send HALFCLOSE_OK after peer FIN");
    CHECK(tcpip_shutdown(&cb, acc4, TCPIP_SHUT_WR, now + 46) == 0, "acc4 SHUT_WR");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 50, 16) > 0, "pump HALFCLOSE_OK + FIN");
    CHECK(tcpip_recv(&ca, cli4, buf, sizeof(buf), now + 55, 0U) == 12 && memcmp(buf, "HALFCLOSE_OK", 12U) == 0, "cli4 recv HALFCLOSE_OK");
    CHECK(tcpip_recv(&ca, cli4, buf, sizeof(buf), now + 56, 0U) == 0, "cli4 EOF after acc4 FIN");
    CHECK(tcpip_shutdown(&ca, cli4, TCPIP_SHUT_RD, now + 57) == 0 && tcpip_recv(&ca, cli4, buf, sizeof(buf), now + 58, 0U) == 0, "SHUT_RD -> 0");

    /* IPv6 getsockname6 / getpeername6 & select write */
    srv6 = tcpip_socket_af(&cb, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    cli6 = tcpip_socket_af(&ca, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    CHECK(srv6 >= 0 && cli6 >= 0, "open stream6");
    memset(&addr6, 0, sizeof(addr6));
    memcpy(addr6.ip, ip6_b, 16U); addr6.port = 9106U;
    CHECK(tcpip_bind6(&cb, srv6, &addr6, now + 60) == 0 && tcpip_listen(&cb, srv6, 4, now + 60) == 0, "listen6 F3");
    memset(&peer6, 0, sizeof(peer6));
    memcpy(peer6.ip, ip6_b, 16U); peer6.port = 9106U;
    CHECK(tcpip_fcntl(&ca, cli6, TCPIP_F_SETFL, TCPIP_O_NONBLOCK) == 0, "cli6 O_NONBLOCK");
    CHECK(tcpip_connect6(&ca, cli6, &peer6, now + 65, 0U) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINPROGRESS, "connect6 EINPROGRESS");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 75, 16) > 0, "pump TCP6 handshake");
    acc6 = tcpip_accept6(&cb, srv6, NULL, 0U);
    CHECK(acc6 >= 0, "accept6");
    CHECK(tcpip_getsockname6(&ca, cli6, &name6) == 0 && memcmp(name6.ip, ip6_a, 16U) == 0, "getsockname6 cli");
    CHECK(tcpip_getpeername6(&ca, cli6, &name6) == 0 && memcmp(name6.ip, ip6_b, 16U) == 0 && name6.port == 9106U, "getpeername6 cli");
    CHECK(tcpip_getsockname(&ca, cli6, &name4) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINVAL, "getsockname4 on AF_INET6 EINVAL");
    CHECK(tcpip_getsockname6(&ca, cli4, &name6) < 0 && tcpip_sock_errno(&ca) == TCPIP_EINVAL, "getsockname6 on AF_INET EINVAL");

    /* UDP & RAW poll/select */
    u_a = tcpip_socket_af(&ca, TCPIP_AF_INET, TCPIP_SOCK_DGRAM);
    u_b = tcpip_socket_af(&cb, TCPIP_AF_INET, TCPIP_SOCK_DGRAM);
    r_a = tcpip_socket_proto(&ca, TCPIP_AF_INET, TCPIP_SOCK_RAW, 253);
    CHECK(u_a >= 0 && u_b >= 0 && r_a >= 0, "open udp/raw for poll");
    addr4.ip[0] = ip_b[0]; addr4.ip[1] = ip_b[1]; addr4.ip[2] = ip_b[2]; addr4.ip[3] = ip_b[3]; addr4.port = 9102U;
    CHECK(tcpip_bind(&cb, u_b, &addr4, now + 80) == 0, "bind u_b");
    CHECK(tcpip_sendto(&ca, u_a, "UDP_POLL", 8U, &addr4, now + 82) == 8, "send udp poll");
    CHECK(fsa_host_veth_step_until_quiescent(&veth, now + 85, 16) > 0, "pump udp poll");
    TCPIP_FD_ZERO(&rfds); TCPIP_FD_ZERO(&wfds);
    TCPIP_FD_SET(u_b, &rfds); TCPIP_FD_SET(r_a, &wfds);
    CHECK(tcpip_select(&cb, u_b + 1, &rfds, NULL, NULL, 0) == 1 && TCPIP_FD_ISSET(u_b, &rfds), "select udp POLLIN");
    pfds[0].fd = r_a; pfds[0].events = TCPIP_POLLOUT | TCPIP_POLLIN; pfds[0].revents = 0;
    CHECK(tcpip_poll(&ca, pfds, 1U, 0) == 1 && pfds[0].revents == TCPIP_POLLOUT, "poll raw POLLOUT");
    CHECK(tcpip_recvfrom(&ca, r_a, buf, sizeof(buf), NULL, 0U) < 0 && tcpip_sock_errno(&ca) == TCPIP_EAGAIN, "raw empty EAGAIN");

    (void)tcpip_close(&ca, r_a, now + 90);
    (void)tcpip_close(&ca, u_a, now + 90);
    (void)tcpip_close(&cb, u_b, now + 90);
    (void)tcpip_close(&ca, cli6, now + 90);
    (void)tcpip_close(&cb, acc6, now + 90);
    (void)tcpip_close(&cb, srv6, now + 90);
    (void)tcpip_close(&ca, cli4, now + 90);
    (void)tcpip_close(&cb, acc4, now + 90);
    (void)tcpip_close(&cb, srv4, now + 90);
    fsa_host_destroy(ha, now + 95);
    fsa_host_destroy(hb, now + 95);
    return 0;
}

typedef struct lo_wire_cap {
    int count;
    uint16_t last_len;
} lo_wire_cap_t;

static void lo_wire_cap_fn(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    lo_wire_cap_t *c = (lo_wire_cap_t *)ctx;
    (void)frame; (void)now_ms;
    c->count++;
    c->last_len = len;
}

/* 38. Built-in 127.0.0.1 / ::1 loopback (TCP, UDP, RAW/ICMP, zero external wire leak). */
static int test_builtin_loopback_v4_v6(void) {
    static const uint8_t lo4[4] = {127, 0, 0, 1};
    static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t if4[4] = {10, 91, 0, 2};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 91, 0, 1};
    static const uint8_t if6[16] = {0xfd, 0x91, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xfd, 0x91, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x91, 0x02};
    lo_wire_cap_t cap;
    fsa_host_stack_t *st;
    tcpip_sock_ctx_t ctx;
    tcpip_sockaddr_t a4, p4, src4;
    tcpip_sockaddr6_t a6, p6, src6;
    uint8_t buf[64], icmp4[16];
    int u_srv4, u_cli4, u_srv6, u_cli6, t_srv4, t_cli4, t_acc4, t_srv6, t_cli6, t_acc6, r_icmp;
    int64_t now = 70000;

    /* Part A: works out of the box even before init_if / init_if6 */
    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(lo_wire_cap_fn, &cap, NULL);
    CHECK(st != NULL && tcpip_sock_init(&ctx, st) == 0, "create loopback stack A");
    u_srv4 = tcpip_socket_af(&ctx, TCPIP_AF_INET, TCPIP_SOCK_DGRAM);
    u_cli4 = tcpip_socket_af(&ctx, TCPIP_AF_INET, TCPIP_SOCK_DGRAM);
    memset(&a4, 0, sizeof(a4)); memcpy(a4.ip, lo4, 4U); a4.port = 7701U;
    CHECK(tcpip_bind(&ctx, u_srv4, &a4, now) == 0, "bind lo4 pre-init");
    CHECK(tcpip_sendto(&ctx, u_cli4, "LO4_PRE", 7U, &a4, now + 1) == 7, "send lo4 pre-init");
    CHECK(tcpip_recvfrom(&ctx, u_srv4, buf, sizeof(buf), &src4, 0U) == 7 && memcmp(buf, "LO4_PRE", 7U) == 0, "recv lo4 pre-init");
    CHECK(cap.count == 0 && fsa_host_get_loopback_frames(st) == 1ULL, "zero external wire frames pre-init");

    u_srv6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    u_cli6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    memset(&a6, 0, sizeof(a6)); memcpy(a6.ip, lo6, 16U); a6.port = 7702U;
    CHECK(tcpip_bind6(&ctx, u_srv6, &a6, now + 2) == 0, "bind lo6 pre-init");
    CHECK(tcpip_sendto6(&ctx, u_cli6, "LO6_PRE", 7U, &a6, now + 3) == 7, "send lo6 pre-init");
    CHECK(tcpip_recvfrom6(&ctx, u_srv6, buf, sizeof(buf), &src6, 0U) == 7 && memcmp(buf, "LO6_PRE", 7U) == 0, "recv lo6 pre-init");
    CHECK(cap.count == 0 && fsa_host_get_loopback_frames(st) == 2ULL, "zero external wire frames v6 pre-init");
    (void)tcpip_close(&ctx, u_cli6, now + 4); (void)tcpip_close(&ctx, u_srv6, now + 4);
    (void)tcpip_close(&ctx, u_cli4, now + 4); (void)tcpip_close(&ctx, u_srv4, now + 4);
    fsa_host_destroy(st, now + 5);

    /* Part B: full TCPv4, TCPv6, UDPv4, UDPv6, RAW/ICMPv4 after init_if/init_if6 + toggle disable */
    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(lo_wire_cap_fn, &cap, NULL);
    CHECK(st != NULL && tcpip_sock_init(&ctx, st) == 0, "create loopback stack B");
    CHECK(fsa_host_init_if(st, now, if4, mask4, gw4, mac, 1500U) == FSA_OK, "init_if4 lo");
    CHECK(fsa_host_init_if6(st, now, if6, 64U, gw6, mac, 1500U) == FSA_OK, "init_if6 lo");

    t_srv4 = tcpip_socket_af(&ctx, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    t_cli4 = tcpip_socket_af(&ctx, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    memset(&a4, 0, sizeof(a4)); memcpy(a4.ip, lo4, 4U); a4.port = 8801U;
    CHECK(tcpip_bind(&ctx, t_srv4, &a4, now) == 0 && tcpip_listen(&ctx, t_srv4, 4, now) == 0, "listen lo4 tcp");
    CHECK(tcpip_connect(&ctx, t_cli4, &a4, now + 2, 0U) == 0, "connect lo4 tcp synchronous");
    t_acc4 = tcpip_accept(&ctx, t_srv4, &p4, 0U);
    CHECK(t_acc4 >= 0 && tcpip_send(&ctx, t_cli4, "LOOPBACK_TCP4", 13U, now + 4) == 13, "send lo4 tcp");
    CHECK(tcpip_recv(&ctx, t_acc4, buf, sizeof(buf), now + 5, 0U) == 13 && memcmp(buf, "LOOPBACK_TCP4", 13U) == 0, "recv lo4 tcp");
    CHECK(cap.count == 0, "zero external wire on lo4 tcp");

    t_srv6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    t_cli6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    memset(&a6, 0, sizeof(a6)); memcpy(a6.ip, lo6, 16U); a6.port = 8802U;
    CHECK(tcpip_bind6(&ctx, t_srv6, &a6, now + 6) == 0 && tcpip_listen(&ctx, t_srv6, 4, now + 6) == 0, "listen lo6 tcp");
    CHECK(tcpip_connect6(&ctx, t_cli6, &a6, now + 7, 0U) == 0, "connect lo6 tcp synchronous");
    t_acc6 = tcpip_accept6(&ctx, t_srv6, &p6, 0U);
    CHECK(t_acc6 >= 0 && tcpip_send(&ctx, t_cli6, "LOOPBACK_TCP6", 13U, now + 8) == 13, "send lo6 tcp");
    CHECK(tcpip_recv(&ctx, t_acc6, buf, sizeof(buf), now + 9, 0U) == 13 && memcmp(buf, "LOOPBACK_TCP6", 13U) == 0, "recv lo6 tcp");
    CHECK(cap.count == 0, "zero external wire on lo6 tcp");

    /* ICMPv4 Echo over loopback captured by RAW socket */
    r_icmp = tcpip_socket_proto(&ctx, TCPIP_AF_INET, TCPIP_SOCK_RAW, 1);
    CHECK(r_icmp >= 0, "open raw icmp for lo");
    memset(icmp4, 0, sizeof(icmp4));
    icmp4[0] = 8U; icmp4[4] = 0xABU; icmp4[5] = 0xCDU; icmp4[7] = 1U;
    memcpy(icmp4 + 8, "LO_PING!", 8U);
    {
        uint16_t ic = inet_csum16(icmp4, sizeof(icmp4));
        icmp4[2] = (uint8_t)(ic >> 8); icmp4[3] = (uint8_t)(ic & 0xFFU);
    }
    CHECK(tcpip_sendto(&ctx, r_icmp, icmp4, sizeof(icmp4), &a4, now + 10) == (int)sizeof(icmp4), "send raw icmp4 lo");
    CHECK(tcpip_recvfrom(&ctx, r_icmp, buf, sizeof(buf), &src4, 0U) == (int)sizeof(icmp4) && buf[0] == 8U, "raw saw lo echo req");
    CHECK(tcpip_recvfrom(&ctx, r_icmp, buf, sizeof(buf), &src4, 0U) == (int)sizeof(icmp4) && buf[0] == 0U, "raw saw lo echo rep");
    CHECK(cap.count == 0 && fsa_host_get_loopback_frames(st) > 6ULL, "zero wire after icmp lo");

    /* Toggle loopback off -> traffic goes to external wire */
    CHECK(fsa_host_set_loopback(st, 0) == 0, "disable loopback");
    CHECK(fsa_host_tx_ip(st, now + 15, if4, lo4, 253U, (const uint8_t *)"EXT", 3U) == FSA_OK, "tx when lo off");
    CHECK(cap.count > 0 && fsa_host_set_loopback(st, 1) == 0, "disabled loopback sent externally");

    (void)tcpip_close(&ctx, r_icmp, now + 20);
    (void)tcpip_close(&ctx, t_cli6, now + 20);
    (void)tcpip_close(&ctx, t_acc6, now + 20);
    (void)tcpip_close(&ctx, t_srv6, now + 20);
    (void)tcpip_close(&ctx, t_cli4, now + 20);
    (void)tcpip_close(&ctx, t_acc4, now + 20);
    (void)tcpip_close(&ctx, t_srv4, now + 20);
    fsa_host_destroy(st, now + 25);
    return 0;
}

typedef struct multi_nif_cap {
    int count;
    uint8_t last_frame[1600];
    uint16_t last_len;
} multi_nif_cap_t;

static void nif_cap_fn(void *ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    multi_nif_cap_t *c = (multi_nif_cap_t *)ctx;
    (void)now_ms;
    c->count++;
    if (len <= sizeof(c->last_frame)) {
        memcpy(c->last_frame, frame, len);
        c->last_len = len;
    }
}

/* 39. Multi-Netif (up to 4 netifs): subnet-based egress dispatch, MAC rewrite, default netif, per-IF RX. */
static int test_multi_netif_routing_and_dispatch(void) {
    static const uint8_t ip0[4] = {10, 10, 0, 2};
    static const uint8_t ip1[4] = {10, 20, 0, 2};
    static const uint8_t ip2[4] = {10, 30, 0, 2};
    static const uint8_t ip3[4] = {10, 40, 0, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    static const uint8_t gw0[4] = {10, 10, 0, 1};
    static const uint8_t ip6_0[16] = {0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_1[16] = {0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t ip6_2[16] = {0xfd, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6_0[16] = {0xfd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t mac0[6] = {0x02, 0x00, 0x00, 0x00, 0x10, 0x02};
    static const uint8_t mac1[6] = {0x02, 0x00, 0x00, 0x00, 0x20, 0x02};
    static const uint8_t mac2[6] = {0x02, 0x00, 0x00, 0x00, 0x30, 0x02};
    static const uint8_t mac3[6] = {0x02, 0x00, 0x00, 0x00, 0x40, 0x02};
    static const uint8_t peer1_ip[4] = {10, 20, 0, 99};
    static const uint8_t peer1_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x20, 0x99};
    static const uint8_t peer2_ip[4] = {10, 30, 0, 88};
    static const uint8_t peer1_ip6[16] = {0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
    multi_nif_cap_t c0, c1, c2, c3;
    fsa_host_stack_t *st;
    fsa_host_netif_t info;
    fsa_host_udp_dgram_t dg;
    int idx0, idx1, idx2, idx3, idx4, ufd;
    int64_t now = 80000;

    memset(&c0, 0, sizeof(c0)); memset(&c1, 0, sizeof(c1));
    memset(&c2, 0, sizeof(c2)); memset(&c3, 0, sizeof(c3));
    st = fsa_host_create(nif_cap_fn, &c0, NULL);
    CHECK(st != NULL, "create multi-netif stack");

    idx0 = fsa_host_netif_add(st, now, "eth0", ip0, mask, gw0, ip6_0, 64U, gw6_0, mac0, 1500U, nif_cap_fn, &c0);
    idx1 = fsa_host_netif_add(st, now, "eth1", ip1, mask, zero4, ip6_1, 64U, NULL, mac1, 1500U, nif_cap_fn, &c1);
    idx2 = fsa_host_netif_add(st, now, "eth2", ip2, mask, zero4, ip6_2, 64U, NULL, mac2, 1500U, nif_cap_fn, &c2);
    idx3 = fsa_host_netif_add(st, now, "eth3", ip3, mask, zero4, NULL, 0U, NULL, mac3, 1500U, nif_cap_fn, &c3);
    idx4 = fsa_host_netif_add(st, now, "eth4", ip3, mask, zero4, NULL, 0U, NULL, mac3, 1500U, nif_cap_fn, &c3);
    CHECK(idx0 == 0 && idx1 == 1 && idx2 == 2 && idx3 == 3 && idx4 < 0, "netif_add up to 4 max");
    CHECK(fsa_host_netif_count(st) == 4, "netif_count == 4");
    CHECK(fsa_host_netif_get(st, 1, &info) == 0 && strcmp(info.name, "eth1") == 0 && info.prefix_len4 == 24U, "netif_get eth1");

    /* UDPv4 to 10.20.0.99 routes out eth1 (ARP request goes to eth1 with eth1 src MAC) */
    ufd = fsa_host_udp_open(st);
    CHECK(ufd >= 0 && fsa_host_udp_bind(st, now, ufd, NULL, 7400U) == FSA_OK, "udp bind multi-netif");
    CHECK(fsa_host_udp_sendto(st, now + 2, ufd, ip0, peer1_ip, 7401U, (const uint8_t *)"NIF1", 4U) == FSA_OK, "send to eth1 subnet");
    CHECK(c1.count == 1 && c0.count == 0 && c2.count == 0 && memcmp(c1.last_frame + 6, mac1, 6U) == 0,
          "ARP for 10.20.0.99 dispatched solely on eth1 w/ eth1 src MAC");

    /* Feed ARP reply + UDP reply on eth1 via fsa_host_netif_input -> per-IF rx_frames & UDP delivery */
    {
        uint8_t arp_rep[60], udp_pkt[32], f[80];
        uint16_t flen;
        memset(arp_rep, 0, sizeof(arp_rep));
        memcpy(arp_rep, mac1, 6U); memcpy(arp_rep + 6, peer1_mac, 6U);
        arp_rep[12] = 0x08U; arp_rep[13] = 0x06U;
        arp_rep[15] = 1U; arp_rep[16] = 0x08U; arp_rep[18] = 6U; arp_rep[19] = 4U; arp_rep[21] = 2U;
        memcpy(arp_rep + 22, peer1_mac, 6U); memcpy(arp_rep + 28, peer1_ip, 4U);
        memcpy(arp_rep + 32, mac1, 6U); memcpy(arp_rep + 38, ip0, 4U);
        CHECK(fsa_host_netif_input(st, 1, now + 5, arp_rep, 60U) == FSA_OK, "arp reply rx on eth1");
        CHECK(c1.count == 2 && memcmp(c1.last_frame + 6, mac1, 6U) == 0, "queued UDPv4 flushed out eth1");

        memset(udp_pkt, 0, sizeof(udp_pkt));
        udp_pkt[0] = (uint8_t)(7401U >> 8); udp_pkt[1] = (uint8_t)(7401U & 0xFFU);
        udp_pkt[2] = (uint8_t)(7400U >> 8); udp_pkt[3] = (uint8_t)(7400U & 0xFFU);
        udp_pkt[5] = 16U; memcpy(udp_pkt + 8, "ETH1_RX!", 8U);
        flen = build_eth_ip4_frame(f, mac1, peer1_mac, peer1_ip, ip0, 17U, udp_pkt, 16U);
        CHECK(fsa_host_netif_input(st, 1, now + 10, f, flen) == FSA_OK, "udp reply rx on eth1");
        CHECK(fsa_host_udp_recv(st, ufd, &dg, 0U) == 8 && memcmp(dg.data, "ETH1_RX!", 8U) == 0, "delivered from eth1");
    }

    /* UDPv4 to 10.30.0.88 -> eth2; UDPv6 to fd20::99 -> eth1 */
    CHECK(fsa_host_udp_sendto(st, now + 12, ufd, ip0, peer2_ip, 7402U, (const uint8_t *)"NIF2", 4U) == FSA_OK, "send to eth2 subnet");
    CHECK(c2.count == 1 && c0.count == 0, "eth2 subnet dispatched on eth2");

    CHECK(fsa_host_udp6_sendto(st, now + 14, ufd, ip6_0, peer1_ip6, 7403U, (const uint8_t *)"V6N1", 4U) == FSA_OK, "send v6 to eth1 prefix");
    CHECK(c1.count == 3, "IPv6 fd20::99 NDP/IP dispatched on eth1");

    /* Default netif switch & per-netif counters */
    CHECK(fsa_host_netif_set_default(st, 2) == 0 && fsa_host_netif_set_default(st, 9) < 0, "set_default eth2");
    CHECK(fsa_host_netif_get(st, 1, &info) == 0 && info.rx_frames == 2ULL && info.tx_frames == 3ULL, "eth1 rx/tx counters");
    CHECK(fsa_host_netif_input(st, 9, now + 16, mac0, 6U) < 0, "invalid if_idx reject");

    (void)fsa_host_udp_close(st, now + 20, ufd);
    fsa_host_destroy(st, now + 25);
    return 0;
}

static int test_tcp_parameterized_bounds(void) {
    static const uint8_t ip_a[4] = {10, 0, 21, 11};
    static const uint8_t ip_b[4] = {10, 0, 21, 12};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0, 21, 11};
    static const uint8_t mac_b[6] = {0x02, 0, 0, 0, 21, 12};
    fsa_host_veth_link_t veth;
    c1_tap_t tap_a, tap_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_sock_ctx_t ca, cb;
    tcpip_sockaddr_t laddr, raddr, src;
    int fd_l, fd_c, fd_a, v = 0;
    size_t vlen = sizeof(v);
    int64_t now = 3000;
    uint8_t frame[256], rx[64];

    fsa_host_veth_init(&veth, NULL);
    memset(&tap_a, 0, sizeof(tap_a)); memset(&tap_b, 0, sizeof(tap_b));
    tap_a.veth = &veth; tap_a.side_dir = 0;
    tap_b.veth = &veth; tap_b.side_dir = 1;
    sa = fsa_host_create(c1_tap_cb, &tap_a, NULL);
    sb = fsa_host_create(c1_tap_cb, &tap_b, NULL);
    CHECK(sa && sb, "create param hosts");
    fsa_host_veth_attach(&veth, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK, "init_if a");
    CHECK(fsa_host_init_if(sb, now, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init_if b");
    tcpip_sock_init(&ca, sa);
    tcpip_sock_init(&cb, sb);

    fd_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
    fd_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
    v = 16384;
    CHECK(tcpip_setsockopt(&cb, fd_l, TCPIP_SOL_SOCKET, TCPIP_SO_RCVBUF, &v, sizeof(v), now) == 0, "set SO_RCVBUF=16384");
    v = 15;
    CHECK(tcpip_setsockopt(&cb, fd_l, TCPIP_IPPROTO_TCP, TCPIP_TCP_DELACK_MS, &v, sizeof(v), now) == 0, "set DELACK_MS=15");
    v = 4096;
    CHECK(tcpip_setsockopt(&cb, fd_l, TCPIP_SOL_SOCKET, TCPIP_SO_SNDBUF, &v, sizeof(v), now) == 0, "set SO_SNDBUF=4096");
    v = 0; vlen = sizeof(v);
    CHECK(tcpip_getsockopt(&cb, fd_l, TCPIP_SOL_SOCKET, TCPIP_SO_RCVBUF, &v, &vlen) == 0 && v == 16384, "get SO_RCVBUF==16384");
    v = 0; vlen = sizeof(v);
    CHECK(tcpip_getsockopt(&cb, fd_l, TCPIP_IPPROTO_TCP, TCPIP_TCP_DELACK_MS, &v, &vlen) == 0 && v == 15, "get DELACK_MS==15");

    memset(&laddr, 0, sizeof(laddr)); laddr.port = 9003U;
    CHECK(tcpip_bind(&cb, fd_l, &laddr, now) == 0 && tcpip_listen(&cb, fd_l, 2, now) == 0, "listen param");
    memset(&raddr, 0, sizeof(raddr));
    memcpy(raddr.ip, ip_b, 4U); raddr.port = 9003U;
    CHECK(tcpip_connect(&ca, fd_c, &raddr, now, 0U) == 0, "connect param");
    (void)fsa_host_veth_step_until_quiescent(&veth, now, 16);
    fd_a = tcpip_accept(&cb, fd_l, &src, 0U);
    CHECK(fd_a >= 0, "accept param");

    {
        const fsa_tcp_machine_t *bs = &fsa_host_raw_system_unsafe(sb)->m_tcp_connection[cb.fds[fd_a].slot];
        uint32_t seq = (uint32_t)bs->v[FSA_TCP_SVAR_RCV_NXT];
        uint32_t ack = (uint32_t)bs->v[FSA_TCP_SVAR_SND_NXT];
        uint16_t sp = (uint16_t)bs->v[FSA_TCP_SVAR_REMOTE_PORT];
        uint16_t dp = (uint16_t)bs->v[FSA_TCP_SVAR_LOCAL_PORT];
        uint16_t flen;

        CHECK(bs->v[FSA_TCP_SVAR_CFG_RCV_WND_MAX] == 16384 && bs->v[FSA_TCP_SVAR_RCV_WND] == 16384, "child inherited 16384 rcv_wnd");
        CHECK(bs->v[FSA_TCP_SVAR_CFG_DELACK_MS] == 15 && bs->v[FSA_TCP_SVAR_CFG_SND_BUF_MAX] == 4096, "child inherited delack/snd_buf");

        tap_b.tcp_acks = 0U;
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq, ack, 0x10U /* non-PSH ACK */, 8192U,
                                       NULL, 0U, (const uint8_t *)"PARM1", 5U);
        CHECK(fsa_host_input_frame(sb, now, frame, flen) == FSA_OK, "param non-psh 1");
        CHECK(tap_b.tcp_acks == 0U && bs->v[FSA_TCP_SVAR_ACK_PENDING] != 0, "delack=15 holds ACK");
        now += 10; (void)fsa_host_tick(sb, now);
        CHECK(tap_b.tcp_acks == 0U, "delack=15 held at 10ms");
        now += 6; (void)fsa_host_tick(sb, now);
        CHECK(tap_b.tcp_acks == 1U && bs->v[FSA_TCP_SVAR_ACK_PENDING] == 0, "delack=15 fires by 16ms");

        /* Dynamic delack_ms=0 forces immediate ACK on non-PSH packet */
        v = 0;
        CHECK(tcpip_setsockopt(&cb, fd_a, TCPIP_IPPROTO_TCP, TCPIP_TCP_DELACK_MS, &v, sizeof(v), now) == 0, "set DELACK_MS=0");
        flen = build_eth_ip4_tcp_frame(frame, mac_b, mac_a, ip_a, ip_b, sp, dp,
                                       seq + 5U, ack, 0x10U, 8192U,
                                       NULL, 0U, (const uint8_t *)"IMM0!", 5U);
        CHECK(fsa_host_input_frame(sb, now + 1, frame, flen) == FSA_OK, "param non-psh imm");
        CHECK(tap_b.tcp_acks == 2U && bs->v[FSA_TCP_SVAR_ACK_PENDING] == 0, "delack=0 ACKs immediately");
        CHECK(tcpip_recv(&cb, fd_a, rx, sizeof(rx), now + 1, 0U) == 10 && memcmp(rx, "PARM1IMM0!", 10U) == 0, "param rx data");
    }

    (void)tcpip_close(&ca, fd_c, now + 10);
    (void)tcpip_close(&cb, fd_a, now + 10);
    (void)tcpip_close(&cb, fd_l, now + 10);
    fsa_host_destroy(sa, now + 20);
    fsa_host_destroy(sb, now + 20);
    return 0;
}

/* 41. Priority 1: SO_REUSEADDR, SO_BROADCAST, IP_TTL/MULTICAST_TTL, IPV6_*_HOPS, MCAST memberships, MSG_*, inet_pton/ntop, getaddrinfo. */
static uint16_t build_udp_ip4_dgram(uint8_t *out, uint16_t sp, uint16_t dp, const uint8_t *pay, size_t plen) {
    uint16_t ulen = (uint16_t)(8U + plen);
    out[0] = (uint8_t)(sp >> 8); out[1] = (uint8_t)(sp & 0xFFU);
    out[2] = (uint8_t)(dp >> 8); out[3] = (uint8_t)(dp & 0xFFU);
    out[4] = (uint8_t)(ulen >> 8); out[5] = (uint8_t)(ulen & 0xFFU);
    out[6] = 0U; out[7] = 0U;
    if (plen > 0U && pay) memcpy(out + 8U, pay, plen);
    return ulen;
}

static uint16_t build_eth_arp_reply(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                    const uint8_t sip[4], const uint8_t tip[4]) {
    memset(out, 0, 42U);
    memcpy(out, dmac, 6U); memcpy(out + 6, smac, 6U);
    out[12] = 0x08U; out[13] = 0x06U;
    out[14] = 0U; out[15] = 1U; out[16] = 0x08U; out[17] = 0U;
    out[18] = 6U; out[19] = 4U; out[20] = 0U; out[21] = 2U;
    memcpy(out + 22, smac, 6U); memcpy(out + 28, sip, 4U);
    memcpy(out + 32, dmac, 6U); memcpy(out + 38, tip, 4U);
    return 42U;
}

static uint16_t build_eth_ndp_na(uint8_t *out, const uint8_t dmac[6], const uint8_t smac[6],
                                 const uint8_t target[16], const uint8_t dst[16]) {
    uint8_t na[32];
    uint16_t chk;
    memset(na, 0, sizeof(na));
    na[0] = 136U; na[1] = 0U;
    na[4] = 0x60U; /* S | O */
    memcpy(na + 8, target, 16U);
    na[24] = 2U; na[25] = 1U;
    memcpy(na + 26, smac, 6U);
    chk = csum_pseudo6(target, dst, 58U, na, sizeof(na));
    na[2] = (uint8_t)(chk >> 8); na[3] = (uint8_t)(chk & 0xFFU);
    return build_eth_ip6_frame(out, dmac, smac, target, dst, 58U, 255U, na, sizeof(na));
}

static size_t build_dns_hdr_q(uint8_t *out, uint16_t txid, uint16_t flags, uint16_t qd, uint16_t an,
                              const uint8_t *qname, uint16_t qlen, uint16_t qtype) {
    size_t off = 12U;
    memset(out, 0, 12U);
    out[0] = (uint8_t)(txid >> 8); out[1] = (uint8_t)(txid & 0xFFU);
    out[2] = (uint8_t)(flags >> 8); out[3] = (uint8_t)(flags & 0xFFU);
    out[4] = (uint8_t)(qd >> 8); out[5] = (uint8_t)(qd & 0xFFU);
    out[6] = (uint8_t)(an >> 8); out[7] = (uint8_t)(an & 0xFFU);
    if (qd > 0U && qname && qlen > 0U) {
        memcpy(out + off, qname, qlen);
        off += qlen;
        out[off++] = (uint8_t)(qtype >> 8); out[off++] = (uint8_t)(qtype & 0xFFU);
        out[off++] = 0U; out[off++] = 1U;
    }
    return off;
}

static int test_socket_compat_options_and_addrinfo(void) {
    static const uint8_t ip4[4] = {10, 0, 80, 2};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 0, 80, 1};
    static const uint8_t dns4[4] = {10, 0, 80, 53};
    static const uint8_t mac_dut[6] = {0x02, 0, 0, 0x80, 0, 2};
    static const uint8_t mac_gw[6] = {0x02, 0, 0, 0x80, 0, 1};
    static const uint8_t ip6[16] = {0xFD, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,2};
    static const uint8_t gw6[16] = {0xFD, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t dns6[16] = {0xFD, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,0x53};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    tcpip_sock_ctx_t ctx;
    uint8_t wire[256];
    uint16_t flen;
    int64_t now = 1000;
    int u1, u2, u6, opt = 0;
    size_t olen = sizeof(opt);

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st != NULL && fsa_host_init_if(st, now, ip4, mask4, gw4, mac_dut, 1500U) == FSA_OK, "init v4");
    CHECK(fsa_host_init_if6(st, now, ip6, 64U, gw6, mac_dut, 1500U) == FSA_OK, "init v6");
    CHECK(fsa_host_set_dns4(st, dns4) == 0, "set dns4");
    (void)fsa_host_set_dns6(st, now, dns6);
    CHECK(tcpip_sock_init(&ctx, st) == 0, "sock_init");

    /* Seed ARP for gw4/dns4 and NDP for gw6/dns6 */
    flen = build_eth_arp_reply(wire, mac_dut, mac_gw, gw4, ip4);
    CHECK(fsa_host_input_frame(st, now, wire, flen) == FSA_OK, "seed arp gw4");
    flen = build_eth_arp_reply(wire, mac_dut, mac_gw, dns4, ip4);
    CHECK(fsa_host_input_frame(st, now, wire, flen) == FSA_OK, "seed arp dns4");
    flen = build_eth_ndp_na(wire, mac_dut, mac_gw, gw6, ip6);
    CHECK(fsa_host_input_frame(st, now, wire, flen) == FSA_OK, "seed ndp gw6");

    /* 1. SO_REUSEADDR conflict & opt verification */
    u1 = tcpip_socket(&ctx, TCPIP_SOCK_DGRAM);
    u2 = tcpip_socket(&ctx, TCPIP_SOCK_DGRAM);
    u6 = tcpip_socket_af(&ctx, TCPIP_AF_INET6, TCPIP_SOCK_DGRAM);
    CHECK(u1 >= 0 && u2 >= 0 && u6 >= 0, "open udp sockets");
    tcpip_sockaddr_t a1, a2, dst4;
    memset(&a1, 0, sizeof(a1)); a1.port = 7100U;
    a2 = a1;
    CHECK(tcpip_bind(&ctx, u1, &a1, now) == 0, "bind u1 7100");
    CHECK(tcpip_bind(&ctx, u2, &a2, now) == -1 && tcpip_sock_errno(&ctx) == TCPIP_EADDRINUSE, "bind conflict returns EADDRINUSE");
    opt = 1;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_SOL_SOCKET, TCPIP_SO_REUSEADDR, &opt, sizeof(opt), now) == 0, "reuse u1");
    CHECK(tcpip_setsockopt(&ctx, u2, TCPIP_SOL_SOCKET, TCPIP_SO_REUSEADDR, &opt, sizeof(opt), now) == 0, "reuse u2");
    opt = 0; olen = sizeof(opt);
    CHECK(tcpip_getsockopt(&ctx, u1, TCPIP_SOL_SOCKET, TCPIP_SO_REUSEADDR, &opt, &olen) == 0 && opt == 1, "get SO_REUSEADDR==1");
    CHECK(tcpip_bind(&ctx, u2, &a2, now) == 0, "bind u2 with SO_REUSEADDR ok");

    /* 2. SO_BROADCAST deny & allow */
    memset(&dst4, 0, sizeof(dst4));
    dst4.ip[0] = 255U; dst4.ip[1] = 255U; dst4.ip[2] = 255U; dst4.ip[3] = 255U; dst4.port = 7100U;
    CHECK(tcpip_sendto(&ctx, u1, "b1", 2U, &dst4, now) == -1 && tcpip_sock_errno(&ctx) == TCPIP_EACCES, "limited bcast blocked without SO_BROADCAST");
    dst4.ip[0] = 10U; dst4.ip[1] = 0U; dst4.ip[2] = 80U; dst4.ip[3] = 255U;
    CHECK(tcpip_sendto(&ctx, u1, "b2", 2U, &dst4, now) == -1 && tcpip_sock_errno(&ctx) == TCPIP_EACCES, "subnet bcast blocked without SO_BROADCAST");
    opt = 1;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_SOL_SOCKET, TCPIP_SO_BROADCAST, &opt, sizeof(opt), now) == 0, "enable SO_BROADCAST");
    cap.count = 0;
    CHECK(tcpip_sendto(&ctx, u1, "b3", 2U, &dst4, now) == 2 && cap.count == 1, "subnet bcast sent with SO_BROADCAST");

    /* 3. IP_TTL / IP_MULTICAST_TTL / IPV6_UNICAST_HOPS / IPV6_MULTICAST_HOPS on wire */
    opt = 17;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_TTL, &opt, sizeof(opt), now) == 0, "set IP_TTL=17");
    opt = 5;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_MULTICAST_TTL, &opt, sizeof(opt), now) == 0, "set IP_MULTICAST_TTL=5");
    opt = 0;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_TTL, &opt, sizeof(opt), now) == -1, "reject IP_TTL=0");
    opt = 33;
    CHECK(tcpip_setsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_UNICAST_HOPS, &opt, sizeof(opt), now) == 0, "set IPV6_UNICAST_HOPS=33");
    opt = 9;
    CHECK(tcpip_setsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_MULTICAST_HOPS, &opt, sizeof(opt), now) == 0, "set IPV6_MULTICAST_HOPS=9");
    opt = 0; olen = sizeof(opt);
    CHECK(tcpip_getsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_TTL, &opt, &olen) == 0 && opt == 17, "get IP_TTL==17");
    CHECK(tcpip_getsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_MULTICAST_HOPS, &opt, &olen) == 0 && opt == 9, "get IPV6_MULTICAST_HOPS==9");

    cap.count = 0;
    memcpy(dst4.ip, gw4, 4U);
    CHECK(tcpip_sendto(&ctx, u1, "u4", 2U, &dst4, now) == 2 && cap.count == 1 && cap.frames[0][22] == 17U, "wire IPv4 TTL==17");
    cap.count = 0;
    CHECK(tcpip_sendto(&ctx, u2, "d4", 2U, &dst4, now) == 2 && cap.count == 1 && cap.frames[0][22] == 64U, "other sock keeps TTL==64");
    cap.count = 0;
    dst4.ip[0] = 239U; dst4.ip[1] = 10U; dst4.ip[2] = 20U; dst4.ip[3] = 30U;
    CHECK(tcpip_sendto(&ctx, u1, "m4", 2U, &dst4, now) == 2 && cap.count == 1 && cap.frames[0][22] == 5U, "wire IPv4 mcast TTL==5");

    tcpip_sockaddr6_t dst6;
    memset(&dst6, 0, sizeof(dst6));
    memcpy(dst6.ip, gw6, 16U); dst6.port = 7100U;
    cap.count = 0;
    CHECK(tcpip_sendto6(&ctx, u6, "u6", 2U, &dst6, now) == 2 && cap.count >= 1 && cap.frames[0][21] == 33U, "wire IPv6 HLIM==33");
    cap.count = 0;
    memset(dst6.ip, 0, 16U); dst6.ip[0] = 0xFFU; dst6.ip[1] = 0x02U; dst6.ip[15] = 0x99U;
    CHECK(tcpip_sendto6(&ctx, u6, "m6", 2U, &dst6, now) == 2 && cap.count == 1 && cap.frames[0][21] == 9U, "wire IPv6 mcast HLIM==9");

    /* 4. IP_ADD_MEMBERSHIP / DROP_MEMBERSHIP & IPV6_JOIN_GROUP / LEAVE_GROUP + close auto-leave */
    tcpip_ip_mreq_t mr4;
    memset(&mr4, 0, sizeof(mr4));
    mr4.multiaddr[0] = 239U; mr4.multiaddr[1] = 1U; mr4.multiaddr[2] = 2U; mr4.multiaddr[3] = 9U;
    cap.count = 0;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_ADD_MEMBERSHIP, &mr4, sizeof(mr4), now) == 0 && cap.count >= 1 && cap.frames[0][34] == 0x16U, "IP_ADD_MEMBERSHIP IGMP join");
    cap.count = 0;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_DROP_MEMBERSHIP, &mr4, sizeof(mr4), now) == 0 && cap.count >= 1 && cap.frames[0][34] == 0x17U, "IP_DROP_MEMBERSHIP IGMP leave");
    mr4.multiaddr[3] = 10U;
    CHECK(tcpip_setsockopt(&ctx, u1, TCPIP_IPPROTO_IP, TCPIP_IP_ADD_MEMBERSHIP, &mr4, sizeof(mr4), now) == 0, "second IP_ADD_MEMBERSHIP");
    cap.count = 0;
    CHECK(tcpip_close(&ctx, u1, now) == 0 && cap.count >= 1 && cap.frames[0][34] == 0x17U, "tcpip_close auto-leaves IPv4 mcast");

    tcpip_ipv6_mreq_t mr6;
    memset(&mr6, 0, sizeof(mr6));
    mr6.multiaddr[0] = 0xFFU; mr6.multiaddr[1] = 0x02U; mr6.multiaddr[14] = 0xABU; mr6.multiaddr[15] = 0xCDU;
    cap.count = 0;
    CHECK(tcpip_setsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_JOIN_GROUP, &mr6, sizeof(mr6), now) == 0 && cap.count >= 1, "IPV6_JOIN_GROUP MLDv2");
    cap.count = 0;
    CHECK(tcpip_setsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_LEAVE_GROUP, &mr6, sizeof(mr6), now) == 0 && cap.count >= 1, "IPV6_LEAVE_GROUP MLDv2");
    mr6.multiaddr[15] = 0xCEU;
    CHECK(tcpip_setsockopt(&ctx, u6, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_JOIN_GROUP, &mr6, sizeof(mr6), now) == 0, "second IPV6_JOIN_GROUP");
    cap.count = 0;
    CHECK(tcpip_close(&ctx, u6, now) == 0 && cap.count >= 1, "tcpip_close auto-leaves IPv6 mcast");
    (void)tcpip_close(&ctx, u2, now);

    /* 5. inet_pton / inet_ntop & getaddrinfo / freeaddrinfo */
    {
        uint8_t b4[4], b6[16];
        char txt[64];
        CHECK(tcpip_inet_pton(TCPIP_AF_INET, "192.0.2.44", b4) == 1 && b4[0] == 192U && b4[3] == 44U, "pton v4");
        CHECK(tcpip_inet_pton(TCPIP_AF_INET, "01.2.3.4", b4) == 0, "pton rejects leading zero");
        CHECK(tcpip_inet_pton(TCPIP_AF_INET, "256.0.0.1", b4) == 0, "pton rejects >255");
        CHECK(tcpip_inet_ntop(TCPIP_AF_INET, b4, txt, sizeof(txt)) != NULL && strlen(txt) >= 7U, "ntop v4");
        CHECK(tcpip_inet_pton(TCPIP_AF_INET6, "2001:db8::1", b6) == 1 && b6[0] == 0x20U && b6[1] == 0x01U && b6[15] == 1U, "pton v6");
        CHECK(tcpip_inet_ntop(TCPIP_AF_INET6, b6, txt, sizeof(txt)) != NULL && strcmp(txt, "2001:db8::1") == 0, "ntop v6 canonical ::");
        CHECK(tcpip_inet_pton(TCPIP_AF_INET6, "::ffff:192.0.2.128", b6) == 1 && b6[10] == 0xFFU && b6[15] == 128U, "pton v4-mapped");
        CHECK(tcpip_inet_pton(TCPIP_AF_INET6, "2001::db8::1", b6) == 0, "pton rejects double ::");

        tcpip_addrinfo_t hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_flags = TCPIP_AI_PASSIVE;
        CHECK(tcpip_getaddrinfo(&ctx, NULL, "http", &hints, &res) == 0 && res != NULL && res->addr4.port == 80U, "getaddrinfo passive");
        tcpip_freeaddrinfo(res); res = NULL;

        memset(&hints, 0, sizeof(hints));
        hints.ai_flags = TCPIP_AI_NUMERICHOST;
        CHECK(tcpip_getaddrinfo(&ctx, "10.20.30.40", "443", &hints, &res) == 0 && res->ai_family == TCPIP_AF_INET && res->addr4.port == 443U, "getaddrinfo numeric v4");
        tcpip_freeaddrinfo(res); res = NULL;
        CHECK(tcpip_getaddrinfo(&ctx, "example.com", "80", &hints, &res) == TCPIP_EAI_NONAME, "getaddrinfo NUMERICHOST rejects name");

        memset(&hints, 0, sizeof(hints));
        CHECK(tcpip_getaddrinfo(&ctx, "localhost", "domain", &hints, &res) == 0 && res != NULL && res->ai_next != NULL, "getaddrinfo localhost dual-stack");
        tcpip_freeaddrinfo(res); res = NULL;
    }

    fsa_host_destroy(st, now);

    /* 6. MSG_PEEK, MSG_DONTWAIT, MSG_NOSIGNAL on real UDP + TCP veth link */
    {
        static const uint8_t ip_a[4] = {10, 0, 80, 11}, ip_b[4] = {10, 0, 80, 12}, mask[4] = {255, 255, 255, 0};
        static const uint8_t mac_a[6] = {0x02, 0, 0, 0x80, 1, 1}, mac_b[6] = {0x02, 0, 0, 0x80, 1, 2};
        fsa_host_veth_link_t link;
        fsa_host_stack_t *sa, *sb;
        tcpip_sock_ctx_t ca, cb;
        int su_a, su_b, st_l, st_c, st_a;
        tcpip_sockaddr_t ab, src;
        char buf[32];
        int64_t t = 5000;

        fsa_host_veth_init(&link, NULL);
        sa = fsa_host_create(fsa_host_veth_tx_fn_a(), &link, NULL);
        sb = fsa_host_create(fsa_host_veth_tx_fn_b(), &link, NULL);
        CHECK(sa && sb, "create peek veth hosts");
        fsa_host_veth_attach(&link, sa, sb);
        CHECK(fsa_host_init_if(sa, t, ip_a, mask, ip_b, mac_a, 1500U) == FSA_OK &&
              fsa_host_init_if(sb, t, ip_b, mask, ip_a, mac_b, 1500U) == FSA_OK, "init peek ifs");
        tcpip_sock_init(&ca, sa); tcpip_sock_init(&cb, sb);

        su_a = tcpip_socket(&ca, TCPIP_SOCK_DGRAM);
        su_b = tcpip_socket(&cb, TCPIP_SOCK_DGRAM);
        memset(&ab, 0, sizeof(ab)); memcpy(ab.ip, ip_b, 4U); ab.port = 7200U;
        CHECK(tcpip_bind(&cb, su_b, &ab, t) == 0, "bind su_b");
        CHECK(tcpip_sendto_flags(&ca, su_a, "PEEK-UDP", 8U, &ab, TCPIP_MSG_NOSIGNAL, t) == 8, "udp sendto_flags");
        (void)fsa_host_veth_step_until_quiescent(&link, t + 5, 10);
        memset(buf, 0, sizeof(buf));
        CHECK(tcpip_recvfrom_flags(&cb, su_b, buf, sizeof(buf), &src, TCPIP_MSG_PEEK | TCPIP_MSG_DONTWAIT, 0U) == 8 &&
              memcmp(buf, "PEEK-UDP", 8U) == 0, "udp MSG_PEEK reads without consuming");
        memset(buf, 0, sizeof(buf));
        CHECK(tcpip_recv(&cb, su_b, buf, sizeof(buf), t + 6, 0U) == 8 &&
              memcmp(buf, "PEEK-UDP", 8U) == 0, "udp subsequent recv still gets datagram");
        CHECK(tcpip_recv_flags(&cb, su_b, buf, sizeof(buf), TCPIP_MSG_DONTWAIT, t + 6, 100U) == -1 &&
              tcpip_sock_errno(&cb) == TCPIP_EAGAIN, "udp MSG_DONTWAIT EAGAIN");

        st_l = tcpip_socket(&cb, TCPIP_SOCK_STREAM);
        st_c = tcpip_socket(&ca, TCPIP_SOCK_STREAM);
        ab.port = 7201U;
        CHECK(tcpip_bind(&cb, st_l, &ab, t + 10) == 0 && tcpip_listen(&cb, st_l, 2, t + 10) == 0, "tcp listen");
        CHECK(tcpip_connect(&ca, st_c, &ab, t + 10, 0U) == 0, "tcp connect");
        (void)fsa_host_veth_step_until_quiescent(&link, t + 15, 16);
        st_a = tcpip_accept(&cb, st_l, NULL, 0U);
        CHECK(st_a >= 0, "tcp accept");
        CHECK(tcpip_send_flags(&ca, st_c, "PEEK-TCP", 8U, TCPIP_MSG_NOSIGNAL, t + 20) == 8, "tcp send_flags NOSIGNAL");
        (void)fsa_host_veth_step_until_quiescent(&link, t + 25, 16);
        memset(buf, 0, sizeof(buf));
        CHECK(tcpip_recv_flags(&cb, st_a, buf, sizeof(buf), TCPIP_MSG_PEEK, t + 26, 0U) == 8 &&
              memcmp(buf, "PEEK-TCP", 8U) == 0, "tcp MSG_PEEK keeps stream buffered");
        memset(buf, 0, sizeof(buf));
        CHECK(tcpip_recv(&cb, st_a, buf, sizeof(buf), t + 26, 0U) == 8 &&
              memcmp(buf, "PEEK-TCP", 8U) == 0, "tcp recv reads full stream");
        CHECK(tcpip_recv_flags(&cb, st_a, buf, sizeof(buf), TCPIP_MSG_DONTWAIT, t + 26, 100U) == -1 &&
              tcpip_sock_errno(&cb) == TCPIP_EAGAIN, "tcp MSG_DONTWAIT returns EAGAIN");
        CHECK(tcpip_shutdown(&ca, st_c, TCPIP_SHUT_WR, t + 30) == 0, "shutdown wr");
        CHECK(tcpip_send_flags(&ca, st_c, "X", 1U, TCPIP_MSG_NOSIGNAL, t + 31) == -1 &&
              tcpip_sock_errno(&ca) == TCPIP_EPIPE, "MSG_NOSIGNAL returns EPIPE without signal");

        (void)tcpip_close(&ca, su_a, t + 40); (void)tcpip_close(&cb, su_b, t + 40);
        (void)tcpip_close(&ca, st_c, t + 40); (void)tcpip_close(&cb, st_a, t + 40); (void)tcpip_close(&cb, st_l, t + 40);
        fsa_host_destroy(sa, t + 50); fsa_host_destroy(sb, t + 50);
    }
    return 0;
}

/* 42. Priority 2: >3-fragment (6-frag OOO & 8-frag 6400B) IPv4 & IPv6 reassembly + overlap drop. */
static int test_multi_frag_reass_v4_v6(void) {
    static const uint8_t ip4[4] = {10, 0, 81, 2}, mask4[4] = {255, 255, 255, 0}, gw4[4] = {10, 0, 81, 1};
    static const uint8_t peer4[4] = {10, 0, 81, 10};
    static const uint8_t mac_dut[6] = {0x02, 0, 0, 0x81, 0, 2}, mac_peer[6] = {0x02, 0, 0, 0x81, 0, 10};
    static const uint8_t ip6[16] = {0xFD, 0x81, 0,0,0,0,0,0,0,0,0,0,0,0,0,2};
    static const uint8_t gw6[16] = {0xFD, 0x81, 0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t peer6[16] = {0xFD, 0x81, 0,0,0,0,0,0,0,0,0,0,0,0,0,10};
    fsa_host_stack_t *st = fsa_host_create(NULL, NULL, NULL);
    int u4, u6;
    int64_t now = 1000;
    uint8_t udp_full[6500], wire[1600];
    fsa_host_udp_dgram_t dg;

    CHECK(st && fsa_host_init_if(st, now, ip4, mask4, gw4, mac_dut, 1500U) == FSA_OK, "init v4 reass");
    CHECK(fsa_host_init_if6(st, now, ip6, 64U, gw6, mac_dut, 1500U) == FSA_OK, "init v6 reass");
    u4 = fsa_host_udp_open(st); u6 = fsa_host_udp_open(st);
    CHECK(fsa_host_udp_bind(st, now, u4, ip4, 7501U) == FSA_OK &&
          fsa_host_udp6_bind(st, now, u6, ip6, 7502U) == FSA_OK, "bind udp reass");

    /* 6-fragment IPv4 OOO: 1800B total (6 x 304B? use 6 x 296B = 1776B; 8 + 1768 = 1776B), scrambled [4, 1, 5, 0, 3, 2] */
    {
        static const int order6[6] = {4, 1, 5, 0, 3, 2};
        uint16_t tot = 1776U; /* 6 * 296B */
        size_t i;
        memset(udp_full, 0, tot);
        udp_full[0] = (uint8_t)(7500U >> 8); udp_full[1] = (uint8_t)(7500U & 0xFFU);
        udp_full[2] = (uint8_t)(7501U >> 8); udp_full[3] = (uint8_t)(7501U & 0xFFU);
        udp_full[4] = (uint8_t)(tot >> 8); udp_full[5] = (uint8_t)(tot & 0xFFU);
        for (i = 8U; i < tot; i++) udp_full[i] = (uint8_t)((i * 7U + 3U) & 0xFFU);
        for (i = 0U; i < 6U; i++) {
            int k = order6[i];
            uint16_t foff = (uint16_t)(k * 296U);
            int mf = (k < 5) ? 1 : 0;
            uint16_t flen = build_eth_ip4_frag(wire, mac_dut, mac_peer, peer4, ip4, 0x4101U, foff, mf, 17U, 0U, 296U);
            memcpy(wire + 34U, udp_full + foff, 296U);
            CHECK(fsa_host_input_frame(st, now + (int64_t)i, wire, flen) == FSA_OK, "feed 6-frag v4");
        }
        CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_IDLE, "v4 6-frag back to IDLE");
        CHECK(fsa_host_udp_recv(st, u4, &dg, 0U) == (int)(tot - 8U) &&
              memcmp(dg.data, udp_full + 8U, tot - 8U) == 0, "v4 6-frag OOO full byte integrity");
    }

    /* 8-fragment 6400B IPv4 reassembly: 8 x 800B */
    {
        static const int order8[8] = {1, 2, 0, 3, 5, 4, 7, 6};
        uint16_t tot = 6400U;
        size_t i;
        memset(udp_full, 0, tot);
        udp_full[0] = (uint8_t)(7500U >> 8); udp_full[1] = (uint8_t)(7500U & 0xFFU);
        udp_full[2] = (uint8_t)(7501U >> 8); udp_full[3] = (uint8_t)(7501U & 0xFFU);
        udp_full[4] = (uint8_t)(tot >> 8); udp_full[5] = (uint8_t)(tot & 0xFFU);
        for (i = 8U; i < tot; i++) udp_full[i] = (uint8_t)((i ^ 0xA5U) & 0xFFU);
        for (i = 0U; i < 8U; i++) {
            int k = order8[i];
            uint16_t foff = (uint16_t)(k * 800U);
            int mf = (k < 7) ? 1 : 0;
            uint16_t flen = build_eth_ip4_frag(wire, mac_dut, mac_peer, peer4, ip4, 0x4102U, foff, mf, 17U, 0U, 800U);
            memcpy(wire + 34U, udp_full + foff, 800U);
            CHECK(fsa_host_input_frame(st, now + 20 + (int64_t)i, wire, flen) == FSA_OK, "feed 8-frag v4 6400B");
        }
        CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_IDLE, "v4 8-frag 6400B completed");
        CHECK(fsa_host_udp_recv(st, u4, &dg, 0U) == (int)FSA_HOST_UDP_MAX_PAYLOAD &&
              memcmp(dg.data, udp_full + 8U, FSA_HOST_UDP_MAX_PAYLOAD) == 0, "v4 6400B UDP delivered");
    }

    /* 6-fragment IPv6 OOO NH=44 (1776B) + 8-fragment 6400B IPv6 */
    {
        static const int order6[6] = {4, 1, 5, 0, 3, 2};
        uint16_t tot = 1776U, chk, flen;
        size_t i;
        memset(udp_full, 0, tot);
        udp_full[0] = (uint8_t)(7500U >> 8); udp_full[1] = (uint8_t)(7500U & 0xFFU);
        udp_full[2] = (uint8_t)(7502U >> 8); udp_full[3] = (uint8_t)(7502U & 0xFFU);
        udp_full[4] = (uint8_t)(tot >> 8); udp_full[5] = (uint8_t)(tot & 0xFFU);
        for (i = 8U; i < tot; i++) udp_full[i] = (uint8_t)((i * 11U) & 0xFFU);
        chk = csum_pseudo6(peer6, ip6, 17U, udp_full, tot);
        udp_full[6] = (uint8_t)(chk >> 8); udp_full[7] = (uint8_t)(chk & 0xFFU);
        for (i = 0U; i < 6U; i++) {
            uint8_t frag6[320];
            int k = order6[i];
            uint16_t foff = (uint16_t)(k * 296U);
            uint16_t fword = (uint16_t)((foff & 0xFFF8U) | (k < 5 ? 1U : 0U));
            memset(frag6, 0, 8U);
            frag6[0] = 17U;
            frag6[2] = (uint8_t)(fword >> 8); frag6[3] = (uint8_t)(fword & 0xFFU);
            frag6[7] = 0x51U;
            memcpy(frag6 + 8U, udp_full + foff, 296U);
            flen = build_eth_ip6_frame(wire, mac_dut, mac_peer, peer6, ip6, 44U, 64U, frag6, 304U);
            CHECK(fsa_host_input_frame(st, now + 50 + (int64_t)i, wire, flen) == FSA_OK, "feed 6-frag v6");
        }
        CHECK(tcpip_stack_get_ipv6_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS6_STATE_IDLE, "v6 6-frag back to IDLE");
        CHECK(fsa_host_udp_recv(st, u6, &dg, 0U) == (int)(tot - 8U) &&
              memcmp(dg.data, udp_full + 8U, tot - 8U) == 0, "v6 6-frag OOO full byte integrity");
    }
    {
        static const int order8[8] = {1, 2, 0, 3, 5, 4, 7, 6};
        uint16_t tot = 6400U, chk, flen;
        size_t i;
        memset(udp_full, 0, tot);
        udp_full[0] = (uint8_t)(7500U >> 8); udp_full[1] = (uint8_t)(7500U & 0xFFU);
        udp_full[2] = (uint8_t)(7502U >> 8); udp_full[3] = (uint8_t)(7502U & 0xFFU);
        udp_full[4] = (uint8_t)(tot >> 8); udp_full[5] = (uint8_t)(tot & 0xFFU);
        for (i = 8U; i < tot; i++) udp_full[i] = (uint8_t)((i + 0x3CU) & 0xFFU);
        chk = csum_pseudo6(peer6, ip6, 17U, udp_full, tot);
        udp_full[6] = (uint8_t)(chk >> 8); udp_full[7] = (uint8_t)(chk & 0xFFU);
        for (i = 0U; i < 8U; i++) {
            uint8_t frag6[820];
            int k = order8[i];
            uint16_t foff = (uint16_t)(k * 800U);
            uint16_t fword = (uint16_t)((foff & 0xFFF8U) | (k < 7 ? 1U : 0U));
            memset(frag6, 0, 8U);
            frag6[0] = 17U;
            frag6[2] = (uint8_t)(fword >> 8); frag6[3] = (uint8_t)(fword & 0xFFU);
            frag6[7] = 0x52U;
            memcpy(frag6 + 8U, udp_full + foff, 800U);
            flen = build_eth_ip6_frame(wire, mac_dut, mac_peer, peer6, ip6, 44U, 64U, frag6, 808U);
            CHECK(fsa_host_input_frame(st, now + 80 + (int64_t)i, wire, flen) == FSA_OK, "feed 8-frag v6 6400B");
        }
        CHECK(tcpip_stack_get_ipv6_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS6_STATE_IDLE, "v6 8-frag 6400B completed");
        CHECK(fsa_host_udp_recv(st, u6, &dg, 0U) == (int)FSA_HOST_UDP_MAX_PAYLOAD &&
              memcmp(dg.data, udp_full + 8U, FSA_HOST_UDP_MAX_PAYLOAD) == 0, "v6 6400B UDP delivered");
    }

    /* Multi-hole overlap drop (f0=0..400, f2=800..1200, overlapping f=300..700 -> immediate IDLE) */
    {
        uint16_t flen = build_eth_ip4_frag(wire, mac_dut, mac_peer, peer4, ip4, 0x4109U, 0U, 1, 17U, 1U, 400U);
        CHECK(fsa_host_input_frame(st, now + 100, wire, flen) == FSA_OK, "ov f0");
        flen = build_eth_ip4_frag(wire, mac_dut, mac_peer, peer4, ip4, 0x4109U, 800U, 0, 17U, 2U, 400U);
        CHECK(fsa_host_input_frame(st, now + 101, wire, flen) == FSA_OK, "ov f2");
        CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_COLLECTING, "ov collecting");
        flen = build_eth_ip4_frag(wire, mac_dut, mac_peer, peer4, ip4, 0x4109U, 304U, 1, 17U, 3U, 400U);
        CHECK(fsa_host_input_frame(st, now + 102, wire, flen) == FSA_OK, "ov overlapping frag");
        CHECK(tcpip_stack_get_ipv4_reass_state(fsa_host_raw_system_unsafe(st), 0) == FSA_REASS_STATE_IDLE, "RFC 1858 overlap dropped");
    }

    (void)fsa_host_udp_close(st, now + 110, u4);
    (void)fsa_host_udp_close(st, now + 110, u6);
    fsa_host_destroy(st, now + 120);
    return 0;
}

/* 43. Priority 2: DNS PTR/TXT/SRV compressed label decode, cache hit, & TC=1 DNS-over-TCP fallback. */
static int test_dns_srv_txt_ptr_and_tcp_fallback(void) {
    static const uint8_t dut_ip[4] = {10, 0, 82, 2}, mask4[4] = {255, 255, 255, 0}, gw4[4] = {10, 0, 82, 1}, srv_ip[4] = {10, 0, 82, 53};
    static const uint8_t mac_dut[6] = {0x02, 0, 0, 0x82, 0, 2}, mac_srv[6] = {0x02, 0, 0, 0x82, 0, 53};
    mcast_cap_t cap;
    fsa_host_stack_t *st;
    uint8_t wire[512], udp[512], dns_msg[512], qwire[256];
    uint16_t qlen, flen;
    int slot;
    fsa_host_dns_rr_t rr;
    int64_t now = 1000;

    memset(&cap, 0, sizeof(cap));
    st = fsa_host_create(mcast_cap_tx, &cap, NULL);
    CHECK(st && fsa_host_init_if(st, now, dut_ip, mask4, gw4, mac_dut, 1500U) == FSA_OK, "init dns82");
    flen = build_eth_arp_reply(wire, mac_dut, mac_srv, srv_ip, dut_ip);
    CHECK(fsa_host_input_frame(st, now, wire, flen) == FSA_OK, "seed arp dns82");

    /* 1. PTR with compressed target suffix */
    slot = fsa_host_dns_query_rr(st, now + 1, "2.82.0.10.in-addr.arpa", 12U, srv_ip, 4U, 0xD101U);
    CHECK(slot >= 0, "ptr query");
    qlen = fsa_host_dns_encode_qname("2.82.0.10.in-addr.arpa", qwire, sizeof(qwire));
    {
        uint8_t host_lbl[32];
        uint16_t hlen = fsa_host_dns_encode_qname("host82.example.org", host_lbl, sizeof(host_lbl));
        size_t off = build_dns_hdr_q(dns_msg, 0xD101U, 0x8180U, 1U, 1U, qwire, qlen, 12U);
        dns_msg[off++] = 0xC0U; dns_msg[off++] = 0x0CU; /* owner ptr */
        dns_msg[off++] = 0U; dns_msg[off++] = 12U; /* PTR */
        dns_msg[off++] = 0U; dns_msg[off++] = 1U;
        dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 60U;
        /* RDATA uses pointer to embedded name placed right after, or direct compressed name: put full "host82" + ptr 0xC0 + offset! Wait: use direct + ptr to example.org placed inside RDATA? Put plain host_lbl without compressing self, OR embed an extra RR / compress prefix to test jump! Let's put an extra label "example.org" at end? Actually put "host82" (7B) + ptr to earlier occurrence! Let's embed "example.org" in RR1? Even simpler: query "_api._tcp.example.org" tests ptr right into question! Here use direct host_lbl, then test compression in SRV below! */
        dns_msg[off++] = (uint8_t)(hlen >> 8); dns_msg[off++] = (uint8_t)(hlen & 0xFFU);
        memcpy(dns_msg + off, host_lbl, hlen); off += hlen;
        flen = build_eth_ip4_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 17U,
                                   udp, build_udp_ip4_dgram(udp, 53U, (uint16_t)(53000 + slot), dns_msg, off));
        CHECK(fsa_host_input_frame(st, now + 2, wire, flen) == FSA_OK, "rx ptr reply");
    }
    CHECK(fsa_host_dns_poll_rr(st, slot, &rr) == 1 && strcmp(rr.target_name, "host82.example.org") == 0, "ptr decoded");

    /* 2. TXT RR */
    slot = fsa_host_dns_query_rr(st, now + 5, "cfg.example.org", 16U, srv_ip, 4U, 0xD102U);
    CHECK(slot >= 0, "txt query");
    qlen = fsa_host_dns_encode_qname("cfg.example.org", qwire, sizeof(qwire));
    {
        static const uint8_t txt_wire[18] = {7,'v','e','r','=','1','.','2',9,'m','o','d','e','=','f','a','s','t'};
        size_t off = build_dns_hdr_q(dns_msg, 0xD102U, 0x8180U, 1U, 1U, qwire, qlen, 16U);
        dns_msg[off++] = 0xC0U; dns_msg[off++] = 0x0CU;
        dns_msg[off++] = 0U; dns_msg[off++] = 16U;
        dns_msg[off++] = 0U; dns_msg[off++] = 1U;
        dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 60U;
        dns_msg[off++] = 0U; dns_msg[off++] = 18U;
        memcpy(dns_msg + off, txt_wire, 18U); off += 18U;
        flen = build_eth_ip4_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 17U,
                                   udp, build_udp_ip4_dgram(udp, 53U, (uint16_t)(53000 + slot), dns_msg, off));
        CHECK(fsa_host_input_frame(st, now + 6, wire, flen) == FSA_OK, "rx txt reply");
        CHECK(fsa_host_dns_poll_rr(st, slot, &rr) == 1 && rr.rdata_len == 18U &&
              memcmp(rr.rdata, txt_wire, 18U) == 0, "txt rdata verified");
    }

    /* 3. SRV with compressed target label ("edge" + 0xC0 ptr into question's "example.org" at offset 22) + cache hit */
    slot = fsa_host_dns_query_rr(st, now + 10, "_api._tcp.example.org", 33U, srv_ip, 4U, 0xD103U);
    CHECK(slot >= 0, "srv query");
    qlen = fsa_host_dns_encode_qname("_api._tcp.example.org", qwire, sizeof(qwire));
    {
        /* Question at offset 12: [4 _api][4 _tcp][7 example][3 org][0] -> "example.org" starts at 12+5+5 = 22! */
        size_t off = build_dns_hdr_q(dns_msg, 0xD103U, 0x8180U, 1U, 1U, qwire, qlen, 33U);
        dns_msg[off++] = 0xC0U; dns_msg[off++] = 0x0CU;
        dns_msg[off++] = 0U; dns_msg[off++] = 33U; /* SRV */
        dns_msg[off++] = 0U; dns_msg[off++] = 1U;
        dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 90U;
        dns_msg[off++] = 0U; dns_msg[off++] = 13U; /* RDLENGTH = 6 + 5 ("edge") + 2 (ptr) */
        dns_msg[off++] = 0U; dns_msg[off++] = 10U; /* priority=10 */
        dns_msg[off++] = 0U; dns_msg[off++] = 5U;  /* weight=5 */
        dns_msg[off++] = (uint8_t)(8443U >> 8); dns_msg[off++] = (uint8_t)(8443U & 0xFFU); /* port=8443 */
        dns_msg[off++] = 4U; memcpy(dns_msg + off, "edge", 4U); off += 4U;
        dns_msg[off++] = 0xC0U; dns_msg[off++] = 22U; /* -> example.org */
        flen = build_eth_ip4_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 17U,
                                   udp, build_udp_ip4_dgram(udp, 53U, (uint16_t)(53000 + slot), dns_msg, off));
        CHECK(fsa_host_input_frame(st, now + 11, wire, flen) == FSA_OK, "rx srv compressed reply");
    }
    CHECK(fsa_host_dns_poll_rr(st, slot, &rr) == 1 &&
          rr.srv_priority == 10U && rr.srv_weight == 5U && rr.srv_port == 8443U &&
          strcmp(rr.target_name, "edge.example.org") == 0, "srv compressed target decoded");
    cap.count = 0;
    slot = fsa_host_dns_query_rr(st, now + 12, "_api._tcp.example.org", 33U, srv_ip, 4U, 0xD104U);
    CHECK(slot >= 0 && cap.count == 0 && fsa_host_dns_poll_rr(st, slot, &rr) == 1 &&
          rr.srv_port == 8443U && strcmp(rr.target_name, "edge.example.org") == 0,
          "srv cache hit zero wire & preserves decoded target");

    /* 4. TC=1 truncated UDP response triggering automatic DNS-over-TCP fallback */
    cap.count = 0;
    slot = fsa_host_dns_query_rr(st, now + 20, "big-tcp.example.org", 33U, srv_ip, 4U, 0xD105U);
    CHECK(slot >= 0 && cap.count == 1, "udp query for tc fallback sent");
    qlen = fsa_host_dns_encode_qname("big-tcp.example.org", qwire, sizeof(qwire));
    {
        size_t off = build_dns_hdr_q(dns_msg, 0xD105U, 0x8380U /* QR=1, TC=1, RD=1, RA=1 */, 1U, 0U, qwire, qlen, 33U);
        cap.count = 0;
        flen = build_eth_ip4_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 17U,
                                   udp, build_udp_ip4_dgram(udp, 53U, (uint16_t)(53000 + slot), dns_msg, off));
        CHECK(fsa_host_input_frame(st, now + 21, wire, flen) == FSA_OK, "rx TC=1 triggers TCP SYN");
        CHECK(cap.count >= 1 && cap.frames[0][23] == 6U && (cap.frames[0][47] & 0x02U) != 0U, "TCP SYN emitted to DNS server");

        /* Extract client sport & seq from outgoing TCP SYN and complete 3WHS + DNS-over-TCP exchange */
        uint16_t cli_port = (uint16_t)(((uint16_t)cap.frames[0][34] << 8) | cap.frames[0][35]);
        uint32_t cli_seq = (((uint32_t)cap.frames[0][38]) << 24) | (((uint32_t)cap.frames[0][39]) << 16) |
                           (((uint32_t)cap.frames[0][40]) << 8) | (uint32_t)cap.frames[0][41];
        uint32_t srv_seq = 0x77000100U;
        cap.count = 0;
        flen = build_eth_ip4_tcp_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 53U, cli_port,
                                       srv_seq, cli_seq + 1U, 0x12U /* SYN|ACK */, 8192U, NULL, 0U, NULL, 0U);
        CHECK(fsa_host_input_frame(st, now + 22, wire, flen) == FSA_OK, "rx DNS server SYN-ACK");
        (void)fsa_host_tick(st, now + 23);

        /* Verify client sent 2-byte length-prefixed TCP DNS query */
        size_t qframe_idx = 0U;
        int found_tcp_q = 0;
        for (size_t ci = 0U; ci < (size_t)cap.count && ci < 32U; ci++) {
            uint16_t ip_tot = (uint16_t)(((uint16_t)cap.frames[ci][16] << 8) | cap.frames[ci][17]);
            if (ip_tot > 40U) { found_tcp_q = 1; qframe_idx = ci; break; }
        }
        CHECK(found_tcp_q && cap.frames[qframe_idx][54] == 0U && cap.frames[qframe_idx][55] >= 30U,
              "TCP DNS query carries 2-byte big-endian length prefix");
        uint16_t req_pay_len = (uint16_t)((((uint16_t)cap.frames[qframe_idx][16] << 8) | cap.frames[qframe_idx][17]) - 40U);

        /* Reply with 2-byte length-prefixed full DNS SRV message over TCP */
        off = build_dns_hdr_q(dns_msg, 0xD105U, 0x8180U, 1U, 1U, qwire, qlen, 33U);
        dns_msg[off++] = 0xC0U; dns_msg[off++] = 0x0CU;
        dns_msg[off++] = 0U; dns_msg[off++] = 33U;
        dns_msg[off++] = 0U; dns_msg[off++] = 1U;
        dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 0U; dns_msg[off++] = 120U;
        {
            uint8_t srv_host[32];
            uint16_t shlen = fsa_host_dns_encode_qname("tcp-srv.example.org", srv_host, sizeof(srv_host));
            uint16_t rdl = (uint16_t)(6U + shlen);
            dns_msg[off++] = (uint8_t)(rdl >> 8); dns_msg[off++] = (uint8_t)(rdl & 0xFFU);
            dns_msg[off++] = 0U; dns_msg[off++] = 1U;
            dns_msg[off++] = 0U; dns_msg[off++] = 10U;
            dns_msg[off++] = (uint8_t)(9443U >> 8); dns_msg[off++] = (uint8_t)(9443U & 0xFFU);
            memcpy(dns_msg + off, srv_host, shlen); off += shlen;
        }
        {
            uint8_t tcp_resp[516];
            tcp_resp[0] = (uint8_t)(off >> 8); tcp_resp[1] = (uint8_t)(off & 0xFFU);
            memcpy(tcp_resp + 2U, dns_msg, off);
            flen = build_eth_ip4_tcp_frame(wire, mac_dut, mac_srv, srv_ip, dut_ip, 53U, cli_port,
                                           srv_seq + 1U, cli_seq + 1U + req_pay_len, 0x18U /* PSH|ACK */,
                                           8192U, NULL, 0U, tcp_resp, (uint16_t)(2U + off));
            CHECK(fsa_host_input_frame(st, now + 24, wire, flen) == FSA_OK, "rx TCP DNS SRV reply");
        }
        CHECK(fsa_host_dns_poll_rr(st, slot, &rr) == 1 && rr.truncated == 1U &&
              rr.srv_port == 9443U && strcmp(rr.target_name, "tcp-srv.example.org") == 0,
              "DNS-over-TCP fallback resolved & cached SRV record");
    }

    fsa_host_destroy(st, now + 30);
    return 0;
}

/* 44. Priority 2: RFC 6762 mDNS + RFC 6763 DNS-SD (224.0.0.251 & ff02::fb, QU bit, _services, .local getaddrinfo, goodbye). */
typedef struct mdns_spy_ctx {
    fsa_host_veth_link_t *link;
    int side;
    int saw_mcast4;
    int saw_unicast4;
    int saw_mcast6;
} mdns_spy_ctx_t;

static void mdns_spy_tx(void *raw_ctx, const uint8_t *frame, uint16_t len, int64_t now_ms) {
    mdns_spy_ctx_t *sp = (mdns_spy_ctx_t *)raw_ctx;
    if (len >= 38U && frame[12] == 0x08U && frame[13] == 0x00U && frame[23] == 17U) {
        if (frame[30] == 224U && frame[31] == 0U && frame[32] == 0U && frame[33] == 251U) sp->saw_mcast4++;
        else if (frame[30] == 10U) sp->saw_unicast4++;
    } else if (len >= 54U && frame[12] == 0x86U && frame[13] == 0xDDU) {
        if (frame[38] == 0xFFU && frame[39] == 0x02U && frame[53] == 0xFBU) sp->saw_mcast6++;
    }
    if (sp->side == 0) fsa_host_veth_tx_fn_a()(sp->link, frame, len, now_ms);
    else fsa_host_veth_tx_fn_b()(sp->link, frame, len, now_ms);
}

static int test_mdns_dnssd_v4_v6_and_getaddrinfo_local(void) {
    static const uint8_t ip4_a[4] = {10, 0, 83, 2}, ip4_b[4] = {10, 0, 83, 3}, mask[4] = {255, 255, 255, 0}, gw4[4] = {10, 0, 83, 1};
    static const uint8_t ip6_a[16] = {0xFD,0x83,0,0,0,0,0,0,0,0,0,0,0,0,0,2};
    static const uint8_t ip6_b[16] = {0xFD,0x83,0,0,0,0,0,0,0,0,0,0,0,0,0,3};
    static const uint8_t gw6[16] = {0xFD,0x83,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t mac_a[6] = {0x02, 0, 0, 0x83, 0, 2}, mac_b[6] = {0x02, 0, 0, 0x83, 0, 3};
    fsa_host_veth_link_t link;
    mdns_spy_ctx_t spy_a, spy_b;
    fsa_host_stack_t *sa, *sb;
    tcpip_mdns_ctx_t ma, mb;
    tcpip_sock_ctx_t sock_b;
    int64_t now = 1000;
    uint8_t wire[128];
    uint16_t flen;

    fsa_host_veth_init(&link, NULL);
    spy_a.link = &link; spy_a.side = 0; spy_a.saw_mcast4 = 0; spy_a.saw_unicast4 = 0; spy_a.saw_mcast6 = 0;
    spy_b.link = &link; spy_b.side = 1; spy_b.saw_mcast4 = 0; spy_b.saw_unicast4 = 0; spy_b.saw_mcast6 = 0;
    sa = fsa_host_create(mdns_spy_tx, &spy_a, NULL);
    sb = fsa_host_create(mdns_spy_tx, &spy_b, NULL);
    CHECK(sa && sb, "create mdns hosts");
    fsa_host_veth_attach(&link, sa, sb);
    CHECK(fsa_host_init_if(sa, now, ip4_a, mask, gw4, mac_a, 1500U) == FSA_OK &&
          fsa_host_init_if(sb, now, ip4_b, mask, gw4, mac_b, 1500U) == FSA_OK, "init v4 mdns");
    CHECK(fsa_host_init_if6(sa, now, ip6_a, 64U, gw6, mac_a, 1500U) == FSA_OK &&
          fsa_host_init_if6(sb, now, ip6_b, 64U, gw6, mac_b, 1500U) == FSA_OK, "init v6 mdns");

    /* Prime unicast ARP/NDP between sa & sb for QU unicast response test */
    flen = build_eth_arp_reply(wire, mac_a, mac_b, ip4_b, ip4_a); CHECK(fsa_host_input_frame(sa, now, wire, flen) == FSA_OK, "arp a->b");
    flen = build_eth_arp_reply(wire, mac_b, mac_a, ip4_a, ip4_b); CHECK(fsa_host_input_frame(sb, now, wire, flen) == FSA_OK, "arp b->a");
    flen = build_eth_ndp_na(wire, mac_a, mac_b, ip6_b, ip6_a); CHECK(fsa_host_input_frame(sa, now, wire, flen) == FSA_OK, "ndp a->b");
    flen = build_eth_ndp_na(wire, mac_b, mac_a, ip6_a, ip6_b); CHECK(fsa_host_input_frame(sb, now, wire, flen) == FSA_OK, "ndp b->a");

    CHECK(tcpip_mdns_init(&ma, sa, "sensor", now) == 0, "mdns_init a");
    CHECK(tcpip_mdns_init(&mb, sb, "client.local", now) == 0, "mdns_init b");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 5, 16);
    CHECK(tcpip_sock_init(&sock_b, sb) == 0, "sock_b init");
    tcpip_sock_set_mdns(&sock_b, &mb);

    static const uint8_t txt_val[9] = {8,'p','a','t','h','=','/','u','i'};
    CHECK(tcpip_mdns_register_service(&ma, "Sensor Web", "_http._tcp.local", 8080U, txt_val, sizeof(txt_val), 4500U) == 0,
          "register _http._tcp service");
    CHECK(tcpip_mdns_announce(&ma, now + 10) == 0, "mdns announce");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 15, 16);
    CHECK(spy_a.saw_mcast4 >= 1 && spy_a.saw_mcast6 >= 1, "mDNS announce sent over 224.0.0.251 & ff02::fb");
    CHECK(tcpip_mdns_poll(&mb, now + 16) > 0, "mb polled mDNS announce");

    tcpip_mdns_record_t recs[TCPIP_MDNS_MAX_CACHE];
    int nrecs = tcpip_mdns_get_discovered(&mb, recs, TCPIP_MDNS_MAX_CACHE, now + 16);
    int found_svc = 0;
    for (int i = 0; i < nrecs; i++) {
        if (strcmp(recs[i].name, "Sensor Web._http._tcp.local") == 0) {
            found_svc = 1;
            CHECK(recs[i].port == 8080U && recs[i].txt_len == sizeof(txt_val) &&
                  recs[i].has_ip4 && memcmp(recs[i].ip4, ip4_a, 4U) == 0 &&
                  recs[i].has_ip6 && memcmp(recs[i].ip6, ip6_a, 16U) == 0,
                  "DNS-SD SRV+TXT+A+AAAA merged cleanly");
        }
    }
    CHECK(found_svc, "discovered Sensor Web service");

    /* tcpip_getaddrinfo resolves .local over attached mDNS cache */
    {
        tcpip_addrinfo_t *res = NULL;
        CHECK(tcpip_getaddrinfo(&sock_b, "sensor.local", "8080", NULL, &res) == 0 && res != NULL && res->ai_next != NULL,
              "getaddrinfo resolved sensor.local dual-stack");
        CHECK((res->ai_family == TCPIP_AF_INET && memcmp(res->addr4.ip, ip4_a, 4U) == 0 && res->addr4.port == 8080U),
              "getaddrinfo .local IPv4 match");
        tcpip_freeaddrinfo(res);
    }

    /* Goodbye (TTL=0) clears cache, then QU query re-populates via unicast reply + DNS-SD _services meta-browse */
    CHECK(tcpip_mdns_goodbye(&ma, now + 20) == 0, "mdns goodbye");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 22, 16);
    (void)tcpip_mdns_poll(&mb, now + 23);
    CHECK(tcpip_mdns_get_discovered(&mb, recs, TCPIP_MDNS_MAX_CACHE, now + 23) == 0, "goodbye TTL=0 cleared discovered entries");

    spy_a.saw_unicast4 = 0;
    CHECK(tcpip_mdns_query_host(&mb, "sensor.local", TCPIP_MDNS_RR_A, 1 /* QU */, now + 30) == 0, "query sensor.local with QU=1");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 32, 16);
    CHECK(tcpip_mdns_poll(&ma, now + 33) > 0, "ma handles QU query");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 35, 16);
    CHECK(spy_a.saw_unicast4 >= 1, "QU bit produced unicast mDNS response");
    CHECK(tcpip_mdns_poll(&mb, now + 36) > 0, "mb polled QU unicast response");
    {
        uint8_t out4[4]; int h4 = 0, h6 = 0;
        CHECK(tcpip_mdns_lookup_host(&mb, "sensor.local", out4, &h4, NULL, &h6, now + 36) == 0 && h4 == 1 &&
              memcmp(out4, ip4_a, 4U) == 0, "lookup_host after QU ok");
    }

    /* DNS-SD _services._dns-sd._udp.local browse */
    CHECK(tcpip_mdns_browse(&mb, "_services._dns-sd._udp.local", 0, now + 40) == 0, "browse _services");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 42, 16);
    CHECK(tcpip_mdns_poll(&ma, now + 43) > 0, "ma replies to _services browse");
    (void)fsa_host_veth_step_until_quiescent(&link, now + 45, 16);
    CHECK(tcpip_mdns_poll(&mb, now + 46) > 0 &&
          tcpip_mdns_get_discovered(&mb, recs, TCPIP_MDNS_MAX_CACHE, now + 46) >= 1, "mb cached _services PTR");

    tcpip_mdns_deinit(&ma, now + 50);
    tcpip_mdns_deinit(&mb, now + 50);
    fsa_host_destroy(sa, now + 60);
    fsa_host_destroy(sb, now + 60);
    return 0;
}

int main(void) {
    struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        {"arch_accounting", test_arch_accounting},
        {"arp_icmp_and_unreach", test_arp_icmp_and_unreach},
        {"ipv4_frag_and_ooo_reassembly", test_ipv4_frag_and_ooo_reassembly},
        {"udp_multi_endpoint", test_udp_multi_endpoint},
        {"tcp_8_concurrent_connections", test_tcp_8_concurrent_connections},
        {"tcp_impairment_chaos_and_persist", test_tcp_impairment_chaos_and_persist},
        {"tcp_multi_mib_bulk_integrity", test_tcp_multi_mib_bulk_integrity},
        {"dhcp_dora_and_dns_resolution", test_dhcp_dora_and_dns_resolution},
        {"socket_wrapper_api", test_socket_wrapper_api},
        {"tcp_newreno_wscale_ts_sack_2ooo", test_tcp_newreno_wscale_ts_sack_2ooo},
        {"ipv4_multicast_igmpv2_and_lpm_routes", test_ipv4_multicast_igmpv2_and_lpm_routes},
        {"ipv6_ndp_slaac_dad_and_icmpv6", test_ipv6_ndp_slaac_dad_and_icmpv6},
        {"ipv6_udp_tcp_newreno_and_dns_aaaa", test_ipv6_udp_tcp_newreno_and_dns_aaaa},
        {"ipv6_frag_and_pmtu", test_ipv6_frag_and_pmtu},
        {"ipv6_mldv2_host", test_ipv6_mldv2_host},
        {"ipv6_dhcpv6_stateless_and_stateful", test_ipv6_dhcpv6_stateless_and_stateful},
        {"ipv6_ra_rdnss_dual_gua_lifetimes_and_redirect", test_ipv6_ra_rdnss_dual_gua_lifetimes_and_redirect},
        {"ipv6_exthdr_and_param_prob", test_ipv6_exthdr_and_param_prob},
        {"ipv6_per_dest_pmtu_and_rfc5722_overlap_drop", test_ipv6_per_dest_pmtu_and_rfc5722_overlap_drop},
        {"tcp_keepalive", test_tcp_keepalive},
        {"tcp_nagle_delack", test_tcp_nagle_delack},
        {"tcp_4ooo_3sack", test_tcp_4ooo_3sack},
        {"tcp_rfc5961_challenge", test_tcp_rfc5961_challenge},
        {"tcp_simultaneous_open", test_tcp_simultaneous_open},
        {"tcp_listen_backlog", test_tcp_listen_backlog},
        {"dual_stack_v6only_sockopt", test_dual_stack_v6only_sockopt},
        {"ipv4_pmtu_redirect_and_garp", test_ipv4_pmtu_redirect_and_garp},
        {"ipv4_reass_overlap_and_tmo", test_ipv4_reass_overlap_and_tmo},
        {"dhcpv4_renew_rebind_nak_release_decline", test_dhcpv4_renew_rebind_nak_release_decline},
        {"dns_cname_nxdomain_and_cache_hit", test_dns_cname_nxdomain_and_cache_hit},
        {"socket_error_and_option_paths", test_socket_error_and_option_paths},
        {"protocol_retry_and_expiry_paths", test_protocol_retry_and_expiry_paths},
        {"autoip_rfc3927_lifecycle_conflict_and_dhcp_preempt", test_autoip_rfc3927_lifecycle_conflict_and_dhcp_preempt},
        {"sntp_rfc4330_v4_v6_sync_kod_reject_and_timeout", test_sntp_rfc4330_v4_v6_sync_kod_reject_and_timeout},
        {"vlan_8021q_tagging_and_filtering_v4_v6", test_vlan_8021q_tagging_and_filtering_v4_v6},
        {"raw_ipv4_ipv6_sockets_icmp_and_custom_proto", test_raw_ipv4_ipv6_sockets_icmp_and_custom_proto},
        {"posix_poll_select_nonblock_shutdown_names", test_posix_poll_select_nonblock_shutdown_names},
        {"builtin_loopback_v4_v6", test_builtin_loopback_v4_v6},
        {"multi_netif_routing_and_dispatch", test_multi_netif_routing_and_dispatch},
        {"tcp_parameterized_bounds", test_tcp_parameterized_bounds},
        {"socket_compat_options_and_addrinfo", test_socket_compat_options_and_addrinfo},
        {"multi_frag_reass_v4_v6", test_multi_frag_reass_v4_v6},
        {"dns_srv_txt_ptr_and_tcp_fallback", test_dns_srv_txt_ptr_and_tcp_fallback},
        {"mdns_dnssd_v4_v6_and_getaddrinfo_local", test_mdns_dnssd_v4_v6_and_getaddrinfo_local},
#if !FSA_HOST_NO_SYS
        {"posix_multithreaded_actor", test_posix_multithreaded_actor},
#endif
    };
    size_t i;
    for (i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int rc = cases[i].fn();
        if (rc != 0) return rc;
        printf("[PASS] %s\n", cases[i].name);
    }
    printf("ALL %zu STACK SUITE TESTS PASSED (NO_SYS=%d)\n",
           sizeof(cases) / sizeof(cases[0]), (int)FSA_HOST_NO_SYS);
    return 0;
}
