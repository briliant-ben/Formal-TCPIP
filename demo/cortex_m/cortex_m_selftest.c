/* Bare-metal Cortex-M3 self-test running TCPIP_PROFILE_TINY (< 64 KiB SRAM) on QEMU mps2-an385. */
#include <stdint.h>
#include <string.h>

#include "tcpip_stack.h"

void cm3_puts(const char *s);

static const uint8_t k_dut_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x88, 0x02};
static const uint8_t k_peer_mac[6] = {0x02, 0x00, 0x00, 0x00, 0x88, 0x01};

static int cm3_fail(unsigned step) {
    char msg[10] = {'F', 'A', 'I', 'L', ' ', '#',
                    (char)('0' + ((step / 10U) % 10U)),
                    (char)('0' + (step % 10U)), '\n', '\0'};
    cm3_puts(msg);
    return 1;
}

#define CHECK(cond, step)                                                                          \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            return cm3_fail((step));                                                               \
        }                                                                                          \
    } while (0)

static tcpip_stack_system_t g_sys;

static uint8_t g_last_tx[1600];
static uint16_t g_last_tx_len = 0U;
static uint32_t g_tx_count = 0U;

static int g_udp_seen = 0;
static uint8_t g_udp_rx[128];
static uint16_t g_udp_rx_len = 0U;

static int g_tcp_accepted = 0;
static int g_tcp_child = -1;
static int g_tcp_closed = 0;
static uint8_t g_tcp_rx[128];
static uint16_t g_tcp_rx_len = 0U;

static void on_out(void *ctx, int out_id, uint16_t src_slot,
                   const fsa_val_t *fields, int nfields) {
    (void)ctx;
    if (out_id == TCPIP_STACK_OUT_WIRE_TX && nfields >= 1 && fields[0].kind == FSA_KIND_BYTES) {
        g_last_tx_len = fields[0].bytes.len < sizeof(g_last_tx) ? fields[0].bytes.len : (uint16_t)sizeof(g_last_tx);
        if (g_last_tx_len > 0U && fields[0].bytes.ptr) {
            memcpy(g_last_tx, fields[0].bytes.ptr, g_last_tx_len);
        }
        g_tx_count++;
    } else if (out_id == TCPIP_STACK_OUT_UDP_RX && nfields >= 4 && fields[3].kind == FSA_KIND_BYTES) {
        g_udp_rx_len = fields[3].bytes.len < sizeof(g_udp_rx) ? fields[3].bytes.len : (uint16_t)sizeof(g_udp_rx);
        if (g_udp_rx_len > 0U && fields[3].bytes.ptr) {
            memcpy(g_udp_rx, fields[3].bytes.ptr, g_udp_rx_len);
        }
        g_udp_seen++;
    } else if (out_id == TCPIP_STACK_OUT_TCP_ACCEPTED) {
        g_tcp_accepted = 1;
        g_tcp_child = (int)src_slot;
    } else if (out_id == TCPIP_STACK_OUT_TCP_RX_DATA && nfields >= 1 && fields[0].kind == FSA_KIND_BYTES) {
        uint16_t take = fields[0].bytes.len < (uint16_t)(sizeof(g_tcp_rx) - g_tcp_rx_len)
                            ? fields[0].bytes.len
                            : (uint16_t)(sizeof(g_tcp_rx) - g_tcp_rx_len);
        if (take > 0U && fields[0].bytes.ptr) {
            memcpy(g_tcp_rx + g_tcp_rx_len, fields[0].bytes.ptr, take);
            g_tcp_rx_len = (uint16_t)(g_tcp_rx_len + take);
        }
    } else if (out_id == TCPIP_STACK_OUT_TCP_CLOSED) {
        g_tcp_closed = 1;
    }
}

static uint16_t rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint16_t inet_csum(const uint8_t *buf, size_t len, uint32_t init) {
    uint32_t sum = init;
    for (size_t i = 0U; i + 1U < len; i += 2U) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1U];
    }
    if ((len & 1U) != 0U) sum += (uint32_t)buf[len - 1U] << 8;
    while ((sum >> 16) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFU);
}

static void fill_eth_ipv4(uint8_t *f, uint16_t ip_tot_len, uint8_t proto,
                          const uint8_t peer_ip[4], const uint8_t dut_ip[4]) {
    memcpy(f + 0, k_dut_mac, 6U);
    memcpy(f + 6, k_peer_mac, 6U);
    f[12] = 0x08U; f[13] = 0x00U;
    uint8_t *ip = f + 14;
    memset(ip, 0, 20U);
    ip[0] = 0x45U;
    wr_be16(ip + 2, ip_tot_len);
    wr_be16(ip + 4, 0x1001U);
    ip[8] = 64U;
    ip[9] = proto;
    memcpy(ip + 12, peer_ip, 4U);
    memcpy(ip + 16, dut_ip, 4U);
    wr_be16(ip + 10, inet_csum(ip, 20U, 0U));
}

static void fill_tcp_csum(const uint8_t src_ip[4], const uint8_t dst_ip[4], uint8_t *tcp, size_t tcp_len) {
    uint32_t ph = 0U;
    ph += ((uint32_t)src_ip[0] << 8) | src_ip[1];
    ph += ((uint32_t)src_ip[2] << 8) | src_ip[3];
    ph += ((uint32_t)dst_ip[0] << 8) | dst_ip[1];
    ph += ((uint32_t)dst_ip[2] << 8) | dst_ip[3];
    ph += 6U;
    ph += (uint32_t)tcp_len;
    tcp[16] = 0U; tcp[17] = 0U;
    wr_be16(tcp + 16, inet_csum(tcp, tcp_len, ph));
}

static void fill_tcp_rx(uint8_t *pkt, const uint8_t peer_ip[4], const uint8_t dut_ip[4],
                        uint32_t seq, uint32_t ack, uint8_t flags,
                        const uint8_t *payload, size_t plen) {
    memset(pkt, 0, 54U + plen);
    wr_be16(pkt + 34, 50001U);
    wr_be16(pkt + 36, 8080U);
    wr_be32(pkt + 38, seq);
    wr_be32(pkt + 42, ack);
    pkt[34 + 12] = 0x50U;
    pkt[34 + 13] = flags;
    wr_be16(pkt + 34 + 14, 8192U);
    if (plen > 0U && payload != NULL) {
        memcpy(pkt + 54, payload, plen);
    }
    fill_tcp_csum(peer_ip, dut_ip, pkt + 34, 20U + plen);
    fill_eth_ipv4(pkt, (uint16_t)(40U + plen), 6U, peer_ip, dut_ip);
}

int main(void) {
    static const uint8_t dut_ip[4] = {10, 88, 0, 2};
    static const uint8_t peer_ip[4] = {10, 88, 0, 1};
    static const uint8_t mask[4] = {255, 255, 255, 0};

    CHECK(sizeof(g_sys) <= 56U * 1024U, 1U);
    CHECK(tcpip_stack_init(&g_sys, on_out, NULL) == FSA_OK, 2U);
    CHECK(tcpip_stack_init_if(&g_sys, 100, dut_ip, 4U, mask, 4U, peer_ip, 4U, k_dut_mac, 6U, 1500) == FSA_OK,
          3U);

    /* 1. ARP Request -> ARP Reply */
    uint8_t pkt[160];
    memset(pkt, 0, sizeof(pkt));
    memset(pkt, 0xFF, 6U);
    memcpy(pkt + 6, k_peer_mac, 6U);
    pkt[12] = 0x08U; pkt[13] = 0x06U;
    uint8_t *a = pkt + 14;
    a[0] = 0x00; a[1] = 0x01; a[2] = 0x08; a[3] = 0x00; a[4] = 6U; a[5] = 4U; a[6] = 0x00; a[7] = 0x01;
    memcpy(a + 8, k_peer_mac, 6U);
    memcpy(a + 14, peer_ip, 4U);
    memcpy(a + 24, dut_ip, 4U);
    CHECK(tcpip_stack_rx_frame(&g_sys, 110, pkt, 42U) == FSA_OK, 4U);
    CHECK(g_tx_count == 1U && g_last_tx_len >= 42U && rd_be16(g_last_tx + 12) == 0x0806U &&
          rd_be16(g_last_tx + 20) == 2U, 5U);

    /* 2. ICMP Echo Request -> Echo Reply */
    memset(pkt, 0, sizeof(pkt));
    pkt[34] = 8U;
    wr_be16(pkt + 38, 0x1122U);
    wr_be16(pkt + 40, 1U);
    memcpy(pkt + 42, "cm3-ping", 8U);
    wr_be16(pkt + 36, inet_csum(pkt + 34, 16U, 0U));
    fill_eth_ipv4(pkt, 36U, 1U, peer_ip, dut_ip);
    CHECK(tcpip_stack_rx_frame(&g_sys, 120, pkt, 50U) == FSA_OK, 6U);
    CHECK(g_tx_count == 2U && g_last_tx_len == 50U && g_last_tx[34] == 0U &&
          memcmp(g_last_tx + 42, "cm3-ping", 8U) == 0, 7U);

    /* 3. UDP bind + RX + echo TX */
    CHECK(tcpip_stack_udp_bind(&g_sys, 130, 0, NULL, 0U, 7007) == FSA_OK, 8U);
    memset(pkt, 0, sizeof(pkt));
    wr_be16(pkt + 34, 40001U);
    wr_be16(pkt + 36, 7007U);
    wr_be16(pkt + 38, 16U);
    memcpy(pkt + 42, "helloCM3", 8U);
    fill_eth_ipv4(pkt, 36U, 17U, peer_ip, dut_ip);
    CHECK(tcpip_stack_rx_frame(&g_sys, 140, pkt, 50U) == FSA_OK, 9U);
    CHECK(g_udp_seen == 1 && g_udp_rx_len == 8U && memcmp(g_udp_rx, "helloCM3", 8U) == 0, 10U);
    static const uint8_t udp_reply_msg[6] = {'o', 'k', '-', 'c', 'm', '3'};
    CHECK(tcpip_stack_udp_sendto(&g_sys, 145, 0, dut_ip, 4U, peer_ip, 4U, 40001, udp_reply_msg, 6U) == FSA_OK,
          11U);
    CHECK(g_tx_count == 3U && g_last_tx_len == 48U && memcmp(g_last_tx + 42, "ok-cm3", 6U) == 0, 12U);

    /* 4. TCP listen + 3-way handshake + echo + close */
    CHECK(tcpip_stack_tcp_listen(&g_sys, 150, 0, NULL, 0U, 8080) == FSA_OK, 13U);
    uint32_t peer_seq = UINT32_C(0x20001000);
    fill_tcp_rx(pkt, peer_ip, dut_ip, peer_seq, 0U, 0x02U, NULL, 0U);
    CHECK(tcpip_stack_rx_frame(&g_sys, 160, pkt, 54U) == FSA_OK, 14U);
    CHECK(g_tcp_accepted == 0 && g_tx_count == 4U && (g_last_tx[34 + 13] & 0x12U) == 0x12U,
          15U);
    uint32_t dut_iss = rd_be32(g_last_tx + 38);
    peer_seq += 1U;

    /* Peer completes 3-way handshake with pure ACK (SYN_RCVD -> ESTABLISHED), emitting accepted. */
    fill_tcp_rx(pkt, peer_ip, dut_ip, peer_seq, dut_iss + 1U, 0x10U, NULL, 0U);
    CHECK(tcpip_stack_rx_frame(&g_sys, 165, pkt, 54U) == FSA_OK, 16U);
    CHECK(g_tcp_accepted == 1 && g_tcp_child >= 0, 16U);

    /* Peer sends PSH+ACK + "tcpCM3!" */
    static const uint8_t tcp_rx_msg[7] = {'t', 'c', 'p', 'C', 'M', '3', '!'};
    fill_tcp_rx(pkt, peer_ip, dut_ip, peer_seq, dut_iss + 1U, 0x18U, tcp_rx_msg, sizeof(tcp_rx_msg));
    CHECK(tcpip_stack_rx_frame(&g_sys, 170, pkt, 61U) == FSA_OK, 17U);
    CHECK(g_tcp_rx_len == 7U && memcmp(g_tcp_rx, "tcpCM3!", 7U) == 0, 18U);

    static const uint8_t tcp_rsp[7] = {'C', 'M', '3', '_', 'A', 'C', 'K'};
    uint32_t tx_before = g_tx_count;
    CHECK(tcpip_stack_tcp_send(&g_sys, 180, g_tcp_child, tcp_rsp, 7U) == FSA_OK, 19U);
    CHECK(g_tx_count > tx_before, 20U);
    uint8_t doff = (uint8_t)(((g_last_tx[34 + 12] >> 4) & 0x0FU) * 4U);
    CHECK(g_last_tx_len >= (uint16_t)(34U + doff + 7U) &&
          memcmp(g_last_tx + 34U + doff, "CM3_ACK", 7U) == 0, 21U);

    /* Close cleanly */
    CHECK(tcpip_stack_tcp_close(&g_sys, 200, g_tcp_child) == FSA_OK, 22U);
    CHECK(tcpip_stack_shutdown(&g_sys, 210) == FSA_OK, 23U);

    cm3_puts("PASS: cortex_m3 bare-metal selftest ok\n");
    return 0;
}
