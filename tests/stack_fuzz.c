/* LibFuzzer + deterministic standalone wire-fuzzer for the generated C99 TCP/IPv4 stack. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tcpip_stack.h"

static void fuzz_on_output(void *ctx, int out_id, uint16_t src_slot,
                           const fsa_val_t *fields, int nfields) {
    (void)ctx;
    (void)out_id;
    (void)src_slot;
    (void)fields;
    (void)nfields;
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint8_t local_ip[4] = {10, 77, 0, 2};
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t gw[4] = {10, 77, 0, 1};
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x02};
    static const uint8_t zero_ip[4] = {0, 0, 0, 0};
    static const uint8_t local_ip6[16] = {0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t zero_ip6[16] = {0};
    static const uint8_t qname_wire[13] = {
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0
    };

    if (!data || size == 0U) return 0;

    tcpip_stack_system_t *sys = (tcpip_stack_system_t *)calloc(1U, sizeof(tcpip_stack_system_t));
    if (!sys) return 0;

    int64_t now_ms = 1000;
    if (tcpip_stack_init(sys, fuzz_on_output, NULL) != FSA_OK) {
        free(sys);
        return 0;
    }
    (void)tcpip_stack_init_if(sys, now_ms, local_ip, 4U, mask, 4U, gw, 4U, mac, 6U, 1500);
    (void)tcpip_stack_init_if6(sys, now_ms, local_ip6, 16U, 64, gw6, 16U, mac, 6U, 1500);
    (void)tcpip_stack_udp_bind(sys, now_ms, 0, zero_ip, 4U, 7007);
    (void)tcpip_stack_udp_bind(sys, now_ms, 1, zero_ip6, 16U, 7007);
    (void)tcpip_stack_tcp_listen(sys, now_ms, 0, zero_ip, 4U, 8080);
    (void)tcpip_stack_tcp_listen(sys, now_ms, 1, zero_ip6, 16U, 8080);

    static const uint8_t ll_ip6[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t mcast_ip4[4] = {239, 1, 2, 3};
    static const uint8_t mcast_ip6[16] = {0xFF, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};
    static const uint8_t sntp_srv4[4] = {10, 77, 0, 1};
    uint8_t mode = data[0];
    if ((mode & 0x01U) != 0U) {
        (void)tcpip_stack_dhcp_start(sys, now_ms, mac, 6U, 0x12345678);
    }
    if ((mode & 0x02U) != 0U) {
        if ((mode & 0x08U) != 0U) {
            (void)tcpip_stack_dns_resolve(sys, now_ms, 0, local_ip6, 16U, gw6, 16U,
                                          qname_wire, (uint16_t)sizeof(qname_wire), 0x4243, 28);
        } else {
            (void)tcpip_stack_dns_resolve(sys, now_ms, 0, local_ip, 4U, gw, 4U,
                                          qname_wire, (uint16_t)sizeof(qname_wire), 0x4242, 1);
        }
    }
    if ((mode & 0x10U) != 0U) {
        (void)tcpip_stack_dhcp6_start(sys, now_ms, mac, 6U, ll_ip6, 16U,
                                      (mode & 0x08U) ? 1 : 0, 0x123456);
    }
    if ((mode & 0x20U) != 0U) {
        (void)tcpip_stack_mcast_join(sys, now_ms, 0, 0, local_ip, 4U, mcast_ip4, 4U);
    }
    if ((mode & 0x40U) != 0U) {
        (void)tcpip_stack_mcast6_join(sys, now_ms, 0, 0, ll_ip6, 16U, mcast_ip6, 16U);
    }
    if ((mode & 0x80U) != 0U) {
        if ((mode & 0x08U) != 0U) {
            (void)tcpip_stack_eth_set_vlan(sys, now_ms, 100, 3);
            (void)tcpip_stack_ip6_set_vlan(sys, now_ms, 100, 3);
            (void)tcpip_stack_eth_set_raw(sys, now_ms, 1);
            (void)tcpip_stack_ip6_set_raw(sys, now_ms, 1);
        } else {
            (void)tcpip_stack_autoip_start(sys, now_ms, mac, 6U, 0x050A, 0);
            (void)tcpip_stack_sntp_query(sys, now_ms, local_ip, 4U, sntp_srv4, 4U, 3800000123LL);
        }
    }

    size_t pos = 1U;
    if ((mode & 0x04U) != 0U && pos < size) {
        /* Multi-frame mode: 2-byte big-endian length prefix per slice. */
        int frames = 0;
        while (pos + 2U <= size && frames < 6) {
            uint16_t flen = read_be16(data + pos);
            pos += 2U;
            size_t avail = size - pos;
            if ((size_t)flen > avail) flen = (uint16_t)avail;
            if (flen > 4096U) flen = 4096U;
            now_ms += 25;
            (void)tcpip_stack_rx_frame(sys, now_ms, data + pos, flen);
            (void)tcpip_stack_tick(sys, now_ms);
            pos += flen;
            frames++;
        }
    } else if (pos < size) {
        size_t avail = size - pos;
        uint16_t flen = avail > 4096U ? 4096U : (uint16_t)avail;
        (void)tcpip_stack_rx_frame(sys, now_ms + 10, data + pos, flen);
    }

    /* Advance timers cleanly across ARP, fragment reassembly, TCP RTX/MSL, DHCP, and DNS. */
    for (int t = 0; t < 3; t++) {
        now_ms += 500;
        (void)tcpip_stack_tick(sys, now_ms);
    }
    (void)tcpip_stack_shutdown(sys, now_ms + 100);
    free(sys);
    return 0;
}

#ifdef FSA_FUZZ_STANDALONE
static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x ? x : 0xA3C59AC3U;
    return *state;
}

static uint16_t ip_checksum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0U;
    for (size_t i = 0; i + 1U < len; i += 2U) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1U];
    }
    if ((len & 1U) != 0U) sum += (uint32_t)buf[len - 1U] << 8;
    while ((sum >> 16) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFU);
}

static void write_eth_hdr(uint8_t *f, uint16_t ethertype) {
    static const uint8_t dst[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x02};
    static const uint8_t src[6] = {0x02, 0x00, 0x00, 0x00, 0x77, 0x01};
    memcpy(f + 0, dst, 6U);
    memcpy(f + 6, src, 6U);
    f[12] = (uint8_t)(ethertype >> 8);
    f[13] = (uint8_t)(ethertype & 0xFFU);
}

static void finalize_ipv4(uint8_t *ip, size_t total_len, uint8_t proto, uint16_t frag_field) {
    ip[0] = 0x45U;
    ip[1] = 0x00U;
    ip[2] = (uint8_t)(total_len >> 8);
    ip[3] = (uint8_t)(total_len & 0xFFU);
    ip[4] = 0x12U;
    ip[5] = 0x34U;
    ip[6] = (uint8_t)(frag_field >> 8);
    ip[7] = (uint8_t)(frag_field & 0xFFU);
    ip[8] = 64U;
    ip[9] = proto;
    ip[10] = 0U;
    ip[11] = 0U;
    ip[12] = 10U; ip[13] = 77U; ip[14] = 0U; ip[15] = 1U;
    ip[16] = 10U; ip[17] = 77U; ip[18] = 0U; ip[19] = 2U;
    uint16_t csum = ip_checksum(ip, 20U);
    ip[10] = (uint8_t)(csum >> 8);
    ip[11] = (uint8_t)(csum & 0xFFU);
}

#define FSA_FUZZ_NUM_SEEDS 21

static uint16_t csum16_pseudo6(const uint8_t src[16], const uint8_t dst[16],
                               uint8_t next_hdr, const uint8_t *pay, size_t len) {
    uint32_t sum = 0U;
    size_t i;
    for (i = 0U; i < 16U; i += 2U) {
        sum += ((uint32_t)src[i] << 8) | (uint32_t)src[i + 1U];
        sum += ((uint32_t)dst[i] << 8) | (uint32_t)dst[i + 1U];
    }
    sum += (uint32_t)len >> 16;
    sum += (uint32_t)(len & 0xFFFFU);
    sum += (uint32_t)next_hdr;
    for (i = 0U; i + 1U < len; i += 2U) {
        sum += ((uint32_t)pay[i] << 8) | (uint32_t)pay[i + 1U];
    }
    if ((len & 1U) != 0U) sum += (uint32_t)pay[len - 1U] << 8;
    while ((sum >> 16) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFU);
}

static uint16_t csum16_pseudo4(const uint8_t src[4], const uint8_t dst[4],
                               uint8_t proto, const uint8_t *pay, size_t len) {
    uint32_t sum = 0U;
    size_t i;
    for (i = 0U; i < 4U; i += 2U) {
        sum += ((uint32_t)src[i] << 8) | (uint32_t)src[i + 1U];
        sum += ((uint32_t)dst[i] << 8) | (uint32_t)dst[i + 1U];
    }
    sum += (uint32_t)proto + (uint32_t)len;
    for (i = 0U; i + 1U < len; i += 2U) {
        sum += ((uint32_t)pay[i] << 8) | (uint32_t)pay[i + 1U];
    }
    if ((len & 1U) != 0U) sum += (uint32_t)pay[len - 1U] << 8;
    while ((sum >> 16) != 0U) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFU);
}

static size_t build_seed(int kind, uint8_t *out, uint8_t *mode_out) {
    memset(out, 0, 512U);
    if (mode_out) *mode_out = 0x04U;
    if (kind == 0) {
        /* ARP request for 10.77.0.2 */
        write_eth_hdr(out, 0x0806U);
        uint8_t *a = out + 14;
        a[0] = 0x00; a[1] = 0x01; a[2] = 0x08; a[3] = 0x00;
        a[4] = 6; a[5] = 4; a[6] = 0x00; a[7] = 0x01;
        a[8] = 0x02; a[9] = 0x00; a[10] = 0x00; a[11] = 0x00; a[12] = 0x77; a[13] = 0x01;
        a[14] = 10; a[15] = 77; a[16] = 0; a[17] = 1;
        a[24] = 10; a[25] = 77; a[26] = 0; a[27] = 2;
        return 42U;
    } else if (kind == 1) {
        /* ICMP echo request */
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *icmp = ip + 20;
        icmp[0] = 8U; icmp[1] = 0U;
        icmp[4] = 0x11U; icmp[5] = 0x22U; icmp[6] = 0x00U; icmp[7] = 0x01U;
        memcpy(icmp + 8, "pingseed", 8U);
        uint16_t ic = ip_checksum(icmp, 16U);
        icmp[2] = (uint8_t)(ic >> 8); icmp[3] = (uint8_t)(ic & 0xFFU);
        finalize_ipv4(ip, 36U, 1U, 0U);
        return 50U;
    } else if (kind == 2) {
        /* UDP datagram to port 7007 */
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *udp = ip + 20;
        udp[0] = 0x9CU; udp[1] = 0x41U;
        udp[2] = 0x1BU; udp[3] = 0x5FU; /* 7007 */
        udp[4] = 0x00U; udp[5] = 16U;
        memcpy(udp + 8, "udp-fuzz", 8U);
        finalize_ipv4(ip, 36U, 17U, 0U);
        return 50U;
    } else if (kind == 3) {
        /* TCP SYN to port 8080 */
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *tcp = ip + 20;
        tcp[0] = 0xC3U; tcp[1] = 0x50U;
        tcp[2] = 0x1FU; tcp[3] = 0x90U; /* 8080 */
        tcp[4] = 0x00U; tcp[5] = 0x01U; tcp[6] = 0x02U; tcp[7] = 0x03U;
        tcp[12] = 0x50U;
        tcp[13] = 0x02U; /* SYN */
        tcp[14] = 0x20U; tcp[15] = 0x00U;
        finalize_ipv4(ip, 40U, 6U, 0U);
        return 54U;
    } else if (kind == 4) {
        /* TCP SYN with MSS + NOP+WScale + SACK-Permitted + Timestamps (40B TCP header) */
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *tcp = ip + 20;
        tcp[0] = 0xC3U; tcp[1] = 0x51U;
        tcp[2] = 0x1FU; tcp[3] = 0x90U;
        tcp[7] = 0x10U;
        tcp[12] = 0xA0U; /* doff=10 (40B) */
        tcp[13] = 0x02U; /* SYN */
        tcp[14] = 0x20U; tcp[15] = 0x00U;
        tcp[20] = 2U; tcp[21] = 4U; tcp[22] = 0x05U; tcp[23] = 0xB4U;
        tcp[24] = 1U; tcp[25] = 3U; tcp[26] = 3U; tcp[27] = 2U;
        tcp[28] = 4U; tcp[29] = 2U;
        tcp[30] = 8U; tcp[31] = 10U; tcp[35] = 100U;
        finalize_ipv4(ip, 60U, 6U, 0U);
        return 74U;
    } else if (kind == 5) {
        /* IGMPv2 Membership Report (0x16) with MCAST mode bit */
        if (mode_out) *mode_out = 0x20U;
        static const uint8_t mc_dst[6] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x03};
        write_eth_hdr(out, 0x0800U);
        memcpy(out, mc_dst, 6U);
        uint8_t *ip = out + 14;
        uint8_t *igmp = ip + 20;
        igmp[0] = 0x11U; igmp[1] = 10U; /* General Query */
        uint16_t gc = ip_checksum(igmp, 8U);
        igmp[2] = (uint8_t)(gc >> 8); igmp[3] = (uint8_t)(gc & 0xFFU);
        finalize_ipv4(ip, 28U, 2U, 0U);
        ip[16] = 224U; ip[17] = 0U; ip[18] = 0U; ip[19] = 1U;
        ip[10] = 0U; ip[11] = 0U;
        uint16_t ic = ip_checksum(ip, 20U);
        ip[10] = (uint8_t)(ic >> 8); ip[11] = (uint8_t)(ic & 0xFFU);
        return 42U;
    } else if (kind == 6) {
        /* IPv4 fragment MF=1 */
        write_eth_hdr(out, 0x0800U);
        finalize_ipv4(out + 14, 44U, 17U, 0x2000U);
        return 58U;
    } else if (kind == 7) {
        /* IPv6 ICMPv6 Echo Request to fd77::2 */
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        ip6[0] = 0x60U; ip6[5] = 16U; ip6[6] = 58U; ip6[7] = 64U;
        ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
        ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
        ip6[40] = 128U; ip6[41] = 0U;
        memcpy(ip6 + 48, "ping6sd!", 8U);
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 58U, ip6 + 40, 16U);
        ip6[42] = (uint8_t)(chk >> 8); ip6[43] = (uint8_t)(chk & 0xFFU);
        return 70U;
    } else if (kind == 8) {
        /* IPv6 NDP Neighbor Solicitation (Type 135, HLIM 255) */
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        ip6[0] = 0x60U; ip6[5] = 32U; ip6[6] = 58U; ip6[7] = 255U;
        ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
        ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
        ip6[40] = 135U;
        ip6[48] = 0xFDU; ip6[49] = 0x77U; ip6[63] = 2U;
        ip6[64] = 1U; ip6[65] = 1U;
        ip6[66] = 0x02U; ip6[67] = 0U; ip6[68] = 0U; ip6[69] = 0U; ip6[70] = 0x77U; ip6[71] = 1U;
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 58U, ip6 + 40, 32U);
        ip6[42] = (uint8_t)(chk >> 8); ip6[43] = (uint8_t)(chk & 0xFFU);
        return 86U;
    } else if (kind == 9) {
        /* IPv6 NDP Router Advertisement (Type 134, HLIM 255) */
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        ip6[0] = 0x60U; ip6[5] = 56U; ip6[6] = 58U; ip6[7] = 255U;
        ip6[8] = 0xFEU; ip6[9] = 0x80U; ip6[23] = 1U;
        ip6[24] = 0xFFU; ip6[25] = 0x02U; ip6[39] = 1U;
        ip6[40] = 134U;
        ip6[56] = 1U; ip6[57] = 1U;
        ip6[64] = 3U; ip6[65] = 4U; ip6[66] = 64U; ip6[67] = 0x40U;
        ip6[80] = 0x20U; ip6[81] = 0x01U; ip6[82] = 0x0DU; ip6[83] = 0xB8U;
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 58U, ip6 + 40, 56U);
        ip6[42] = (uint8_t)(chk >> 8); ip6[43] = (uint8_t)(chk & 0xFFU);
        return 110U;
    } else if (kind == 10) {
        /* IPv6 Fragment Header (NH=44, M=1) + UDP */
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        ip6[0] = 0x60U; ip6[5] = 24U; ip6[6] = 44U; ip6[7] = 64U;
        ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
        ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
        ip6[40] = 17U; ip6[43] = 1U; ip6[47] = 9U;
        return 78U;
    } else if (kind == 11) {
        /* DHCPv4 OFFER (UDP 67->68, xid=0x12345678, Opt53=2 + Opt51=60 + Opt54=10.77.0.1) */
        if (mode_out) *mode_out = 0x01U;
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *udp = ip + 20;
        uint8_t *bootp = udp + 8;
        bootp[0] = 2U; bootp[1] = 1U; bootp[2] = 6U;
        bootp[4] = 0x12U; bootp[5] = 0x34U; bootp[6] = 0x56U; bootp[7] = 0x78U;
        bootp[16] = 10U; bootp[17] = 77U; bootp[18] = 0U; bootp[19] = 55U;
        bootp[20] = 10U; bootp[21] = 77U; bootp[22] = 0U; bootp[23] = 1U;
        bootp[28] = 0x02U; bootp[32] = 0x77U; bootp[33] = 0x02U;
        bootp[236] = 99U; bootp[237] = 130U; bootp[238] = 83U; bootp[239] = 99U;
        bootp[240] = 53U; bootp[241] = 1U; bootp[242] = 2U; /* OFFER */
        bootp[243] = 1U; bootp[244] = 4U; bootp[245] = 255U; bootp[246] = 255U; bootp[247] = 255U;
        bootp[249] = 3U; bootp[250] = 4U; bootp[251] = 10U; bootp[252] = 77U; bootp[254] = 1U;
        bootp[255] = 51U; bootp[256] = 4U; bootp[260] = 60U;
        bootp[261] = 54U; bootp[262] = 4U; bootp[263] = 10U; bootp[264] = 77U; bootp[266] = 1U;
        bootp[267] = 255U;
        size_t ulen = 8U + 268U;
        udp[0] = 0U; udp[1] = 67U; udp[2] = 0U; udp[3] = 68U;
        udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
        finalize_ipv4(ip, 20U + ulen, 17U, 0U);
        ip[16] = 255U; ip[17] = 255U; ip[18] = 255U; ip[19] = 255U;
        ip[10] = 0U; ip[11] = 0U;
        uint16_t ic = ip_checksum(ip, 20U);
        ip[10] = (uint8_t)(ic >> 8); ip[11] = (uint8_t)(ic & 0xFFU);
        uint16_t uc = csum16_pseudo4(ip + 12, ip + 16, 17U, udp, ulen);
        udp[6] = (uint8_t)(uc >> 8); udp[7] = (uint8_t)(uc & 0xFFU);
        return 14U + 20U + ulen;
    } else if (kind == 12) {
        /* DHCPv6 ADVERTISE (UDP6 547->546, stateful mode) */
        if (mode_out) *mode_out = 0x18U;
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        uint8_t *udp = ip6 + 40;
        uint8_t *msg = udp + 8;
        msg[0] = 2U; /* ADVERTISE */
        msg[1] = 0x12U; msg[2] = 0x34U; msg[3] = 0x56U;
        /* Opt 2 Server ID (len 4) */
        msg[4] = 0U; msg[5] = 2U; msg[6] = 0U; msg[7] = 4U;
        msg[8] = 'S'; msg[9] = 'R'; msg[10] = 'V'; msg[11] = '1';
        /* Opt 3 IA_NA (len 40) + Opt 5 IAADDR (len 24) */
        msg[12] = 0U; msg[13] = 3U; msg[14] = 0U; msg[15] = 40U;
        msg[19] = 1U; msg[23] = 2U; msg[27] = 3U;
        msg[28] = 0U; msg[29] = 5U; msg[30] = 0U; msg[31] = 24U;
        msg[32] = 0x20U; msg[33] = 0x01U; msg[34] = 0x0DU; msg[35] = 0xB8U; msg[47] = 0x42U;
        msg[51] = 4U; msg[55] = 5U;
        size_t mlen = 56U;
        size_t ulen = 8U + mlen;
        udp[0] = (uint8_t)(547U >> 8); udp[1] = (uint8_t)(547U & 0xFFU);
        udp[2] = (uint8_t)(546U >> 8); udp[3] = (uint8_t)(546U & 0xFFU);
        udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
        ip6[0] = 0x60U;
        ip6[4] = (uint8_t)(ulen >> 8); ip6[5] = (uint8_t)(ulen & 0xFFU);
        ip6[6] = 17U; ip6[7] = 64U;
        ip6[8] = 0xFEU; ip6[9] = 0x80U; ip6[23] = 1U;
        ip6[24] = 0xFEU; ip6[25] = 0x80U; ip6[39] = 2U;
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 17U, udp, ulen);
        udp[6] = (uint8_t)(chk >> 8); udp[7] = (uint8_t)(chk & 0xFFU);
        return 14U + 40U + ulen;
    } else if (kind == 13) {
        /* MLDv2 General Query inside Hop-by-Hop Router Alert */
        if (mode_out) *mode_out = 0x40U;
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        uint8_t *hbh = ip6 + 40;
        uint8_t *mld = hbh + 8;
        hbh[0] = 58U; hbh[1] = 0U; hbh[2] = 5U; hbh[3] = 2U;
        hbh[6] = 1U;
        mld[0] = 130U; mld[4] = 0U; mld[5] = 60U;
        ip6[0] = 0x60U; ip6[5] = 32U; ip6[6] = 0U; ip6[7] = 1U;
        ip6[8] = 0xFEU; ip6[9] = 0x80U; ip6[23] = 1U;
        ip6[24] = 0xFFU; ip6[25] = 0x02U; ip6[39] = 1U;
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 58U, mld, 24U);
        mld[2] = (uint8_t)(chk >> 8); mld[3] = (uint8_t)(chk & 0xFFU);
        return 14U + 40U + 32U;
    } else if (kind == 14) {
        /* IPv6 Extension Header Chain (HBH=0 -> DestOpts=60 -> ICMPv6 Echo) */
        write_eth_hdr(out, 0x86DDU);
        uint8_t *ip6 = out + 14;
        uint8_t *hbh = ip6 + 40;
        uint8_t *dstopt = hbh + 8;
        uint8_t *icmp6 = dstopt + 8;
        hbh[0] = 60U; hbh[2] = 1U; hbh[3] = 4U;
        dstopt[0] = 58U; dstopt[2] = 1U; dstopt[3] = 4U;
        icmp6[0] = 128U; memcpy(icmp6 + 8, "exthdr!!", 8U);
        ip6[0] = 0x60U; ip6[5] = 32U; ip6[6] = 0U; ip6[7] = 64U;
        ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
        ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
        uint16_t chk = csum16_pseudo6(ip6 + 8, ip6 + 24, 58U, icmp6, 16U);
        icmp6[2] = (uint8_t)(chk >> 8); icmp6[3] = (uint8_t)(chk & 0xFFU);
        return 14U + 40U + 32U;
    } else if (kind == 15) {
        /* ICMPv4 Type 3 Code 4 Fragmentation Needed (next-hop MTU 1280) */
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *icmp = ip + 20;
        icmp[0] = 3U; icmp[1] = 4U;
        icmp[6] = (uint8_t)(1280U >> 8); icmp[7] = (uint8_t)(1280U & 0xFFU);
        icmp[8] = 0x45U; icmp[17] = 17U;
        icmp[20] = 10U; icmp[21] = 77U; icmp[23] = 2U;
        icmp[24] = 10U; icmp[25] = 77U; icmp[27] = 99U;
        uint16_t ic = ip_checksum(icmp, 36U);
        icmp[2] = (uint8_t)(ic >> 8); icmp[3] = (uint8_t)(ic & 0xFFU);
        finalize_ipv4(ip, 56U, 1U, 0U);
        return 70U;
    } else if (kind == 16) {
        /* kind == 16: DNS CNAME + A Response (UDP 53->5353, txid 0x4242) */
        if (mode_out) *mode_out = 0x02U;
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *udp = ip + 20;
        uint8_t *dns = udp + 8;
        dns[0] = 0x42U; dns[1] = 0x42U; dns[2] = 0x81U; dns[3] = 0x80U;
        dns[5] = 1U; dns[7] = 2U; /* QD=1, AN=2 */
        static const uint8_t qn[13] = {7,'e','x','a','m','p','l','e',3,'o','r','g',0};
        size_t pos = 12U;
        memcpy(dns + pos, qn, 13U); pos += 13U;
        dns[pos++] = 0U; dns[pos++] = 1U; dns[pos++] = 0U; dns[pos++] = 1U;
        /* RR#1 CNAME */
        dns[pos++] = 0xC0U; dns[pos++] = 12U;
        dns[pos++] = 0U; dns[pos++] = 5U; dns[pos++] = 0U; dns[pos++] = 1U;
        dns[pos++] = 0U; dns[pos++] = 0U; dns[pos++] = 0U; dns[pos++] = 60U;
        dns[pos++] = 0U; dns[pos++] = 2U; dns[pos++] = 0xC0U; dns[pos++] = 12U;
        /* RR#2 A = 93.184.216.34 */
        dns[pos++] = 0xC0U; dns[pos++] = 12U;
        dns[pos++] = 0U; dns[pos++] = 1U; dns[pos++] = 0U; dns[pos++] = 1U;
        dns[pos++] = 0U; dns[pos++] = 0U; dns[pos++] = 0U; dns[pos++] = 120U;
        dns[pos++] = 0U; dns[pos++] = 4U;
        dns[pos++] = 93U; dns[pos++] = 184U; dns[pos++] = 216U; dns[pos++] = 34U;
        size_t ulen = 8U + pos;
        udp[0] = 0U; udp[1] = 53U; udp[2] = 0x14U; udp[3] = 0xE9U;
        udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)(ulen & 0xFFU);
        finalize_ipv4(ip, 20U + ulen, 17U, 0U);
        uint16_t uc = csum16_pseudo4(ip + 12, ip + 16, 17U, udp, ulen);
        udp[6] = (uint8_t)(uc >> 8); udp[7] = (uint8_t)(uc & 0xFFU);
        return 14U + 20U + ulen;
    } else if (kind == 17) {
        /* IEEE 802.1Q VLAN 100 PCP 3 tagged ICMPv4 Echo */
        if (mode_out) *mode_out = 0x88U;
        write_eth_hdr(out, 0x8100U);
        out[14] = 0x60U; out[15] = 0x64U;
        out[16] = 0x08U; out[17] = 0x00U;
        uint8_t *ip = out + 18;
        uint8_t *icmp = ip + 20;
        icmp[0] = 8U; icmp[5] = 1U; icmp[7] = 1U;
        memcpy(icmp + 8, "vlanping", 8U);
        uint16_t ic = ip_checksum(icmp, 16U);
        icmp[2] = (uint8_t)(ic >> 8); icmp[3] = (uint8_t)(ic & 0xFFU);
        finalize_ipv4(ip, 36U, 1U, 0U);
        return 18U + 36U;
    } else if (kind == 18) {
        /* AutoIP ARP probe conflict seed */
        if (mode_out) *mode_out = 0x80U;
        write_eth_hdr(out, 0x0806U);
        uint8_t *a = out + 14;
        a[0] = 0x00U; a[1] = 0x01U; a[2] = 0x08U; a[3] = 0x00U;
        a[4] = 6U; a[5] = 4U; a[6] = 0x00U; a[7] = 0x01U;
        a[8] = 0x02U; a[9] = 0x00U; a[10] = 0x00U; a[11] = 0x00U; a[12] = 0x77U; a[13] = 0x99U;
        a[14] = 169U; a[15] = 254U; a[16] = 5U; a[17] = 10U;
        a[24] = 169U; a[25] = 254U; a[26] = 5U; a[27] = 10U;
        return 42U;
    } else if (kind == 19) {
        /* SNTPv4 UDP/123 -> 49123 server response */
        if (mode_out) *mode_out = 0x80U;
        write_eth_hdr(out, 0x0800U);
        uint8_t *ip = out + 14;
        uint8_t *udp = ip + 20;
        uint8_t *ntp = udp + 8;
        ntp[0] = 0x24U; ntp[1] = 2U;
        /* echo originate sec 3800000123 (0xE27ED47B) */
        ntp[24] = 0xE2U; ntp[25] = 0x7EU; ntp[26] = 0xD4U; ntp[27] = 0x7BU;
        ntp[40] = 0xE9U; ntp[41] = 0x00U; ntp[42] = 0x00U; ntp[43] = 0x00U;
        udp[0] = 0U; udp[1] = 123U; udp[2] = 0xBFU; udp[3] = 0xE3U;
        udp[4] = 0U; udp[5] = 56U;
        finalize_ipv4(ip, 76U, 17U, 0U);
        uint16_t uc = csum16_pseudo4(ip + 12, ip + 16, 17U, udp, 56U);
        udp[6] = (uint8_t)(uc >> 8); udp[7] = (uint8_t)(uc & 0xFFU);
        return 14U + 76U;
    }
    /* kind == 20: Raw custom protocol 253 over IPv6 */
    if (mode_out) *mode_out = 0x88U;
    write_eth_hdr(out, 0x8100U);
    out[14] = 0x60U; out[15] = 0x64U;
    out[16] = 0x86U; out[17] = 0xDDU;
    uint8_t *ip6 = out + 18;
    ip6[0] = 0x60U; ip6[5] = 8U; ip6[6] = 253U; ip6[7] = 64U;
    ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
    ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
    memcpy(ip6 + 40, "RAW6SEED", 8U);
    return 18U + 40U + 8U;
}

int main(int argc, char **argv) {
    uint32_t iters = 20000U;
    const char *dump_dir = NULL;
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0) {
            long v = strtol(argv[++i], NULL, 10);
            if (v > 0) iters = (uint32_t)v;
        } else if (strcmp(argv[i], "--dump-seeds") == 0) {
            dump_dir = argv[++i];
        }
    }

    uint8_t seeds[FSA_FUZZ_NUM_SEEDS][512];
    uint8_t seed_modes[FSA_FUZZ_NUM_SEEDS];
    size_t seed_lens[FSA_FUZZ_NUM_SEEDS];
    for (int k = 0; k < FSA_FUZZ_NUM_SEEDS; k++) {
        seed_lens[k] = build_seed(k, seeds[k], &seed_modes[k]);
    }

    if (dump_dir) {
        uint8_t rec[600];
        for (int k = 0; k < FSA_FUZZ_NUM_SEEDS; k++) {
            char path[512];
            snprintf(path, sizeof(path), "%s/seed_%02d.bin", dump_dir, k);
            FILE *fp = fopen(path, "wb");
            if (!fp) return 2;
            rec[0] = seed_modes[k];
            memcpy(rec + 1U, seeds[k], seed_lens[k]);
            fwrite(rec, 1U, 1U + seed_lens[k], fp);
            fclose(fp);
        }
        printf("PASS: dumped %d seeds to %s\n", FSA_FUZZ_NUM_SEEDS, dump_dir);
        return 0;
    }

    uint8_t *buf = (uint8_t *)malloc(4200U);
    if (!buf) return 1;

    uint32_t rng = 0x5F3759DFU;
    for (uint32_t it = 0; it < iters; it++) {
        uint32_t r = xorshift32(&rng);
        buf[0] = (uint8_t)(r & 0xFFU);
        size_t sz = 1U;
        if ((it % 4U) == 0U) {
            /* Random byte blob up to 1600B */
            size_t flen = 1U + (size_t)(xorshift32(&rng) % 1600U);
            for (size_t j = 0; j < flen; j++) buf[sz + j] = (uint8_t)(xorshift32(&rng) & 0xFFU);
            sz += flen;
        } else if ((r & 0x04U) != 0U) {
            /* Multi-frame sequence combining mutated seeds */
            int nf = 1 + (int)(xorshift32(&rng) % 4U);
            for (int f = 0; f < nf && sz + 520U < 4200U; f++) {
                int sk = (int)(xorshift32(&rng) % (uint32_t)FSA_FUZZ_NUM_SEEDS);
                size_t sl = seed_lens[sk];
                size_t ml = 1U + (size_t)(xorshift32(&rng) % (sl + 16U));
                if (ml > 400U) ml = 400U;
                buf[sz] = (uint8_t)(ml >> 8);
                buf[sz + 1U] = (uint8_t)(ml & 0xFFU);
                memcpy(buf + sz + 2U, seeds[sk], sl < ml ? sl : ml);
                if (ml > sl) {
                    for (size_t k = sl; k < ml; k++) buf[sz + 2U + k] = (uint8_t)(xorshift32(&rng) & 0xFFU);
                }
                for (int m = 0; m < 3; m++) {
                    size_t idx = (size_t)(xorshift32(&rng) % ml);
                    buf[sz + 2U + idx] ^= (uint8_t)(1U << (xorshift32(&rng) % 8U));
                }
                sz += 2U + ml;
            }
        } else {
            /* Single mutated protocol seed */
            int sk = (int)(it % (uint32_t)FSA_FUZZ_NUM_SEEDS);
            size_t sl = seed_lens[sk];
            size_t flen = (it % (uint32_t)FSA_FUZZ_NUM_SEEDS == 0U) ? (1U + (size_t)(xorshift32(&rng) % sl)) : sl;
            buf[0] = (buf[0] & 0x04U) ? seed_modes[sk] : (uint8_t)(seed_modes[sk] | (buf[0] & 0x7BU));
            memcpy(buf + sz, seeds[sk], flen);
            for (int m = 0; m < 4; m++) {
                size_t idx = (size_t)(xorshift32(&rng) % flen);
                buf[sz + idx] ^= (uint8_t)(xorshift32(&rng) & 0xFFU);
            }
            sz += flen;
        }
        (void)LLVMFuzzerTestOneInput(buf, sz);
    }

    free(buf);
    printf("PASS: stack_fuzz completed %u strict mutated iterations\n", (unsigned)iters);
    return 0;
}
#endif /* FSA_FUZZ_STANDALONE */
