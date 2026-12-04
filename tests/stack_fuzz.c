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

static size_t build_seed(int kind, uint8_t *out) {
    memset(out, 0, 256U);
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
        /* IGMPv2 Membership Report (0x16) */
        static const uint8_t mc_dst[6] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x03};
        write_eth_hdr(out, 0x0800U);
        memcpy(out, mc_dst, 6U);
        uint8_t *ip = out + 14;
        uint8_t *igmp = ip + 20;
        igmp[0] = 0x16U; igmp[1] = 0U;
        igmp[4] = 239U; igmp[5] = 1U; igmp[6] = 2U; igmp[7] = 3U;
        uint16_t gc = ip_checksum(igmp, 8U);
        igmp[2] = (uint8_t)(gc >> 8); igmp[3] = (uint8_t)(gc & 0xFFU);
        finalize_ipv4(ip, 28U, 2U, 0U);
        ip[16] = 239U; ip[17] = 1U; ip[18] = 2U; ip[19] = 3U;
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
        return 110U;
    }
    /* IPv6 Fragment Header (NH=44, M=1) + UDP */
    write_eth_hdr(out, 0x86DDU);
    uint8_t *ip6 = out + 14;
    ip6[0] = 0x60U; ip6[5] = 24U; ip6[6] = 44U; ip6[7] = 64U;
    ip6[8] = 0xFDU; ip6[9] = 0x77U; ip6[23] = 1U;
    ip6[24] = 0xFDU; ip6[25] = 0x77U; ip6[39] = 2U;
    ip6[40] = 17U; ip6[43] = 1U; ip6[47] = 9U;
    return 78U;
}

int main(int argc, char **argv) {
    uint32_t iters = 20000U;
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0) {
            long v = strtol(argv[++i], NULL, 10);
            if (v > 0) iters = (uint32_t)v;
        }
    }

    uint8_t seeds[11][256];
    size_t seed_lens[11];
    for (int k = 0; k < 11; k++) seed_lens[k] = build_seed(k, seeds[k]);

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
            for (int f = 0; f < nf && sz + 260U < 4200U; f++) {
                int sk = (int)(xorshift32(&rng) % 11U);
                size_t sl = seed_lens[sk];
                size_t ml = 1U + (size_t)(xorshift32(&rng) % (sl + 16U));
                if (ml > 240U) ml = 240U;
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
            int sk = (int)(it % 11U);
            size_t sl = seed_lens[sk];
            size_t flen = (it % 11U == 0U) ? (1U + (size_t)(xorshift32(&rng) % sl)) : sl;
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
