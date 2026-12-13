#ifndef TCPIP_MDNS_H
#define TCPIP_MDNS_H

#include "host_runtime.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TCPIP_MDNS_PORT         5353U
#define TCPIP_MDNS_MAX_SERVICES 8U
#define TCPIP_MDNS_MAX_CACHE    16U
#define TCPIP_MDNS_FLAG_QU      0x8000U
#define TCPIP_MDNS_CACHE_FLUSH  0x8000U

#define TCPIP_MDNS_RR_A         1U
#define TCPIP_MDNS_RR_PTR       12U
#define TCPIP_MDNS_RR_TXT       16U
#define TCPIP_MDNS_RR_AAAA      28U
#define TCPIP_MDNS_RR_SRV       33U

typedef struct tcpip_mdns_service {
    int active;
    char instance[64];
    char service_type[64];
    uint16_t port;
    uint8_t txt[256];
    uint16_t txt_len;
    uint32_t ttl_s;
} tcpip_mdns_service_t;

typedef struct tcpip_mdns_record {
    int valid;
    char name[256];
    char target[128];
    char service_type[64];
    uint8_t ip4[4];
    uint8_t has_ip4;
    uint8_t ip6[16];
    uint8_t has_ip6;
    uint16_t port;
    uint8_t txt[256];
    uint16_t txt_len;
    int64_t expires_ms;
} tcpip_mdns_record_t;

typedef struct tcpip_mdns_ctx {
    fsa_host_stack_t *st;
    int udp_slot;
    int mcast4_slot;
    int mcast6_slot;
    char hostname[64];
    tcpip_mdns_service_t services[TCPIP_MDNS_MAX_SERVICES];
    tcpip_mdns_record_t cache[TCPIP_MDNS_MAX_CACHE];
    int initialized;
} tcpip_mdns_ctx_t;

int tcpip_mdns_init(tcpip_mdns_ctx_t *ctx, fsa_host_stack_t *st, const char *hostname_local, int64_t now_ms);
void tcpip_mdns_deinit(tcpip_mdns_ctx_t *ctx, int64_t now_ms);

int tcpip_mdns_register_service(tcpip_mdns_ctx_t *ctx, const char *instance, const char *service_type,
                                uint16_t port, const uint8_t *txt, uint16_t txt_len, uint32_t ttl_s);
int tcpip_mdns_announce(tcpip_mdns_ctx_t *ctx, int64_t now_ms);
int tcpip_mdns_goodbye(tcpip_mdns_ctx_t *ctx, int64_t now_ms);

int tcpip_mdns_query_host(tcpip_mdns_ctx_t *ctx, const char *hostname_local, uint16_t qtype,
                          int unicast_response_qu, int64_t now_ms);
int tcpip_mdns_browse(tcpip_mdns_ctx_t *ctx, const char *service_type_local,
                      int unicast_response_qu, int64_t now_ms);

int tcpip_mdns_poll(tcpip_mdns_ctx_t *ctx, int64_t now_ms);
int tcpip_mdns_lookup_host(tcpip_mdns_ctx_t *ctx, const char *hostname_local,
                           uint8_t ip4_out[4], int *has_ip4,
                           uint8_t ip6_out[16], int *has_ip6, int64_t now_ms);
int tcpip_mdns_get_discovered(tcpip_mdns_ctx_t *ctx, tcpip_mdns_record_t *out,
                              size_t max_records, int64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* TCPIP_MDNS_H */
