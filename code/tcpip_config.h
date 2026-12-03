/* Compile-time profile & module configuration overrides for TCPIP-Model.
 * Define -DTCPIP_PROFILE_TINY for < 64 KiB MCU targets, or override individual knobs
 * before including any generated header or host_runtime.h.
 */
#ifndef TCPIP_CONFIG_H
#define TCPIP_CONFIG_H

#ifdef TCPIP_PROFILE_TINY

#ifndef TCPIP_STACK_CAP_TCP_CONNECTION
#define TCPIP_STACK_CAP_TCP_CONNECTION 2
#endif
#ifndef FSA_TCP_BVAR_SND_BUF_CAP
#define FSA_TCP_BVAR_SND_BUF_CAP 2048U
#endif
#ifndef FSA_TCP_BVAR_OOO_BUF_CAP
#define FSA_TCP_BVAR_OOO_BUF_CAP 1460U
#endif
#ifndef FSA_TCP_BVAR_OOO2_BUF_CAP
#define FSA_TCP_BVAR_OOO2_BUF_CAP 64U
#endif
#ifndef TCPIP_STACK_CAP_UDP_ENDPOINT
#define TCPIP_STACK_CAP_UDP_ENDPOINT 4
#endif
#ifndef TCPIP_STACK_CAP_ARP_NEIGHBOR
#define TCPIP_STACK_CAP_ARP_NEIGHBOR 4
#endif
#ifndef TCPIP_STACK_ENABLE_IPV4_REASS
#define TCPIP_STACK_ENABLE_IPV4_REASS 0
#endif
#ifndef TCPIP_STACK_ENABLE_DHCPV4_CLIENT
#define TCPIP_STACK_ENABLE_DHCPV4_CLIENT 0
#endif
#ifndef TCPIP_STACK_ENABLE_DNS_RESOLVER
#define TCPIP_STACK_ENABLE_DNS_RESOLVER 0
#endif
#ifndef TCPIP_STACK_ENABLE_IGMPV2_HOST
#define TCPIP_STACK_ENABLE_IGMPV2_HOST 0
#endif
#ifndef TCPIP_STACK_BUS_QUEUE_CAP
#define TCPIP_STACK_BUS_QUEUE_CAP 8
#endif
#ifndef TCPIP_STACK_BUS_POOL_BYTES
#define TCPIP_STACK_BUS_POOL_BYTES 6144U
#endif
#ifndef TCPIP_STACK_SHARED_ARENA_CAP
#define TCPIP_STACK_SHARED_ARENA_CAP 16384U
#endif

/* Host runtime adapter Tiny limits (for NO_SYS=1 / small RTOS targets). */
#ifndef FSA_HOST_TCP_RX_BUF_CAP
#define FSA_HOST_TCP_RX_BUF_CAP 2048U
#endif
#ifndef FSA_HOST_TX_STAGING_CAP
#define FSA_HOST_TX_STAGING_CAP 8U
#endif
#ifndef FSA_HOST_RX_MBOX_CAP
#define FSA_HOST_RX_MBOX_CAP 8U
#endif
#ifndef FSA_HOST_UDP_QUEUE_CAP
#define FSA_HOST_UDP_QUEUE_CAP 4U
#endif
#ifndef FSA_HOST_ACCEPT_CAP
#define FSA_HOST_ACCEPT_CAP 2U
#endif

#endif /* TCPIP_PROFILE_TINY */

#endif /* TCPIP_CONFIG_H */
