# Formal-TCPIP Models

## 18-Module Formal-TCPIP Dual-Stack System (`tcpip-stack-system.json`)
[tcpip-stack-system.json](tcpip-stack-system.json) (`schema: fsa-system-v1`) composes
18 self-contained Protocol IR `0.6` state machines generated deterministically by
`code/tools/author_models.py`:

- **Software Architecture (`arch/`)**:
  [sys_port.json](arch/sys_port.json),
  [frame_pool.json](arch/frame_pool.json),
  [stack_actor.json](arch/stack_actor.json)
- **Protocol Stack (`stack/`)**:
  [arp_neighbor.json](stack/arp_neighbor.json),
  [ipv4_reass.json](stack/ipv4_reass.json),
  [eth_ipv4_icmp.json](stack/eth_ipv4_icmp.json),
  [ipv6_icmpv6.json](stack/ipv6_icmpv6.json),
  [ndp_neighbor.json](stack/ndp_neighbor.json),
  [ipv6_reass.json](stack/ipv6_reass.json),
  [mldv2_host.json](stack/mldv2_host.json),
  [udp_endpoint.json](stack/udp_endpoint.json),
  [tcp_connection.json](stack/tcp_connection.json),
  [dhcpv4_client.json](stack/dhcpv4_client.json),
  [dns_resolver.json](stack/dns_resolver.json),
  [igmpv2_host.json](stack/igmpv2_host.json),
  [dhcpv6_client.json](stack/dhcpv6_client.json),
  [autoip_client.json](stack/autoip_client.json),
  [sntp_client.json](stack/sntp_client.json)

All byte parsing, packet serialization, RFC 1071/4443 checksums, TCP/NDP/DHCPv4/DHCPv6 option
scanning, sliding-window & congestion arithmetic, LPM/host route selection, SLAAC/DAD, and
timer transitions are expressed purely in declarative IR.

Next: [formal results](../formal/README.md).
