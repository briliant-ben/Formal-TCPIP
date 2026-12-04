# Specification

## v1 Minimal Prototype Sources
[sources/](sources/) contains the exact RFC/Linux-link source versions used by
the v1 minimal single-endpoint profile, and [references.json](references.json)
maps each v1 model requirement to its source hash, clause, and immutable
original document.

## 14-Module Generated Dual-Stack & Software-Architecture Specifications
- **Software Architecture (`spec/arch/`)**:
  - [sys-port.md](arch/sys-port.md): OS synchronization & task lifecycle accounting (`sys_port`).
  - [frame-pool.md](arch/frame-pool.md): Fixed-capacity `128`-slot frame pool conservation (`frame_pool`).
  - [stack-actor.md](arch/stack-actor.md): Single-writer stack actor mailbox & dispatch discipline (`stack_actor`).
- **Network Stack (`spec/stack/`)**:
  - [l2-arp-netif.md](stack/l2-arp-netif.md): Ethernet II framing (`0x0806` ARP, `0x0800` IPv4, `0x86DD` IPv6), multicast MAC filtering, & 16-entry ARP neighbor cache with pending queue (`arp_neighbor`, `eth_ipv4_icmp`).
  - [l3-ipv4-icmp.md](stack/l3-ipv4-icmp.md): RFC 791 IPv4 4-entry static LPM routing/checksum, 2-/3-fragment MTU split & out-of-order reassembly (`ipv4_reass`), and RFC 792 ICMP Echo / Destination Unreachable.
  - [l3-ipv6-ndp.md](stack/l3-ipv6-ndp.md): RFC 8200 IPv6 framing, static `/64`+`/128` LPM routing, `NH=44` 2-/3-fragment TX split & OOO reassembly (`ipv6_reass`), RFC 4443/8201 ICMPv6 Echo/Unreach/PTB, RFC 4861 8-slot NDP NUD (`ndp_neighbor`), and RFC 4862 EUI-64 SLAAC/DAD/RS/RA (`ipv6_icmpv6`).
  - [l3-igmpv2.md](stack/l3-igmpv2.md): RFC 2236 IGMPv2 host membership (`igmpv2_host`: Join, General Query, Report Suppression, Leave Group).
  - [l4-udp-tcp.md](stack/l4-udp-tcp.md): Dual-stack (4B/16B) RFC 768 UDP (`udp_endpoint`) and RFC 9293/6298/5681/6582/7323/2018 11-state TCP (`tcp_connection`) with IPv4/IPv6 MSS scaling, NewReno, Window Scale, Timestamps/RTT, SACK, and 2-slot OOO coalescing.
  - [ctrl-dhcp-dns.md](stack/ctrl-dhcp-dns.md): RFC 2131 DHCPv4 DORA client (`dhcpv4_client`) and dual-stack RFC 1035/3596 DNS `A`/`AAAA` stub resolver (`dns_resolver`).

Next: [model](../model/README.md).
