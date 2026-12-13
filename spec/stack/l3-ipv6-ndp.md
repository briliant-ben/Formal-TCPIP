# Layer 3: Dual-Stack IPv6, ICMPv6, NDP, SLAAC/DAD, and Fragmentation Specification

## Scope
Covers optional IPv6 protocol modules compiled in Standard dual-stack builds (`TCPIP_STACK_ENABLE_IPV6_ICMPV6`, `TCPIP_STACK_ENABLE_NDP_NEIGHBOR`, `TCPIP_STACK_ENABLE_IPV6_REASS`, `TCPIP_STACK_ENABLE_MLDV2_HOST`, `TCPIP_STACK_ENABLE_DHCPV6_CLIENT`) and excluded cleanly under `TCPIP_PROFILE_TINY`:
- `model/stack/ipv6_icmpv6.json` (`L3.IP6`, `L3.ICMP6`, `L3.SLAAC`)
- `model/stack/ndp_neighbor.json` (`L2.NDP`)
- `model/stack/ipv6_reass.json` (`L3.REASS6`)
- `model/stack/mldv2_host.json` (`L3.MLD2`)
- `model/stack/dhcpv6_client.json` (`CTRL.DHCP6`)

## Requirements
- `L3.IP6`:
  - RFC 8200 40-byte IPv6 header (`version == 6`, `payload_length`, `next_header`, configurable `hop_limit` via `cfg.set_hlim`), destination address filtering for EUI-64 link-local (`fe80::`), GUA, All-Nodes multicast (`ff02::1`), Solicited-Node multicast (`ff02::1:ffXX:XXXX`), and joinable multicast group slots (`ff02::fb` mDNS, etc.).
  - Ethernet multicast MAC mapping `33:33:<ip[12..15]>` for multicast TX (fast-path single-frame multicast TX bypassing NDP lookup) and link-layer resolution via `ndp_neighbor` for unicast TX.
  - Static `/64` and `/128` LPM route table (`cfg.add_route6`, 2 entries), link-local & GUA `/64` on-link detection, and default gateway selection.
  - 4-layer Extension Header traversal for Hop-by-Hop (`NH=0`), Routing (`NH=43` including RFC 5095 RH0/unrecognized Segments Left > 0 -> Parameter Problem Code 0), Fragment (`NH=44`), and Destination Options (`NH=60` with RFC 8200 §4.2 top-2-bit unrecognized option handling -> skip / silent drop / Parameter Problem Code 2).
  - TX fragmentation into 2 or 3 RFC 8200 §4.5 Fragment Header (`NH=44`) datagrams when `40 + payload_len > effective_pmtu6`.
- `L3.REASS6`:
  - RFC 8200 §4.5 Fragment Header (`NH=44`) 2-slot multi-fragment (>3 fragments, up to 8+ fragments / `6528` B contiguous `buf` with 3 OOO holding slots `s0..s2`) out-of-order reassembly (`src_ip`, `dst_ip`, `frag_id`, `next_hdr`) with RFC 5722 immediate overlap drop and `5000` ms expiry emitting ICMPv6 Time Exceeded Code 1 (`Type 3 Code 1`).
- `L3.ICMP6`:
  - RFC 4443 pseudo-header checksum (`next_header=58`) verification & generation.
  - Echo Request / Reply (`Type 128 -> 129`), Destination Unreachable Port Unreachable (`Type 1 Code 4`), Parameter Problem (`Type 4 Code 0/2`), Time Exceeded Reassembly Timeout (`Type 3 Code 1`), MLD Query (`Type 130`), and RFC 8201 Packet Too Big (`Type 2 Code 0`) with 4-slot per-destination PMTU6 cache & aging (`[1280, mtu6]`).
- `L2.NDP` & `L3.SLAAC`:
  - RFC 4861 Neighbor Discovery (`Hop Limit == 255`): Neighbor Solicitation (`Type 135`, SLLAO), Neighbor Advertisement (`Type 136`, S|O flags, TLLAO), Router Solicitation (`Type 133` -> `ff02::2`), Router Advertisement (`Type 134`, bounded NDP option scan for SLLAO + PIO `/64` Autonomous flag + RFC 8106 RDNSS Option 25 + M/O flags), and Redirect (`Type 137`, `/128` host route update + optional TLLAO learn).
  - 8-slot NUD state machine (`FREE`, `INCOMPLETE`, `REACHABLE`, `STALE`, `PROBE`) with `1500 B` pending TX packet queue, `250` ms retransmit timer (`retries <= 3`), and `30000` ms reachability aging.
  - RFC 4862 SLAAC EUI-64 interface ID derivation, tentative DAD NS probe from `::` (`200` ms), conflict transition (`dad_state = 3`), dual GUA prefix support (`gua_ip`, `gua2_ip`) with Preferred/Valid lifetime timers (`PREFERRED` -> `DEPRECATED` -> cleared), preferring Preferred over Deprecated on source selection, and `IPV6_SLAAC_BOUND` host notification.
- `L3.MLD2` & `CTRL.DHCP6`:
  - RFC 3810 MLDv2 Host membership (`NON_MEMBER`, `DELAYING_MEMBER`, `IDLE_MEMBER`, 2 joinable multicast group slots): unsolicited Report Type 143 (`TO_EX`/`TO_IN`) with Hop-by-Hop Router Alert (`NH=0`, `hlim=1`), retransmit timer, and Type 130 Query response delay scheduling.
  - RFC 8415 DHCPv6 Client (`ff02::1:2`, UDPv6 `546 <-> 547`): Stateless (`O=1`: `INFORMATION-REQUEST`/`REPLY` -> DNSv6) and Stateful (`M=1`: `SOLICIT`/`ADVERTISE`/`REQUEST`/`REPLY` -> `IA_NA`/`IAADDR` GUA + T1 `RENEW` / T2 `REBIND` / lease expiry / `RELEASE` + `DHCP6_BOUND` notification).
