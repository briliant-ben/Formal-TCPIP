# Layer 3: Dual-Stack IPv6, ICMPv6, NDP, SLAAC/DAD, and Fragmentation Specification

## Scope
Covers optional IPv6 protocol modules compiled in Standard dual-stack builds (`TCPIP_STACK_ENABLE_IPV6_ICMPV6`, `TCPIP_STACK_ENABLE_NDP_NEIGHBOR`, `TCPIP_STACK_ENABLE_IPV6_REASS`) and excluded cleanly under `TCPIP_PROFILE_TINY`:
- `model/stack/ipv6_icmpv6.json` (`L3.IP6`, `L3.ICMP6`, `L3.SLAAC`)
- `model/stack/ndp_neighbor.json` (`L2.NDP`)
- `model/stack/ipv6_reass.json` (`L3.REASS6`)

## Requirements
- `L3.IP6`:
  - RFC 8200 40-byte IPv6 header (`version == 6`, `payload_length`, `next_header`, `hop_limit`), destination address filtering for EUI-64 link-local (`fe80::`), GUA, All-Nodes multicast (`ff02::1`), Solicited-Node multicast (`ff02::1:ffXX:XXXX`), and 2 joinable multicast group slots.
  - Ethernet multicast MAC mapping `33:33:<ip[12..15]>` for multicast TX and link-layer resolution via `ndp_neighbor` for unicast TX.
  - Static `/64` and `/128` LPM route table (`cfg.add_route6`, 2 entries), link-local & GUA `/64` on-link detection, and default gateway selection.
  - TX fragmentation into 2 or 3 RFC 8200 §4.5 Fragment Header (`NH=44`) datagrams when `40 + payload_len > mtu6`.
- `L3.REASS6`:
  - RFC 8200 §4.5 Fragment Header (`NH=44`) 2-slot out-of-order 2-/3-fragment reassembly (`src_ip`, `dst_ip`, `frag_id`, `next_hdr`) with `5000` ms expiry timer.
- `L3.ICMP6`:
  - RFC 4443 pseudo-header checksum (`next_header=58`) verification & generation.
  - Echo Request / Reply (`Type 128 -> 129`), Destination Unreachable Port Unreachable (`Type 1 Code 4`), and RFC 8201 Packet Too Big (`Type 2 Code 0`) clamping `mtu6` into `[1280, mtu6]`.
- `L2.NDP` & `L3.SLAAC`:
  - RFC 4861 Neighbor Discovery (`Hop Limit == 255`): Neighbor Solicitation (`Type 135`, SLLAO), Neighbor Advertisement (`Type 136`, S|O flags, TLLAO), Router Solicitation (`Type 133` -> `ff02::2`), Router Advertisement (`Type 134`, bounded NDP option scan for SLLAO + PIO `/64` Autonomous flag).
  - 8-slot NUD state machine (`FREE`, `INCOMPLETE`, `REACHABLE`, `STALE`, `PROBE`) with `1500 B` pending TX packet queue, `250` ms retransmit timer (`retries <= 3`), and `30000` ms reachability aging.
  - RFC 4862 SLAAC EUI-64 interface ID derivation, tentative DAD NS probe from `::` (`200` ms), conflict transition (`dad_state = 3`), and `IPV6_SLAAC_BOUND` host notification.
