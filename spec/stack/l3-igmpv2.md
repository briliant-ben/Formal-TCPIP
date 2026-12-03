# Layer 3: IGMPv2 Host Group Membership Specification (`igmpv2_host`)

## Scope
Covers RFC 2236 IGMPv2 host membership state transitions (`model/stack/igmpv2_host.json`, optional compile-time module enabled via `TCPIP_STACK_ENABLE_IGMPV2_HOST`).

## Requirements
- `L3.IGMP2`:
  - 3-state per-group host state machine (`NON_MEMBER`, `DELAYING_MEMBER`, `IDLE_MEMBER`, capacity `4` groups).
  - Joining a multicast group (`224.0.0.0/4`) transmits an unsolicited IGMPv2 Membership Report (`type=0x16`) to the group address, notifies `eth_ipv4_icmp` (`mcast_sync`), and arms `report_timer` (`100` ms) to send one redundant report and enter `IDLE_MEMBER`.
  - Leaving a group from `DELAYING_MEMBER` or `IDLE_MEMBER` clears membership in `eth_ipv4_icmp` (`mcast_sync`), transmits a Leave Group (`type=0x17`) message to `224.0.0.2` (All-Routers), and returns to `NON_MEMBER`.
  - Receiving a General Query (`type=0x11` with `group_ip == 0.0.0.0`) or group-specific Query while in `IDLE_MEMBER` schedules a delayed report via `report_timer` (`clamp(max_resp_ds * 100, 100, 10000)` ms); receiving another host's Membership Report (`type=0x16`) for the same group while in `DELAYING_MEMBER` suppresses the pending timer (`IDLE_MEMBER`).
