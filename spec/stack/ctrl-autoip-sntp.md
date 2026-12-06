# Control Plane: IPv4 Link-Local AutoIP (RFC 3927) & SNTPv4 Client (RFC 4330) Specification

## Scope
Covers declarative EFSM specifications for `model/stack/autoip_client.json` (RFC 3927 IPv4 Link-Local address configuration) and `model/stack/sntp_client.json` (RFC 4330 SNTPv4 UDP port 123 time synchronization), composed into `model/tcpip-stack-system.json` (excluded in `TCPIP_PROFILE_TINY`).

## Requirements
- `CTRL.AUTOIP`: Implements RFC 3927 IPv4 Link-Local selection (`169.254.1.0`–`169.254.254.255`, `/16` mask `255.255.0.0`, zero gateway/DNS) over states `OFF -> PROBING -> ANNOUNCING -> BOUND`.
  - Emits 3 ARP Probes (`spa = 0.0.0.0`, `tpa = cand_ip`) spaced at `200` ms (`200` ms interval up to 3 probes, then 2 GARP Announcements before transitioning to `BOUND` and emitting `autoip_bound`).
  - Detects probe/announcement/defend ARP conflicts when an incoming ARP has `(spa == cand_ip)` or `(tpa == cand_ip && sha != local_mac)`; advances deterministically to the next candidate (`169.254.next_hi.next_lo`), increments bounded `conflicts` (`<= 10`), rate-limits retries after 10 conflicts (`1000` ms vs `200` ms), and restarts probing.
  - Stops cleanly and emits `autoip_stopped` on `autoip.stop` or automatic preemption upon `dhcpv4_client.lease_assigned`.
  - Respects optional IEEE 802.1Q VLAN tagging via `vlan_tci` carried from `autoip.start`.
- `CTRL.SNTP`: Implements RFC 4330 SNTPv4 client over dual-stack UDP (port `123`).
  - Sends a 48-byte NTPv4 client request (`LI=0, VN=4, Mode=3` -> first byte `0x23`, Originate/Transmit placeholder timestamp `orig_sec` at bytes `40..43`) over `tx_ip` (`4`-byte IPv4 or `16`-byte IPv6), arming a `1000` ms retry timer (up to 3 retries).
  - Validates incoming responses (`len >= 48`, `LI != 3` / `< 192`, `Mode == 4`, `1 <= Stratum <= 15` rejecting Kiss-o'-Death `0`, Transmit Timestamp >= `2208988800`, and matching echoed Originate Timestamp at bytes `24..27` when `orig_sec != 0`).
  - Converts NTP seconds to Unix epoch (`tx_sec - 2208988800`), transitions to `SYNCED`, and emits `sntp_synced(unix_sec, ntp_frac, stratum)`; emits `sntp_failed` upon retry exhaustion.
