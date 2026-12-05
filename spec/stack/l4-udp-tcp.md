# Layer 4: Multi-Endpoint Dual-Stack UDP & 11-State Production TCP Specification

## Scope
Covers multi-slot dual-stack IPv4/IPv6 UDP endpoints (`model/stack/udp_endpoint.json`, default 16 slots) and full 11-state RFC 9293/6298/5681/6582/7323/2018/5961/1122/896 TCP connections (`model/stack/tcp_connection.json`, default 12 slots) composed into `code/generated/stack/` from `model/tcpip-stack-system.json`.

## Requirements
- `L4.UDP`: `UNBOUND`, `BOUND`, `CONNECTED` endpoint lifecycle across 4-byte IPv4 and 16-byte IPv6 addresses (`wildcard_empty_or_zero` on `local_ip`, plus `v6only` dual-stack `::` fallback via `wildcard_zero_any_len` and `app.setopt`), RFC 768 8-byte header + RFC 1071 / RFC 8200 §8.1 pseudo-header checksum (non-zero checksum enforced for IPv6 RX per RFC 8200), length-dispatched `tx_ip` routing (`4 -> eth_ipv4_icmp`, `16 -> ipv6_icmpv6`), and ICMPv4/ICMPv6 Port Unreachable on miss.
- `L4.TCP`: Full 11-state RFC 9293 connection lifecycle (`CLOSED`, `LISTEN`, `SYN_SENT`, `SYN_RCVD`, `ESTABLISHED`, `FIN_WAIT_1`, `FIN_WAIT_2`, `CLOSE_WAIT`, `CLOSING`, `LAST_ACK`, `TIME_WAIT`) over shared 4-byte IPv4 and 16-byte IPv6 addresses:
  - Active open, Simultaneous Open (`SYN_SENT` + pure `SYN` -> `SYN_RCVD`), and passive `LISTEN` fork with per-listener `SYN_RCVD` backlog enforcement (`listen_backlog`, `backlog_var`) emitting `accepted` strictly upon 3rd-ACK transition to `ESTABLISHED`.
  - Dual-stack `AF_INET6` `v6only` (`0` = dual-stack `::` accepts IPv4 & IPv6 + `::ffff:0:0/96` IPv4-mapped facade in `tcpip_sock`; `1` = IPv6-only) and `app.setopt` (`SO_KEEPALIVE`, `TCP_NODELAY`, `TCP_BACKLOG`, `IPV6_V6ONLY`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`).
  - Nagle coalescing + `TCP_NODELAY` + 40 ms Delayed ACK (`ack_pending`, immediate ACK on PSH, 2nd unacked segment, OOO hole fill, or FIN).
  - TCP Keepalive (`keepalive_timer`, `ka_enabled`, `ka_idle_ms`, `ka_intvl_ms`, `ka_probes`, `SEQ = snd_una - 1` probes, dead-peer reset on exhaustion).
  - MSS negotiation (`256..1460` IPv4, `1440`/`1428` IPv6), 8192 B send/receive buffers (Tiny caps in `tcpip_config.h`), NewReno congestion control (RFC 5681/6582 slow start, `ca_bytes`, Fast Recovery), RFC 7323 Window Scale and Timestamps (Jacobson/Karels SRTT/RTTVAR), RFC 2018 3-block SACK TX/RX & selective multi-hole recovery + 4-slot sorted out-of-order coalescing (`ooo_buf`..`ooo4_buf`), zero-window probing (`tmr.rtx` ZWP), and RFC 5961 strict blind RST & blind SYN Challenge ACK protection.
