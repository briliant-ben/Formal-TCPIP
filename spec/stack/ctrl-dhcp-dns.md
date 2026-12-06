# Control-Plane Protocols: DHCPv4 Client & Dual-Stack DNS A/AAAA Stub Resolver

## Scope
Covers UDP control-plane state machines in `model/stack/dhcpv4_client.json` (`CTRL.DHCP`) and `model/stack/dns_resolver.json` (`CTRL.DNS`) plus their composition routes into `eth_ipv4_icmp` and `ipv6_icmpv6` in `model/tcpip-stack-system.json`.

## Requirements
- `CTRL.DHCP`: Full RFC 2131 DHCPv4 lifecycle (`INIT`, `SELECTING`, `REQUESTING`, `BOUND`, `RENEWING`, `REBINDING`) over UDP ports 68/67 (`0x63825363` magic cookie, bounded TLV option parsing including Option 51 lease time clamped to `[10, 86400]` s), bounded retries (`0..4`, `1000` ms), T1 unicast Renew / T2 broadcast Rebind / Lease Expiry timers, `DHCPNAK` reset, unicast `DHCPRELEASE` (`dhcp.release`), broadcast `DHCPDECLINE` (`dhcp.decline`), automatic propagation of leased or expired `(ip, netmask, gateway, dns_ip)` to `eth_ipv4_icmp` (`cfg.set_ip`), and `DHCP_BOUND` / `DHCP_EXPIRED` host notifications.
- `CTRL.DNS`: RFC 1035 / RFC 2308 / RFC 3596 dual-stack IPv4 `A` (`qtype=1`, `RDLENGTH=4`) and IPv6 `AAAA` (`qtype=28`, `RDLENGTH=16`) stub resolver (`IDLE`, `QUERYING`, `CACHED`) supporting 4-byte or 16-byte resolver transport, two-stage multi-RR / CNAME-chain scanning (up to 4 RRs, compressed pointer & multi-label owner names), immediate `NXDOMAIN` / `SERVFAIL` (`rcode != 0`) failure, retry backoff (`0..3`), TTL-driven cache expiry (`min(60000, max(1, ttl_s)*1000)` ms), `CACHED` hit reuse (`DNS.RESOLVE_CACHE_HIT`, zero wire packets), and `DNS_RESOLVED` / `DNS_FAILED` host outputs.
