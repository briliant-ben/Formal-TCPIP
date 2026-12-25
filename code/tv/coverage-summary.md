# Translation Validation Coverage Inventory

- Overall status: `partial`
- System composition TV (`tcpip_stack.c`): **`lean_proved`** (62/62 routes, 20 complex cases, 59 C delivery edges in `SystemCompositionCert.edges`, 10 theorems, 7/7 suite cases)
- Modules (frozen IR denominator): **18** (664 rules)
- `fsa_rt_*_cert` call sites: **9/40** proved in actual `.c` (**93** recorded in `manifest.json`)
- Buckets: `{"lean_proved": 5, "external_tool_proved": 0, "bounded": 0, "contract_dependent": 0, "unsupported": 0, "failed": 0, "not_run": 13}`

| Module | Prefix | Subset | States | Vars (S/B) | Timers | Rules | `*_cert` (C/M) | Status |
|---|---|---|---:|---:|---:|---:|---:|---|
| `sys_port` | `fsa_sys_port` | `scalar_efsm` | 3 | 3/0 | 0 | 9 | 6/6 | `lean_proved` |
| `frame_pool` | `fsa_frame_pool` | `scalar_efsm` | 1 | 2/0 | 0 | 3 | 0/0 | `lean_proved` |
| `stack_actor` | `fsa_stack_actor` | `scalar_efsm` | 3 | 2/0 | 0 | 9 | 2/5 | `lean_proved` |
| `eth_ipv4_icmp` | `fsa_eth_ip` | `extended_efsm` | 1 | 59/23 | 0 | 47 | 4/17 | `not_run` |
| `arp_neighbor` | `fsa_arp` | `extended_efsm` | 3 | 2/5 | 2 | 25 | 1/1 | `lean_proved` |
| `ipv4_reass` | `fsa_reass` | `extended_efsm` | 2 | 8/7 | 1 | 11 | 0/0 | `not_run` |
| `ipv6_icmpv6` | `fsa_ip6` | `extended_efsm` | 1 | 68/24 | 7 | 84 | 5/25 | `not_run` |
| `mldv2_host` | `fsa_mldv2` | `extended_efsm` | 3 | 2/2 | 1 | 15 | 0/0 | `not_run` |
| `dhcpv6_client` | `fsa_dhcp6` | `extended_efsm` | 8 | 10/5 | 2 | 52 | 2/7 | `not_run` |
| `ndp_neighbor` | `fsa_ndp` | `extended_efsm` | 5 | 3/5 | 2 | 39 | 2/2 | `not_run` |
| `ipv6_reass` | `fsa_reass6` | `extended_efsm` | 2 | 8/7 | 1 | 12 | 0/0 | `not_run` |
| `udp_endpoint` | `fsa_udp` | `extended_efsm` | 3 | 3/2 | 0 | 13 | 0/0 | `lean_proved` |
| `tcp_connection` | `fsa_tcp` | `extended_efsm` | 11 | 69/7 | 5 | 207 | 13/22 | `not_run` |
| `dhcpv4_client` | `fsa_dhcp` | `extended_efsm` | 6 | 6/10 | 4 | 64 | 1/4 | `not_run` |
| `dns_resolver` | `fsa_dns` | `extended_efsm` | 3 | 15/5 | 2 | 18 | 1/1 | `not_run` |
| `igmpv2_host` | `fsa_igmp` | `extended_efsm` | 3 | 2/2 | 1 | 14 | 0/0 | `not_run` |
| `autoip_client` | `fsa_autoip` | `extended_efsm` | 4 | 6/2 | 1 | 25 | 2/2 | `not_run` |
| `sntp_client` | `fsa_sntp` | `extended_efsm` | 3 | 5/2 | 1 | 17 | 1/1 | `not_run` |
