# Translation Validation Coverage Inventory

- Overall status: `partial`
- System composition TV (`tcpip_stack.c`): **`lean_proved`** (62/62 routes, 20 complex cases, 59 C delivery edges in `SystemCompositionCert.edges`, 10 theorems, 7/7 suite cases)
- Modules (frozen IR denominator): **13/18** proved (**210/664** rules, **844** theorems)
- `fsa_rt_*_cert` call sites: **15/40** proved in actual `.c` (**93** recorded in `manifest.json`)
- Buckets: `{"lean_proved": 13, "external_tool_proved": 0, "bounded": 0, "contract_dependent": 0, "unsupported": 0, "failed": 0, "not_run": 5}`

| Module | Prefix | Subset | States | Vars (S/B) | Timers | Rules | `*_cert` (C/M) | Status |
|---|---|---|---:|---:|---:|---:|---:|---|
| `sys_port` | `fsa_sys_port` | `scalar_efsm` | 3 | 3/0 | 0 | 9 | 6/6 | `lean_proved` |
| `frame_pool` | `fsa_frame_pool` | `scalar_efsm` | 1 | 2/0 | 0 | 3 | 0/0 | `lean_proved` |
| `stack_actor` | `fsa_stack_actor` | `scalar_efsm` | 3 | 2/0 | 0 | 9 | 2/5 | `lean_proved` |
| `eth_ipv4_icmp` | `fsa_eth_ip` | `extended_efsm` | 1 | 59/23 | 0 | 47 | 4/17 | `not_run` |
| `arp_neighbor` | `fsa_arp` | `extended_efsm` | 3 | 2/5 | 2 | 25 | 1/1 | `lean_proved` |
| `ipv4_reass` | `fsa_reass` | `extended_efsm` | 2 | 8/7 | 1 | 11 | 0/0 | `lean_proved` |
| `ipv6_icmpv6` | `fsa_ip6` | `extended_efsm` | 1 | 68/24 | 7 | 84 | 5/25 | `not_run` |
| `mldv2_host` | `fsa_mldv2` | `extended_efsm` | 3 | 2/2 | 1 | 15 | 0/0 | `lean_proved` |
| `dhcpv6_client` | `fsa_dhcp6` | `extended_efsm` | 8 | 10/5 | 2 | 52 | 2/7 | `not_run` |
| `ndp_neighbor` | `fsa_ndp` | `extended_efsm` | 5 | 3/5 | 2 | 39 | 2/2 | `lean_proved` |
| `ipv6_reass` | `fsa_reass6` | `extended_efsm` | 2 | 8/7 | 1 | 12 | 0/0 | `lean_proved` |
| `udp_endpoint` | `fsa_udp` | `extended_efsm` | 3 | 3/2 | 0 | 13 | 0/0 | `lean_proved` |
| `tcp_connection` | `fsa_tcp` | `extended_efsm` | 11 | 69/7 | 5 | 207 | 13/22 | `not_run` |
| `dhcpv4_client` | `fsa_dhcp` | `extended_efsm` | 6 | 6/10 | 4 | 64 | 1/4 | `not_run` |
| `dns_resolver` | `fsa_dns` | `extended_efsm` | 3 | 15/5 | 2 | 18 | 1/1 | `lean_proved` |
| `igmpv2_host` | `fsa_igmp` | `extended_efsm` | 3 | 2/2 | 1 | 14 | 0/0 | `lean_proved` |
| `autoip_client` | `fsa_autoip` | `extended_efsm` | 4 | 6/2 | 1 | 25 | 2/2 | `lean_proved` |
| `sntp_client` | `fsa_sntp` | `extended_efsm` | 3 | 5/2 | 1 | 17 | 1/1 | `lean_proved` |

### Fail-stop Notes
- `ipv4_reass`: `guard_overflow_possible = [0, 1, 2, 3, 4]`, `runtime_byte_cap_rules = [3]` (fail-stop `FSA_ERR_OVERFLOW` / `FSA_ERR_BYTE_CAP` explicitly modeled in Lean refinement theorem).
- `ipv6_reass`: `guard_overflow_possible = [0, 1, 2, 3, 4]`, `runtime_byte_cap_rules = [4]` (fail-stop `FSA_ERR_OVERFLOW` / `FSA_ERR_BYTE_CAP` explicitly modeled in Lean refinement theorem).

- Pinned `Formal-Spec-Agent` commit: `31e5678a3e3e26cf0f89f5fc558ebb0b45658213`
- Runtime CBMC harnesses (`tv-runtime-cbmc` / `make stack-tv-cbmc`, CBMC `5.95.1`): **`18/18` pass** (`--unwinding-assertions --object-bits 10`, zero bugs in `fsa_lib_runtime.h`): **`9` `external_tool_proved`** (unbounded scalar primitives) + **`9` `bounded`** (`fsa_mul`: 11×11 64-bit signed boundary/overflow matrix; `fsa_checksum16v`: 2×18 B covering the 16-byte loop; 7 bounded-buffer helpers), `0` `contract_dependent`.

### Deferred Modules (Known Generator Blockers — Next Phase)
- `dhcpv4_client` (64 rules, 1 `*_cert`): `emitsMatchIR` `rfl` unfolds ~300-byte computed-checksum packet literals (~124s / heartbeat exhaustion); needs checksum local-variable abstraction/rewriting instead of `rfl`.
- `dhcpv6_client` (52 rules, 2 `*_cert`): exact-length `bvar` invariant preservation lost across conditional `assign_bvar` in multi-chunk lockstep proofs (`bvars 2`/`4`).
- `ipv6_icmpv6` (84 rules, 5 `*_cert`): generated `TVShared.lean` (~7.5 MB) exceeds the 300s per-file Lean compile timeout; needs splitting/shrinking `TVShared.lean`.
- `eth_ipv4_icmp` (47 rules, 4 `*_cert`) & `tcp_connection` (207 rules, 13 `*_cert`): deferred to the same next-phase generator abstraction/scalability pass (`seq32` wraparound TV semantics are unit-tested in FSA `tests/test_tv_m3_seq32.py`).
