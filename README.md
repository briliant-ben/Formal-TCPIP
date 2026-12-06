# TCPIP-Model

A compact, bare-metal-friendly C99 Dual-Stack TCP/IP (IPv4 + IPv6) network stack generated directly from formal protocol models and verified end-to-end with Lean 4.35.0, powered by [Formal-Spec-Agent](https://github.com/briliant-ben/Formal-Spec-Agent).

Instead of hand-writing brittle C state machines for ARP/NDP queues, IPv4/IPv6 reassembly, TCP congestion control, SLAAC/DAD, IGMPv2/MLDv2 multicast, or DHCPv4/DHCPv6/DNS timers, every protocol module and software-architecture controller (`sys_port`, `frame_pool`, `stack_actor`) is modeled declaratively in Protocol IR 0.6 under [model/](model/) and compiled into readable C99 under [code/generated/stack/](code/generated/stack/). The thin OS/wire/TAP adapter ([code/host_runtime.h](code/host_runtime.h), [code/host_runtime.c](code/host_runtime.c)) and lightweight BSD/POSIX-style socket wrapper ([code/tcpip_sock.h](code/tcpip_sock.h), [code/tcpip_sock.c](code/tcpip_sock.c)) contain zero protocol logic.

Alongside the 16-module Dual-Stack system, the original **v1 minimal single-endpoint prototype** (`v1-minimal-prototype`, [code/generated/protocol.c](code/generated/protocol.c), [demo/live_demo.py](demo/live_demo.py)) remains preserved and tested in CI. TLS, HTTP, Wi-Fi, and BLE are outside the current scope.

## How the Project Is Organized

- [spec/](spec/) — RFC source bindings plus protocol and software-architecture specifications (`spec/arch/`, `spec/stack/`).
- [model/](model/) — Declarative IR 0.6 models for the 16 stack/architecture modules, the system wiring spec ([tcpip-stack-system.json](model/tcpip-stack-system.json)), and the v1 endpoint model.
- [formal/](formal/) — Lean 4.35.0 kernel proof harnesses (`formal/stack/`, `formal/lean/`), universal multi-step trace-safety theorems ([SafetyTheorems.lean](formal/stack/SafetyTheorems.lean), [ModuleSafetyAudit.lean](formal/stack/ModuleSafetyAudit.lean)), and cross-module FIFO bus termination proofs ([verify_system_composition.py](formal/stack/verify_system_composition.py), [SystemCompositionCert.lean](formal/stack/SystemCompositionCert.lean)).
- [code/](code/) — Compile-time configuration profiles ([tcpip_config.h](code/tcpip_config.h)), generated C99 snapshots ([code/generated/stack/](code/generated/stack/)), `host_runtime.{h,c}`, `tcpip_sock.{h,c}`, and build/regeneration scripts.
- [tests/](tests/) — Python regression gates ([test_case_study.py](tests/test_case_study.py), [test_generated_stack.py](tests/test_generated_stack.py)), C99 functional suites ([stack_suite.c](tests/stack_suite.c)), Clang `libFuzzer` + strict wire fuzzer ([stack_fuzz.c](tests/stack_fuzz.c), [run_libfuzzer.py](tests/run_libfuzzer.py)), and the `llvm-cov` coverage gate ([run_coverage.py](tests/run_coverage.py)).
- [demo/](demo/) — Out-of-tree demos, MCU selftest, and benchmarks: UDP loopback trace capture ([stack_demo.py](demo/stack_demo.py)), ARM Cortex-M3 bare-metal QEMU check ([cortex_m_check.py](demo/cortex_m_check.py)), isolated Linux `ip netns` + `/dev/net/tun` Dual-Stack kernel interop ([stack_tap_demo.c](demo/stack_tap_demo.c), [tap_interop.py](demo/tap_interop.py)), throughput benchmark ([stack_bench.c](demo/stack_bench.c)), and v1 trace archive.

## Protocol Coverage & Profiles

The Dual-Stack IPv4 + IPv6 system includes:
- **L2 / L3 IPv4**: Ethernet II, 16-entry ARP neighbor cache (with RFC 5227 probe conflict defense and cache-poison rejection for `0.0.0.0` probes) and gratuitous ARP (`cfg.send_garp`), RFC 791 IPv4 + 4-entry longest-prefix match static routes (`fsa_host_add_route`) + ICMPv4 Type 5 Host Redirect (`/32` host route), 2-/3-fragment MTU split & RFC 1858 overlap-safe out-of-order reassembly (`ipv4_reass`) with Type 11 Code 1 timeout, RFC 1191 Path MTU clamping via Type 3 Code 4 Fragmentation Needed (`[576, 1500]`), RFC 792 ICMP Echo & Destination Unreachable, and RFC 2236 IGMPv2 host membership (`igmpv2_host`).
- **L2 / L3 IPv6**: RFC 8200 IPv6 framing with Hop-by-Hop (`0`), Routing (`43`, `SegLeft=0` accept / `>0` Type 0 Param Problem), Destination Options (`60`), and Fragment (`44`) extension header walking (parameter-problem & unrecognized-option reporting), RFC 5722 overlap-drop reassembly (`ipv6_reass`), destination filtering (EUI-64 link-local `fe80::`, dual GUA prefixes with preferred/valid lifetimes, `ff02::1`, solicited-node multicast, and joinable multicast group slots), RFC 3810 MLDv2 listener (`mldv2_host`: `TO_EX(4)`/`IS_EX(2)`/`TO_IN(1)` reports with Hop-by-Hop Router Alert), 2-entry static LPM routes (`fsa_host_add_route6`), per-destination PMTU cache (`[1280, mtu6]`) with RFC 8201 Packet Too Big, 8-entry RFC 4861 NDP neighbor cache (`ndp_neighbor` with `FREE`/`INCOMPLETE`/`REACHABLE`/`STALE`/`PROBE` NUD and Redirect), and RFC 4862/8106 SLAAC + DAD + RDNSS Option 25.
- **L4**: Dual-stack (IPv4 & IPv6) RFC 768 UDP (`udp_endpoint`, RFC 8200 non-zero UDPv6 checksum, `IPV6_V6ONLY`) and RFC 9293/6298/5681/6582/7323/2018/5961/1122 11-state TCP (`tcp_connection`) with simultaneous open, configurable listen backlog, Nagle + Delayed ACK (`TCP_NODELAY`), Keepalive (`SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`), NewReno recovery, Window Scale, Timestamps/RTT estimation, 3-block SACK reporting, 4-slot out-of-order coalescing, and RFC 5961 challenge ACKs.
- **Control**: RFC 2131 DHCPv4 DORA client (`dhcpv4_client` with `BOUND`/`RENEWING`/`REBINDING` T1/T2/LeaseExpiry timers, `DHCPNAK` recovery, `DHCPRELEASE`, `DHCPDECLINE`), RFC 8415 DHCPv6 client (`dhcpv6_client` Stateless Information-Request + Stateful SARR/Renew/Rebind/Release), and dual-stack RFC 1035/3596 DNS `A`/`AAAA` stub resolver (`dns_resolver` with 4-RR CNAME skip, immediate `RCODE != 0` failure, TTL cache expiry, and `CACHED` hit reuse).

Two compile-time profiles are configured via [code/tcpip_config.h](code/tcpip_config.h) (all capacities and optional module toggles remain overridable with `#ifndef`):

- **Standard Dual-Stack profile (default)**: All 16 modules enabled (`12` TCP, `16` UDP, `16` ARP, `8` NDP, `4` IPv4 reassembly, `2` IPv6 reassembly, `4` DNS, `4` IGMPv2, `4` MLDv2 slots), `sizeof(tcpip_stack_system_t) = 358,024 B` (`349.63 KiB <= 384 KiB`).
- **Tiny MCU profile (`-DTCPIP_PROFILE_TINY=1`)**: `2` TCP, `2` UDP, `4` ARP slots and optional modules disabled (`ipv4_reass`, `ipv6_icmpv6`, `ndp_neighbor`, `ipv6_reass`, `dhcpv4_client`, `dns_resolver`, `igmpv2_host`, `mldv2_host`, `dhcpv6_client`), fitting in **`50,128 B` (`48.95 KiB <= 56 KiB`)** of static RAM with zero IPv6/control RAM/Flash overhead.

### Execution Modes & Code Size (`-Os`)

- **Bare-metal polled (`FSA_HOST_NO_SYS=1`, `libtcpip_stack_nosys.a`)**: Single-threaded polled loop with zero locks, threads, or heap protocol allocations; FreeRTOS adapter (`FSA_HOST_FREERTOS`) and ARM Cortex-M3 bare-metal QEMU `mps2-an385` execution ([demo/cortex_m_check.py](demo/cortex_m_check.py)) are verified in CI (`Thumb-2 .text <= 75 KiB`, `.data+.bss <= 64 KiB`).
- **Hosted actor thread (`FSA_HOST_NO_SYS=0`, `libtcpip_stack_posix.a`)**: Dedicated single-writer background stack thread with condition variables for blocking `tcpip_sock.h` sockets (`TCPIP_AF_INET` & `TCPIP_AF_INET6`) and Linux TAP networking.

| Profile / Target | Generated `-Os` `.text` | Static `tcpip_stack_system_t` RAM |
|---|---:|---:|
| Standard Dual-Stack (Apple Clang arm64, 17 objects) | **`209,067 B` (`204.17 KiB`)** | **`358,024 B` (`349.63 KiB`)** |
| Standard Dual-Stack (Linux GCC x86_64, 17 objects) | **`215,654 B` (`210.60 KiB <= 240 KiB`)** | **`358,024 B` (`<= 384 KiB`)** |
| Standard Dual-Stack (Linux Clang x86_64, 17 objects) | **`228,729 B` (`223.37 KiB <= 240 KiB`)** | **`<= 384 KiB`** |
| Tiny MCU (Apple Clang arm64, 8 objects) | **`90,026 B` (`87.92 KiB`)** | **`50,128 B` (`48.95 KiB`)** |
| Tiny MCU (Linux GCC x86_64, 8 objects) | **`92,713 B` (`90.54 KiB <= 115 KiB`)** | **`50,128 B` (`<= 56 KiB`)** |

### `-O2` Throughput (`make stack-bench`)

| Workload | Measured Result |
|---|---:|
| Generated RFC 1071 checksum (`1460 B` x `200,000`) | **5,703.61 MiB/s** |
| End-to-end UDP TX + RX (`1400 B` x `20,000`) | **579.78 kpps** (**6,493.51 Mbps**) |
| End-to-end TCP `8 MiB` bulk stream | **2,599.61 Mbps** |
| End-to-end TCP `64 B` ping-pong RTT | **5.79 µs / iter** |

## Building, Testing, Fuzzing & Coverage

All build and test outputs go out-of-tree (default `/tmp/tcpip-stack-out` via Make or an external build folder via CMake).

```sh
# Run Python unit & regression tests (11/11 checks including composition DAG & forbidden-identifier scan)
make test

# Build Standard & Tiny libraries, verify size budgets, and check FreeRTOS port compilation
make stack-build stack-tiny OUT=/tmp/tcpip-stack-out

# ARM Cortex-M3 bare-metal Thumb-2 build & QEMU mps2-an385 self-test
make stack-cortex-m OUT=/tmp/tcpip-stack-out

# Functional suites (31 NO_SYS=1 / 32 POSIX / FSA_STRICT), ASan+UBSan, TSan, 20k wire fuzz, Clang 50k libFuzzer, llvm-cov >= 85%
make stack-test stack-asan stack-tsan stack-fuzz stack-libfuzzer stack-cov OUT=/tmp/tcpip-stack-out

# Run isolated Linux netns + /dev/net/tun Dual-Stack kernel interop (ICMPv4/v6, fragmented pings, neigh, UDP, 64KiB + concurrent TCP)
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap --netns

# Check static system composition + Lean certificate sync (122 DAG nodes, 164 edges, max rank 15, max fanout 3, 0 cycles)
make stack-composition

# Verify byte-identical C99 regeneration & all 16 Lean 4.35.0 timed + safety + composition proofs (zero sorry)
make stack-regen FRAMEWORK=../Formal-Spec-Agent
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out
```

Measured local `llvm-cov` coverage (`make stack-cov`): **`87.36%` total lines**, **`90.11%` generated C lines**, and **`92.23%` functions**.

## Formal Verification Summary

Every module under `model/arch/` and `model/stack/` passes `Formal-Spec-Agent`'s `lean-timed-check` under Lean `4.35.0` (pinned to commit `ebeec480b3c67f526b1c806bab6d46bc4e9b8c12`) with **zero `sorry`** and standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`). On top of the per-module contracts, [SafetyTheorems.lean](formal/stack/SafetyTheorems.lean) + [ModuleSafetyAudit.lean](formal/stack/ModuleSafetyAudit.lean) prove **7 universal multi-step trace-safety theorems** for every reachable snapshot (`112` instantiated audits across all `16` modules), and [SystemCompositionCert.lean](formal/stack/SystemCompositionCert.lean) proves cross-module **DAG acyclicity**, **bounded cascade depth (`<= 15`)**, and **Lyapunov termination of the FIFO event bus**:

| Layer | Module | Generated Prefix | States | Raw Firings | Conflict Groups | Multi-Step Safety Theorems |
|---|---|---|---:|---:|---:|---:|
| Arch | `arch/sys_port` | `fsa_sys_port` | 3 | 9 | 9 | 7/7 |
| Arch | `arch/frame_pool` | `fsa_frame_pool` | 1 | 3 | 3 | 7/7 |
| Arch | `arch/stack_actor` | `fsa_stack_actor` | 3 | 9 | 8 | 7/7 |
| L2 | `stack/arp_neighbor` | `fsa_arp` | 3 | 22 | 14 | 7/7 |
| L3 | `stack/ipv4_reass` | `fsa_reass` | 2 | 9 | 4 | 7/7 |
| L2/L3 | `stack/eth_ipv4_icmp` | `fsa_eth_ip` | 1 | 34 | 11 | 7/7 |
| L2/L3 v6 | `stack/ipv6_icmpv6` | `fsa_ip6` | 1 | 73 | 23 | 7/7 |
| L2 v6 | `stack/ndp_neighbor` | `fsa_ndp` | 5 | 39 | 20 | 7/7 |
| L3 v6 | `stack/ipv6_reass` | `fsa_reass6` | 2 | 13 | 4 | 7/7 |
| L3 v6 | `stack/mldv2_host` | `fsa_mldv2` | 3 | 15 | 12 | 7/7 |
| L4 | `stack/udp_endpoint` | `fsa_udp` | 3 | 13 | 13 | 7/7 |
| L4 | `stack/tcp_connection` | `fsa_tcp` | 11 | 207 | 96 | 7/7 |
| Control | `stack/dhcpv4_client` | `fsa_dhcp` | 6 | 52 | 41 | 7/7 |
| Control | `stack/dns_resolver` | `fsa_dns` | 3 | 17 | 12 | 7/7 |
| Control | `stack/igmpv2_host` | `fsa_igmp` | 3 | 14 | 10 | 7/7 |
| Control v6 | `stack/dhcpv6_client` | `fsa_dhcp6` | 8 | 52 | 40 | 7/7 |
| **Total** | **16 modules** | **`tcpip_stack`** | **58** | **581** | **320** | **112/112 + 3 sys certs** |

For deeper details on each area, check [spec/README.md](spec/README.md), [model/README.md](model/README.md), [formal/README.md](formal/README.md), [code/README.md](code/README.md), [tests/README.md](tests/README.md), and [demo/README.md](demo/README.md).
