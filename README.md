# Formal-TCPIP

> Repository: [briliant-ben/Formal-TCPIP](https://github.com/briliant-ben/Formal-TCPIP) · License: [Apache-2.0](LICENSE)

**Formal-TCPIP** is a compact, OS-independent, bare-metal-friendly C99/C++ Dual-Stack TCP/IP (IPv4 + IPv6) network stack generated directly from formal protocol models and verified end-to-end with Lean 4.35.0, powered by [Formal-Spec-Agent](https://github.com/briliant-ben/Formal-Spec-Agent).

Instead of hand-writing brittle C state machines for ARP/NDP queues, IEEE 802.1Q VLAN tagging, IPv4/IPv6 reassembly, TCP congestion control, SLAAC/DAD, IGMPv2/MLDv2 multicast, AutoIP, SNTP, or DHCPv4/DHCPv6/DNS timers, every protocol module and software-architecture controller (`sys_port`, `frame_pool`, `stack_actor`) is modeled declaratively in Protocol IR 0.6 under [model/](model/) and compiled into readable C99 under [code/generated/stack/](code/generated/stack/). The OS-independent adapter ([code/include/host_runtime.h](code/include/host_runtime.h), [code/src/host_runtime.c](code/src/host_runtime.c)) delegates all synchronization, clocks, threads, and wire/TAP I/O through [tcpip_os_port.h](code/include/tcpip_os_port.h) and selectable backends under [code/ports/](code/ports/) (`nosys`, `posix`, `freertos`) with zero vendor SDK dependencies. [tcpip_sock.h](code/include/tcpip_sock.h) provides a BSD/POSIX-style dual-stack socket API (`socket`/`bind`/`listen`/`accept`/`connect`/`send`/`recv`/`poll`/`select`/`fcntl`/`shutdown`/`getsockname`/`getpeername`, `SO_REUSEADDR`/`SO_BROADCAST`/`IP_TTL`/`IP_ADD_MEMBERSHIP`/`MSG_PEEK`/`MSG_DONTWAIT`/`MSG_NOSIGNAL`, `tcpip_inet_pton`/`ntop`, `tcpip_getaddrinfo`, and Raw IPv4/IPv6 sockets), alongside [tcpip_mdns.h](code/include/tcpip_mdns.h) for RFC 6762 mDNS + RFC 6763 DNS-SD (`.local` service discovery and `getaddrinfo` integration).

Alongside the 18-module Dual-Stack system, the event-driven HTTP/1.1 + OpenSSL TLS 1.2/1.3 demo ([demo/stack_http_tls_demo.c](demo/stack_http_tls_demo.c), [demo/http_tls_interop.py](demo/http_tls_interop.py)) is tested end-to-end against `curl` over Linux `ip netns` TAP in CI. Wi-Fi and BLE link layers are outside the repository scope.

## Quick Integration

Download the standalone library archive (`formal-tcpip-<version>.tar.gz` or `.zip`) from [GitHub Releases](https://github.com/briliant-ben/Formal-TCPIP/releases) — it contains only the distributable library (`include/`, `src/`, `ports/`, `generated/stack/`, `CMakeLists.txt`, `LICENSE`) with zero formal-proof scripts, benchmarks, or vendor SDK code.

### CMake (`add_subdirectory` or `find_package`)

```cmake
# Option 1: vendor/subdirectory
add_subdirectory(third_party/formal-tcpip)
target_link_libraries(my_app PRIVATE FormalTCPIP::nosys)   # bare-metal / polled (FSA_HOST_NO_SYS=1)
# or:
target_link_libraries(my_app PRIVATE FormalTCPIP::posix)   # POSIX pthread actor (FSA_HOST_NO_SYS=0)
# or (with FreeRTOS headers in target include path):
# set(TCPIP_ENABLE_FREERTOS ON CACHE BOOL "" FORCE)
# target_link_libraries(my_app PRIVATE FormalTCPIP::freertos)

# Option 2: system/prefix install + find_package
# cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --install build --prefix /opt/formal-tcpip
find_package(FormalTCPIP REQUIRED)
target_link_libraries(my_app PRIVATE FormalTCPIP::posix)
```

All headers in [code/include/](code/include/) carry `extern "C"` guards for direct `#include` from C++17+ projects, and bare-metal / custom RTOS targets can supply a custom millisecond tick source via `fsa_os_set_clock_fn(...)` or implement [tcpip_os_port.h](code/include/tcpip_os_port.h).

## Repository Layout

- [spec/](spec/) — Protocol and software-architecture specifications (`spec/arch/`, `spec/stack/`).
- [model/](model/) — Declarative IR 0.6 models for the 18 stack/architecture modules and the system wiring spec ([tcpip-stack-system.json](model/tcpip-stack-system.json)).
- [formal/](formal/) — Lean 4.35.0 kernel proof harnesses (`formal/stack/`), universal multi-step trace-safety theorems ([SafetyTheorems.lean](formal/stack/SafetyTheorems.lean), [ModuleSafetyAudit.lean](formal/stack/ModuleSafetyAudit.lean)), and cross-module FIFO bus termination proofs ([verify_system_composition.py](formal/stack/verify_system_composition.py), [SystemCompositionCert.lean](formal/stack/SystemCompositionCert.lean)).
- [code/](code/) — Public C/C++ headers ([code/include/](code/include/)), OS-independent runtime and socket facade ([code/src/](code/src/)), selectable `nosys`/`posix`/`freertos` ports ([code/ports/](code/ports/)), CMake package templates ([code/cmake/](code/cmake/)), Target NFR specs & Lean bounds certificate ([code/profiles/](code/profiles/)), generated C99 snapshots ([code/generated/stack/](code/generated/stack/)), and build/NFR/regeneration/release tools ([code/tools/](code/tools/)).
- [tests/](tests/) — Python regression gates ([test_generated_stack.py](tests/test_generated_stack.py)), C99 functional suites ([stack_suite.c](tests/stack_suite.c)), Clang `libFuzzer` + strict wire fuzzer ([stack_fuzz.c](tests/stack_fuzz.c), [run_libfuzzer.py](tests/run_libfuzzer.py)), and the `llvm-cov` coverage gate ([run_coverage.py](tests/run_coverage.py)).
- [demo/](demo/) — Out-of-tree demos, MCU selftest, and benchmarks: UDP loopback trace capture ([stack_demo.py](demo/stack_demo.py)), ARM Cortex-M3 bare-metal QEMU check ([cortex_m_check.py](demo/cortex_m_check.py)), isolated Linux `ip netns` + `/dev/net/tun` Dual-Stack kernel interop ([stack_tap_demo.c](demo/stack_tap_demo.c), [tap_interop.py](demo/tap_interop.py)), event-driven HTTP/1.1 + OpenSSL TLS 1.2/1.3 server & `curl` interop ([stack_http_tls_demo.c](demo/stack_http_tls_demo.c), [http_tls_interop.py](demo/http_tls_interop.py)), and throughput benchmark ([stack_bench.c](demo/stack_bench.c)).

## Protocol Coverage & Profiles

The Dual-Stack IPv4 + IPv6 system includes:
- **L2 / L3 IPv4**: Ethernet II + IEEE 802.1Q VLAN tagging/filtering (`eth_ipv4_icmp` VLAN gate + `cfg.vlan_id`), 16-entry ARP neighbor cache (RFC 5227 probe conflict defense and `0.0.0.0` anti-poisoning) + gratuitous ARP (`cfg.send_garp`), RFC 791 IPv4 + 4-entry LPM static routes (`fsa_host_add_route`) + ICMPv4 Type 5 Host Redirect (`/32` host route), multi-netif LPM egress routing & interface dispatch (`fsa_host_netif_add`, up to 4 interfaces), built-in `127.0.0.1` loopback, configurable per-socket `IP_TTL` / `IP_MULTICAST_TTL` (`cfg.set_ttl`), 2-/3-fragment MTU split & RFC 1858 overlap-safe multi-fragment (>3 fragments, up to `6528` B contiguous prefix + 3 concurrent OOO holding slots) reassembly (`ipv4_reass`) with Type 11 Code 1 timeout, RFC 1191 Path MTU clamping via Type 3 Code 4 Fragmentation Needed (`[576, 1500]`), RFC 792 ICMP Echo & Destination Unreachable, RFC 2236 IGMPv2 host membership (`igmpv2_host`), and Raw IPv4 sockets (`TCPIP_SOCK_RAW` / `tcpip_socket_proto`).
- **L2 / L3 IPv6**: RFC 8200 IPv6 framing (including IEEE 802.1Q VLAN support and configurable `IPV6_UNICAST_HOPS` / `IPV6_MULTICAST_HOPS` via `cfg.set_hlim`) with Hop-by-Hop (`0`), Routing (`43`, `SegLeft=0` accept / `>0` Type 0 Param Problem), Destination Options (`60`), and Fragment (`44`) extension header walking, RFC 5722 overlap-drop multi-fragment (>3 fragments, up to `6528` B + 3 OOO holding slots) reassembly (`ipv6_reass`), destination filtering (EUI-64 link-local `fe80::`, dual GUA prefixes with preferred/valid lifetimes, `ff02::1`, solicited-node multicast, joinable multicast group slots including `ff02::fb`), RFC 3810 MLDv2 listener (`mldv2_host`: `TO_EX(4)`/`IS_EX(2)`/`TO_IN(1)` with Hop-by-Hop Router Alert), 2-entry static LPM routes (`fsa_host_add_route6`) + multi-netif IPv6 prefix & solicited-node NS egress routing, per-destination PMTU cache (`[1280, mtu6]`) with RFC 8201 Packet Too Big, 8-entry RFC 4861 NDP neighbor cache (`ndp_neighbor` with `FREE`/`INCOMPLETE`/`REACHABLE`/`STALE`/`PROBE` NUD and Redirect), RFC 4862/8106 SLAAC + DAD + RDNSS Option 25, and Raw IPv6 sockets (`TCPIP_SOCK_RAW`).
- **L4 & POSIX Sockets**: Dual-stack (IPv4 & IPv6) RFC 768 UDP (`udp_endpoint`, RFC 8200 non-zero UDPv6 checksum, `IPV6_V6ONLY`, BSD unbound TX auto-bind), RFC 9293/6298/5681/6582/7323/2018/5961/1122 11-state TCP (`tcp_connection` with simultaneous open, configurable listen backlog, Nagle + Delayed ACK / `TCP_NODELAY`, Keepalive, NewReno, Window Scale, Timestamps/RTT, 3-block SACK, 4-slot OOO coalescing, RFC 5961 challenge ACKs), plus BSD/POSIX socket parity in [code/include/tcpip_sock.h](code/include/tcpip_sock.h) (`tcpip_poll`, `tcpip_select`, `tcpip_fcntl`/`TCPIP_O_NONBLOCK`, `tcpip_shutdown`, `tcpip_getsockname`/`6`, `tcpip_getpeername`/`6`, `TCPIP_SO_RCVTIMEO`/`SNDTIMEO`, `TCPIP_SO_REUSEADDR`, `TCPIP_SO_BROADCAST`, `TCPIP_IP_TTL`/`IP_MULTICAST_TTL`, `TCPIP_IPV6_UNICAST_HOPS`/`IPV6_MULTICAST_HOPS`, `TCPIP_IP_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP` & `TCPIP_IPV6_JOIN_GROUP`/`LEAVE_GROUP` with auto-leave on close, `TCPIP_MSG_PEEK`/`MSG_DONTWAIT`/`MSG_NOSIGNAL` via `tcpip_*_flags`, `tcpip_inet_pton`/`ntop`, `tcpip_getaddrinfo`/`freeaddrinfo`, `TCPIP_EAGAIN`/`EINPROGRESS`/`EADDRINUSE`/`EACCES`). Application-layer HTTP/1.1 + OpenSSL TLS 1.2/1.3 (`BIO_s_mem()`) is demonstrated in [demo/stack_http_tls_demo.c](demo/stack_http_tls_demo.c).
- **Control & Service Discovery**: RFC 2131 DHCPv4 DORA client (`dhcpv4_client` with `BOUND`/`RENEWING`/`REBINDING` timers, `DHCPNAK`, `DHCPRELEASE`, `DHCPDECLINE`), RFC 8415 DHCPv6 client (`dhcpv6_client` Stateless + Stateful SARR/Renew/Rebind/Release), dual-stack RFC 1035/2782/3596 DNS resolver (`dns_resolver` with `A`/`AAAA`/`PTR`/`TXT`/`SRV` queries, 6-RR CNAME skip, RFC 1035 compressed label decoding, immediate `RCODE != 0` failure, TTL cache hit/expiry, and automatic `TC=1` DNS-over-TCP fallback via `dns.rx_inject`), RFC 6762 mDNS + RFC 6763 DNS-SD (`tcpip_mdns.h` over `224.0.0.251:5353` & `[ff02::fb]:5353`, `QU` unicast-response bit, `_services._dns-sd._udp.local`, `TTL=0` goodbye, integrated into `tcpip_getaddrinfo` `.local` resolution), RFC 3927 IPv4 Link-Local AutoIP (`autoip_client`: `169.254.1.0`–`169.254.254.255` probe/announce/conflict defense), and RFC 4330 dual-stack SNTP client (`sntp_client`: UDP/123 query, backoff retry, epoch offset calculation).

Two compile-time profiles and three Target-Platform NFR specifications ([code/profiles/](code/profiles/): `standard.nfr.json`, `tiny.nfr.json`, `cortex-m3.nfr.json`, plus Lean range certificate `bounds-cert.json` driving `93` proof-carrying check elisions in non-strict builds while keeping 100% checks under `-DFSA_STRICT=1`) are enforced end-to-end across [code/include/tcpip_config.h](code/include/tcpip_config.h), codegen, and CI:

- **Standard Dual-Stack profile (default)**: All 18 modules enabled (`12` TCP, `16` UDP, `16` ARP, `8` NDP, `2` IPv4 reassembly (`6528 B` + 3 OOO slots), `2` IPv6 reassembly (`6528 B` + 3 OOO slots), `4` DNS, `4` IGMPv2, `4` MLDv2 slots), `sizeof(tcpip_stack_system_t) = 380,608 B` (`371.69 KiB <= 384 KiB`).
- **Tiny MCU profile (`-DTCPIP_PROFILE_TINY=1`)**: `2` TCP, `2` UDP, `4` ARP slots and optional modules disabled (`ipv4_reass`, `ipv6_icmpv6`, `ndp_neighbor`, `ipv6_reass`, `dhcpv4_client`, `dns_resolver`, `igmpv2_host`, `mldv2_host`, `dhcpv6_client`, `autoip_client`, `sntp_client`), fitting in **`50,288 B` (`49.11 KiB <= 56 KiB`)** of static RAM with zero IPv6/control RAM/Flash overhead.

### Execution Modes & Code Size (`-Os`)

- **Bare-metal polled (`FSA_HOST_NO_SYS=1`, `FormalTCPIP::nosys`)**: Single-threaded polled loop with zero locks, threads, or heap protocol allocations; FreeRTOS port (`FormalTCPIP::freertos` / `FSA_HOST_FREERTOS`) and ARM Cortex-M3 bare-metal QEMU `mps2-an385` execution ([demo/cortex_m_check.py](demo/cortex_m_check.py)) are verified in CI (`Thumb-2 .text <= 75 KiB`, `.data+.bss <= 64 KiB`).
- **Hosted actor thread (`FSA_HOST_NO_SYS=0`, `FormalTCPIP::posix`)**: Dedicated single-writer background stack thread with condition variables for blocking/non-blocking `tcpip_sock.h` sockets (`TCPIP_AF_INET` & `TCPIP_AF_INET6`) and Linux TAP networking.

| Profile / Target | Generated `-Os` `.text` | Static `tcpip_stack_system_t` RAM |
|---|---:|---:|
| Standard Dual-Stack (Apple Clang arm64, 19 objects) | **`226,368 B` (`221.06 KiB <= 240 KiB`)** | **`380,608 B` (`371.69 KiB <= 384 KiB`)** |
| Standard Dual-Stack (Linux GCC / Clang x86_64 CI gates, 19 objects) | **`<= 240 KiB` (enforced in CI)** | **`<= 384 KiB` (enforced in CI)** |
| Tiny MCU (Apple Clang arm64, 8 objects) | **`96,795 B` (`94.53 KiB <= 115 KiB`)** | **`50,288 B` (`49.11 KiB <= 56 KiB`)** |
| Tiny MCU (Linux GCC / Clang x86_64 CI gates, 8 objects) | **`<= 115 KiB` (enforced in CI)** | **`<= 56 KiB` (enforced in CI)** |
| ARM Cortex-M3 Bare-Metal Tiny (`arm-none-eabi-gcc -Os`, CI QEMU) | **`<= 75 KiB` Thumb-2 (enforced in CI)** | **`<= 64 KiB` SRAM (enforced in CI)** |

### `-O2` Host Throughput (`make stack-bench`)

| Workload | Measured Result |
|---|---:|
| Generated RFC 1071 checksum (`1460 B` x `200,000`) | **4,792.09 MiB/s** |
| End-to-end UDP TX + RX (`1400 B` x `20,000`) | **720.10 kpps** (**8,065.10 Mbps**) |
| End-to-end TCP `8 MiB` bulk stream | **3,685.48 Mbps** |
| End-to-end TCP `64 B` ping-pong RTT | **4.55 µs / iter** |

### Embedded Hardware Reference (ESP32-C6 Wi-Fi, 3-Run Mean, `-Os`, `DIO`)

Measured over real Wi-Fi on an external hardware testbed comparing `Formal-TCPIP` (wired via the generic OS port without adding any vendor SDK code to this repository) against ESP-IDF lwIP under identical compiler optimization and link conditions:

| Benchmark Metric | Formal-TCPIP | ESP-IDF lwIP |
|---|---:|---:|
| UDP TX Throughput (`1400 B`) | **47.35 Mbps** | 45.90 Mbps |
| UDP RX Throughput (`1400 B`) | **45.85 Mbps** | 12.76 Mbps |
| UDP 64B Echo RTT (mean / p50) | **0.899 ms / 0.674 ms** | 1.360 ms / 1.072 ms |
| TCP Downlink (raw / `iperf`) | **17.19 Mbps / 17.7 Mbits/sec** | 14.49 Mbps / 15.0 Mbits/sec |
| TCP Uplink | **15.19 Mbps** | 14.32 Mbps |
| ICMP Ping | **1.465 ms** | 1.495 ms |
| Firmware Flash Image (`.bin`) | **839,456 B** | 857,136 B |

### Comparison with lwIP

| Capability Area | Formal-TCPIP v1.1 | lwIP (Comparable Profile) |
|---|---|---|
| Core IPv4/IPv6 Dual-Stack | Ethernet II, 802.1Q VLAN, ARP/NDP, SLAAC/DAD/RDNSS, IPv4/v6 Reassembly, PMTU, IGMPv2/MLDv2, UDP, 11-state TCP (NewReno/SACK/WS/TS), Raw IPv4/v6 | Core IPv4/IPv6 Dual-Stack, Ethernet/VLAN, ARP/NDP, SLAAC, Reassembly, IGMP/MLDv2, UDP, TCP, Raw |
| Control & Auto-Config | DHCPv4 (T1/T2/Release/Decline), DHCPv6 (Stateless + Stateful SARR), DNS (`A`/`AAAA`/`PTR`/`TXT`/`SRV`, CNAME-skip, compressed labels, `TC=1` TCP fallback, cache), mDNS/DNS-SD (`224.0.0.251`/`ff02::fb`), AutoIP (RFC 3927), SNTP (RFC 4330) | DHCPv4, DHCPv6, DNS, mDNS/DNS-SD, AutoIP, SNTP |
| Socket, Loopback & Multi-Netif | `socket`/`bind`/`listen`/`accept`/`connect`/`send`/`recv`/`poll`/`select`/`fcntl`/`shutdown`/`getsockname`/`getpeername`, `SO_REUSEADDR`/`BROADCAST`/`RCVTIMEO`, `IP_TTL`/`MCAST_TTL`/`ADD_MEMBERSHIP`, `IPV6_*_HOPS`/`JOIN_GROUP`, `MSG_PEEK`/`DONTWAIT`/`NOSIGNAL`, `inet_pton`/`ntop`, `getaddrinfo`; `127.0.0.1`/`::1` loopback; up to 4 netifs; `NO_SYS=1`, FreeRTOS, POSIX actor | BSD Sockets / Netconn / Raw APIs; loopback + multi-netif; `NO_SYS=1` & OS threads |
| App-Layer Integration | Event-driven HTTP/1.1 + OpenSSL TLS 1.2/1.3 (`BIO_s_mem()` over `tcpip_sock.h`), CI-verified with real `curl` over Linux `ip netns` TAP | External apps (`httpd`, `altcp_tls` with mbedTLS/OpenSSL) |
| Memory & Formal Guarantees | Zero `malloc` in generated stack; static pools; **18/18** Lean 4.35.0 timed dispatch proofs, **126/126** multi-step safety theorems, FIFO bus termination cert, ASan/UBSan/TSan + libFuzzer + `llvm-cov` | Static/custom pools or heap; manual C implementations (no machine-checked Lean proof suite) |

## Known Limitations & Roadmap

Formal-TCPIP intentionally targets bounded, formally verified host networking (without dynamic kernel allocation or unbounded router tables). The following basic or extended TCP/IP features are deferred and tracked for future releases:

- **Layer 2 (Link)**: PPP / PPPoE / SLIP serial links, 6LoWPAN mesh header compression, Proxy ARP / Proxy NDP, L2 bridging/switching, and IEEE 802.1ad QinQ double-tagging (single-tag 802.1Q VLAN is supported).
- **Layer 3 (Network / Multicast)**: IPv4/IPv6 IP Forwarding (router mode between netifs), NAT / NAPT masquerading, reassembly of datagrams exceeding `6528 B` or more than 3 concurrent non-contiguous out-of-order holes, IGMPv3 / MLDv2 Source-Specific Multicast (SSM) source-filter lists (currently SSM-compatible report framing without per-source lists), IPv4 header options (LSRR/SSRR/Timestamp; options rejected cleanly), IPsec AH/ESP, L3 ECN marking/forwarding, IPv6 Router Advertisement (RA) server mode, and DHCPv6 Prefix Delegation (`IA_PD`).
- **Layer 4 (Transport)**: TCP CUBIC / BBR congestion control (currently NewReno + 3-block SACK), TCP ECN, `URG` / out-of-band (`OOB`) data pointer, SYN Cookies, TCP Fast Open (TFO), TCP-MD5 / TCP-AO authentication, UDP-Lite, SCTP, DCCP, and QUIC.
- **Control Plane & Socket Extensions**: DHCPv4 Server, SNTP symmetric authentication / broadcast-multicast server discovery, `SO_REUSEPORT`, `SO_LINGER`, `IP_TOS` / `IPV6_TCLASS` QoS socket options, and `sendmsg` / `recvmsg` ancillary control messages (`cmsg`).

## Building, Testing, Fuzzing, Coverage & Release Packaging

All build and test outputs go out-of-tree (default `/tmp/tcpip-stack-out` via Make or an external build folder via CMake).

```sh
# Run Python unit & regression tests (composition DAG, C++17 smoke, release smoke & identifier scan)
make test

# Build Standard & Tiny libraries, verify size budgets, and check FreeRTOS port compilation
make stack-build stack-tiny OUT=/tmp/tcpip-stack-out

# Package standalone C99/C++ release archives (.tar.gz, .zip, SHA256SUMS.txt) and verify consumer builds
make stack-release VERSION=1.1.0 OUT=/tmp/formal-tcpip-out

# ARM Cortex-M3 bare-metal Thumb-2 build & QEMU mps2-an385 self-test
make stack-cortex-m OUT=/tmp/tcpip-stack-out

# Functional suites (44 NO_SYS=1 / 45 POSIX / FSA_STRICT), ASan+UBSan, TSan, 20k wire fuzz, Clang 50k libFuzzer, llvm-cov >= 85%
make stack-test stack-asan stack-tsan stack-fuzz stack-libfuzzer stack-cov OUT=/tmp/tcpip-stack-out

# Event-driven dual-stack HTTP/1.1 + OpenSSL TLS 1.2/1.3 loopback self-test (5 cases: http_v4/v6, tls13_v4/v6, tls12_v4)
make stack-http-tls OUT=/tmp/tcpip-stack-out

# Live Linux netns + /dev/net/tun curl HTTP/1.1 + HTTPS TLS 1.2/1.3 interop (plus full L3/L4 tap_interop suite)
sudo python3 demo/http_tls_interop.py --out /tmp/tcpip-http-tls --require-tap --netns
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap --netns

# Check static system composition + Lean certificate sync (148 DAG nodes, 197 edges, max rank 19, max fanout 3, 0 cycles)
make stack-composition

# Verify Target-Platform NFR Stage 1/2/3 specs & Lean bounds certificate (`code/profiles/*.nfr.json`)
make stack-nfr FRAMEWORK=../Formal-Spec-Agent

# Verify byte-identical C99 regeneration & all 18 Lean 4.35.0 timed + safety + composition proofs (zero sorry)
make stack-regen FRAMEWORK=../Formal-Spec-Agent
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out

# IR-to-C99 Translation Validation (M0 inventory, M1–M3d 13/18 modules, M4 tcpip_stack system, negative/mutation suite)
make stack-tv-inventory FRAMEWORK=../Formal-Spec-Agent
make stack-tv MODULE=frame_pool FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=sys_port FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=stack_actor FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=udp_endpoint FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=arp_neighbor FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv-negative FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv-system FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
```

Measured local `llvm-cov` coverage (`make stack-cov`): **`86.73%` total lines**, **`89.41%` generated C lines**, and **`92.93%` functions**.

## Formal Verification Summary

Every module under `model/arch/` and `model/stack/` passes `Formal-Spec-Agent`'s `lean-timed-check` under Lean `4.35.0` (pinned to commit `7bd045c9edbde1dbcae49de0d8088f68aed19977`) with **zero `sorry`** and standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`). On top of the per-module contracts, [SafetyTheorems.lean](formal/stack/SafetyTheorems.lean) + [ModuleSafetyAudit.lean](formal/stack/ModuleSafetyAudit.lean) prove **7 universal multi-step trace-safety theorems** for every reachable snapshot (`126` instantiated audits across all `18` modules), and [SystemCompositionCert.lean](formal/stack/SystemCompositionCert.lean) proves cross-module **DAG acyclicity**, **bounded cascade depth (`<= 19`)**, and **Lyapunov termination of the FIFO event bus**:

| Layer | Module | Generated Prefix | States | Raw Firings | Conflict Groups | Multi-Step Safety Theorems |
|---|---|---|---:|---:|---:|---:|
| Arch | `arch/sys_port` | `fsa_sys_port` | 3 | 9 | 9 | 7/7 |
| Arch | `arch/frame_pool` | `fsa_frame_pool` | 1 | 3 | 3 | 7/7 |
| Arch | `arch/stack_actor` | `fsa_stack_actor` | 3 | 9 | 8 | 7/7 |
| L2 | `stack/arp_neighbor` | `fsa_arp` | 3 | 25 | 14 | 7/7 |
| L3 | `stack/ipv4_reass` | `fsa_reass` | 2 | 11 | 6 | 7/7 |
| L2/L3 | `stack/eth_ipv4_icmp` | `fsa_eth_ip` | 1 | 47 | 15 | 7/7 |
| L2/L3 v6 | `stack/ipv6_icmpv6` | `fsa_ip6` | 1 | 84 | 26 | 7/7 |
| L2 v6 | `stack/ndp_neighbor` | `fsa_ndp` | 5 | 39 | 20 | 7/7 |
| L3 v6 | `stack/ipv6_reass` | `fsa_reass6` | 2 | 12 | 6 | 7/7 |
| L3 v6 | `stack/mldv2_host` | `fsa_mldv2` | 3 | 15 | 12 | 7/7 |
| L4 | `stack/udp_endpoint` | `fsa_udp` | 3 | 13 | 13 | 7/7 |
| L4 | `stack/tcp_connection` | `fsa_tcp` | 11 | 207 | 96 | 7/7 |
| Control | `stack/dhcpv4_client` | `fsa_dhcp` | 6 | 64 | 49 | 7/7 |
| Control | `stack/dns_resolver` | `fsa_dns` | 3 | 18 | 12 | 7/7 |
| Control | `stack/igmpv2_host` | `fsa_igmp` | 3 | 14 | 10 | 7/7 |
| Control v6 | `stack/dhcpv6_client` | `fsa_dhcp6` | 8 | 52 | 40 | 7/7 |
| Control | `stack/autoip_client` | `fsa_autoip` | 4 | 25 | 16 | 7/7 |
| Control | `stack/sntp_client` | `fsa_sntp` | 3 | 17 | 9 | 7/7 |
| **Total** | **18 modules** | **`tcpip_stack`** | **65** | **664** | **364** | **126/126 + 3 sys certs** |

### IR-to-C99 Translation Validation Status (M0–M3d, M4)

See [code/tv/coverage-summary.md](code/tv/coverage-summary.md) for the frozen 18-module / 664-rule inventory.

- **Covered (`lean_proved`, both `system-fast` & `system-strict`, zero `sorry`, standard axioms only)**: `13/18` modules / `210/664` rules / `844` theorems (`arch/frame_pool`: 15; `arch/sys_port`: 27 / 6 `*_cert`; `arch/stack_actor`: 22 / 2 `*_cert`; `stack/udp_endpoint`: 43; `stack/arp_neighbor`: 93 / 2 timers / 1 `*_cert`; `stack/sntp_client`: 77 / 1 timer / 1 `*_cert`; `stack/igmpv2_host`: 70 / 1 timer; `stack/mldv2_host`: 72 / 1 timer; `stack/ndp_neighbor`: 122 / 2 timers / 2 `*_cert`; `stack/autoip_client`: 94 / 1 timer / 2 `*_cert`; `stack/dns_resolver`: 79 / 2 timers / 1 `*_cert`; `stack/ipv4_reass`: 64 / 1 timer, fail-stop `guard_overflow_possible=[0..4]`, `runtime_byte_cap_rules=[3]`; `stack/ipv6_reass`: 66 / 1 timer, fail-stop `guard_overflow_possible=[0..4]`, `runtime_byte_cap_rules=[4]`), `15/40` actual C `fsa_rt_*_cert` call sites (`93` lowering records in `manifest.json`), `25/25` negative/alpha-rename mutation checks, and M4 `tcpip_stack.c` system composition TV (`62/62` routes, `10` theorems, `7/7` suite cases).
- **Not yet covered (deferred next phase with known generator blockers)**: `5/18` modules (`dhcpv4_client`: `emitsMatchIR` `rfl` unfolds ~300-byte computed-checksum packet literals and exhausts heartbeats; `dhcpv6_client`: exact-length `bvar` invariant lost across conditional `assign_bvar` in multi-chunk lockstep proofs; `ipv6_icmpv6`: generated `TVShared.lean` ~7.5 MB exceeds the 300s Lean compile timeout; `eth_ipv4_icmp` & `tcp_connection` (207 rules, 13 `*_cert`): deferred to the same generator abstraction/scalability pass). Note: `seq32` wraparound TV semantics are unit-tested in `Formal-Spec-Agent` `tests/test_tv_m3_seq32.py`.
- **TCB / Remaining assumptions**: Clang preprocessor & JSON AST dump, Python AST-to-Lean reifier, target C compiler codegen (GCC/Clang -> machine code), caller pointer validity & non-aliasing, and runtime helper functions in `fsa_lib_runtime.h` verified by CBMC `5.95.1` (`make stack-tv-cbmc`, `--unwinding-assertions --object-bits 10`, zero bugs found): `18/18` pass (`9` `external_tool_proved` unbounded scalar primitives + `9` `bounded`: `fsa_mul` 11×11 64-bit signed boundary/overflow matrix, `fsa_checksum16v` 2×18 B covering the 16-byte loop, and 7 bounded-buffer helpers; `0` `contract_dependent`).

## License

`Formal-TCPIP` is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

For deeper details on each area, check [spec/README.md](spec/README.md), [model/README.md](model/README.md), [formal/README.md](formal/README.md), [code/README.md](code/README.md), [tests/README.md](tests/README.md), and [demo/README.md](demo/README.md).
