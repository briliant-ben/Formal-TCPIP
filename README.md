# TCPIP-Model

A compact, bare-metal-friendly C99 TCP/IPv4 network stack generated directly from formal protocol models and verified end-to-end with Lean 4.35.0, powered by [Formal-Spec-Agent](https://github.com/briliant-ben/Formal-Spec-Agent).

Instead of hand-writing tricky C state machines for ARP queues, IPv4 reassembly, TCP congestion control, IGMPv2 multicast, or DHCP/DNS timers, every protocol module and software-architecture controller (`sys_port`, `frame_pool`, `stack_actor`) is modeled declaratively in Protocol IR 0.6 under [model/](model/) and compiled into readable C99 under [code/generated/stack/](code/generated/stack/). The thin OS/wire/TAP adapter ([code/host_runtime.h](code/host_runtime.h), [code/host_runtime.c](code/host_runtime.c)) and lightweight POSIX-style socket wrapper ([code/tcpip_sock.h](code/tcpip_sock.h), [code/tcpip_sock.c](code/tcpip_sock.c)) contain zero protocol logic.

Alongside the 11-module stack, the original **v1 minimal single-endpoint prototype** (`v1-minimal-prototype`, [code/generated/protocol.c](code/generated/protocol.c), [demo/live_demo.py](demo/live_demo.py)) remains preserved and tested in CI. TLS, HTTP, IPv6, Wi-Fi, and BLE are outside the current scope (IPv4 edge-case hardening is complete; IPv6 is planned next).

## How the Project Is Organized

- [spec/](spec/) — RFC source bindings plus protocol and software-architecture specifications (`spec/arch/`, `spec/stack/`).
- [model/](model/) — Declarative IR 0.6 models for the 11 stack/architecture modules, the system wiring spec ([tcpip-stack-system.json](model/tcpip-stack-system.json)), and the v1 endpoint model.
- [formal/](formal/) — Lean 4.35.0 kernel proof harnesses (`formal/stack/`, `formal/lean/`) and the static system-composition & DAG termination checker ([verify_system_composition.py](formal/stack/verify_system_composition.py)).
- [code/](code/) — Compile-time configuration profiles ([tcpip_config.h](code/tcpip_config.h)), generated C99 snapshots ([code/generated/stack/](code/generated/stack/)), `host_runtime.{h,c}`, `tcpip_sock.{h,c}`, and build/regeneration scripts.
- [tests/](tests/) — Python regression gates ([test_case_study.py](tests/test_case_study.py), [test_generated_stack.py](tests/test_generated_stack.py)), C99 functional suites ([stack_suite.c](tests/stack_suite.c)), and strict wire fuzzer ([stack_fuzz.c](tests/stack_fuzz.c)).
- [demo/](demo/) — Out-of-tree demos, MCU selftest, and benchmarks: UDP loopback trace capture ([stack_demo.py](demo/stack_demo.py)), ARM Cortex-M3 bare-metal QEMU check ([cortex_m_check.py](demo/cortex_m_check.py)), Linux `/dev/net/tun` kernel interop ([stack_tap_demo.c](demo/stack_tap_demo.c), [tap_interop.py](demo/tap_interop.py)), throughput benchmark ([stack_bench.c](demo/stack_bench.c)), and v1 trace archive.

## Protocol Coverage & Profiles

The IPv4 stack includes:
- **L2/L3**: Ethernet II, 16-entry ARP neighbor cache, RFC 791 IPv4 + 4-entry longest-prefix match static routes (`fsa_host_add_route`), 2-/3-fragment MTU split & out-of-order reassembly (`ipv4_reass`), RFC 792 ICMP Echo & Destination Unreachable, IPv4 multicast MAC `01:00:5e:...` filtering, and RFC 2236 IGMPv2 host membership (`igmpv2_host`: Join, General Query, Report Suppression, Leave).
- **L4**: RFC 768 multi-endpoint UDP (`udp_endpoint`) and RFC 9293/6298/5681/6582/7323/2018 11-state TCP (`tcp_connection`) with NewReno recovery, Window Scale, Timestamps/RTT estimation, SACK reporting, and 2-slot out-of-order coalescing.
- **Control**: RFC 2131 DHCPv4 DORA client (`dhcpv4_client`) and RFC 1035 DNS A-record stub resolver (`dns_resolver`).

Two compile-time profiles are configured via [code/tcpip_config.h](code/tcpip_config.h) (all capacities and optional module toggles remain overridable with `#ifndef`):

- **Standard profile (default)**: All 11 modules enabled (`12` TCP, `16` UDP, `16` ARP, `4` reassembly, `4` DNS, `4` IGMPv2 slots), `sizeof(tcpip_stack_system_t) = 284,960 B` (`278.28 KiB <= 280 KiB`).
- **Tiny MCU profile (`-DTCPIP_PROFILE_TINY=1`)**: `2` TCP, `2` UDP, `4` ARP slots and optional modules disabled (`ipv4_reass`, `dhcpv4_client`, `dns_resolver`, `igmpv2_host`), fitting in **`47,320 B` (`46.21 KiB <= 56 KiB`)** of static RAM.

### Execution Modes & Code Size (`-Os`)

- **Bare-metal polled (`FSA_HOST_NO_SYS=1`, `libtcpip_stack_nosys.a`)**: Single-threaded polled loop with zero locks, threads, or heap protocol allocations; FreeRTOS adapter (`FSA_HOST_FREERTOS`) and ARM Cortex-M3 bare-metal QEMU `mps2-an385` execution ([demo/cortex_m_check.py](demo/cortex_m_check.py)) are verified in CI (`Thumb-2 .text <= 75 KiB`, `.data+.bss <= 64 KiB`).
- **Hosted actor thread (`FSA_HOST_NO_SYS=0`, `libtcpip_stack_posix.a`)**: Dedicated single-writer background stack thread with condition variables for blocking `tcpip_sock.h` sockets and Linux TAP networking.

| Profile / Target | Generated `-Os` `.text` | Static `tcpip_stack_system_t` RAM |
|---|---:|---:|
| Standard (Apple Clang arm64, 12 objects) | **`107,219 B` (`104.71 KiB`)** | **`284,960 B` (`278.28 KiB`)** |
| Standard (Clang x86_64, 12 objects) | **`123,974 B` (`121.07 KiB`)** | `<= 280 KiB` |
| Tiny (Apple Clang arm64, 8 objects) | **`83,870 B` (`81.90 KiB`)** | **`47,320 B` (`46.21 KiB`)** |
| Tiny (Clang x86_64, 8 objects) | **`96,409 B` (`94.15 KiB`)** | `<= 56 KiB` |

### `-O2` Throughput (`make stack-bench`)

| Workload | Measured Result |
|---|---:|
| Generated RFC 1071 checksum (`1460 B` x `200,000`) | **9,634.41 MiB/s** |
| End-to-end UDP TX + RX (`1400 B` x `20,000`) | **479.03 kpps** (**5,365.14 Mbps**) |
| End-to-end TCP `8 MiB` bulk stream | **2,281.37 Mbps** |
| End-to-end TCP `64 B` ping-pong RTT | **7.63 µs / iter** |

## Quick Socket Example (`code/tcpip_sock.h`)

```c
#include "host_runtime.h"
#include "tcpip_sock.h"

fsa_host_stack_t *st = fsa_host_create(my_tx_cb, my_ctx, NULL);
fsa_host_init_if(st, t0, ip, mask, gw, mac, 1500U);

tcpip_sock_ctx_t socks;
tcpip_sock_init(&socks, st);

int fd = tcpip_socket(&socks, TCPIP_SOCK_STREAM);
tcpip_sockaddr_t addr = {{0, 0, 0, 0}, 8080U};
tcpip_bind(&socks, fd, &addr, t0);
tcpip_listen(&socks, fd, 4, t0);

tcpip_sockaddr_t peer;
int client = tcpip_accept(&socks, fd, &peer, 1000U);
```

## Building, Testing, and Formal Checks

All build and test outputs go out-of-tree (default `/tmp/tcpip-stack-out` via Make or an external build folder via CMake) so the working tree stays clean.

### Using CMake

```sh
cmake -S . -B /tmp/tcpip-cmake -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/tcpip-cmake -j
ctest --test-dir /tmp/tcpip-cmake --output-on-failure
```

Pass `-DTCPIP_STACK_STRICT=ON` for runtime contract/invariant checks (`-DFSA_STRICT=1`), and `-DTCPIP_PROFILE_TINY=ON` for the Tiny MCU profile.

### Using Make

```sh
# Run Python unit tests, v1 checks, Standard & Tiny builds, functional suites, DAG check, and TAP compile
make test

# Build Standard & Tiny libraries, verify size budgets, and check FreeRTOS port compilation
make stack-build stack-tiny OUT=/tmp/tcpip-stack-out

# ARM Cortex-M3 bare-metal Thumb-2 build & QEMU mps2-an385 self-test
make stack-cortex-m OUT=/tmp/tcpip-stack-out

# Functional suites (11 NO_SYS=1 / 12 POSIX / FSA_STRICT), ASan+UBSan, TSan, and 20k strict wire fuzz
make stack-test stack-asan stack-tsan stack-fuzz OUT=/tmp/tcpip-stack-out

# Run UDP-loopback PCAP demo and -O2 throughput benchmark
make stack-demo stack-bench OUT=/tmp/tcpip-stack-out

# Run real Linux kernel interop over /dev/net/tun TAP (requires Linux + CAP_NET_ADMIN / sudo)
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap

# Check static system composition (60 DAG nodes, 70 edges, max depth 11, 0 cycles)
make stack-composition

# Verify byte-identical C99 regeneration & all 11 Lean 4.35.0 timed proofs (zero sorry)
make stack-regen FRAMEWORK=../Formal-Spec-Agent
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out
```

## Formal Verification Summary

Every module under `model/arch/` and `model/stack/` passes `Formal-Spec-Agent`'s `lean-timed-check` under Lean `4.35.0` (pinned to commit `d7c8a040df64d6b84d43de8daad0425c5f7971e0`) with **zero `sorry`** and standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`), and [verify_system_composition.py](formal/stack/verify_system_composition.py) proves the cross-module route graph acyclic (`cycles: []`, bounded `drain_bus` depth `<= 11`):

| Layer | Module | Generated Prefix | States | Raw Firings | Conflict Groups |
|---|---|---|---:|---:|---:|
| Arch | `arch/sys_port` | `fsa_sys_port` | 3 | 9 | 9 |
| Arch | `arch/frame_pool` | `fsa_frame_pool` | 1 | 3 | 3 |
| Arch | `arch/stack_actor` | `fsa_stack_actor` | 3 | 9 | 8 |
| L2 | `stack/arp_neighbor` | `fsa_arp` | 3 | 19 | 14 |
| L3 | `stack/ipv4_reass` | `fsa_reass` | 2 | 5 | 4 |
| L2/L3 | `stack/eth_ipv4_icmp` | `fsa_eth_ip` | 1 | 28 | 9 |
| L4 | `stack/udp_endpoint` | `fsa_udp` | 3 | 10 | 10 |
| L4 | `stack/tcp_connection` | `fsa_tcp` | 11 | 144 | 74 |
| Control | `stack/dhcpv4_client` | `fsa_dhcp` | 5 | 12 | 8 |
| Control | `stack/dns_resolver` | `fsa_dns` | 3 | 10 | 8 |
| Control | `stack/igmpv2_host` | `fsa_igmp` | 3 | 14 | 10 |
| **Total** | **11 modules** | **`tcpip_stack`** | **38** | **263** | **157** |

For deeper details on each area, check [spec/README.md](spec/README.md), [model/README.md](model/README.md), [formal/README.md](formal/README.md), [code/README.md](code/README.md), [tests/README.md](tests/README.md), and [demo/README.md](demo/README.md).
