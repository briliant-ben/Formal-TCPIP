# TCPIP-Model

A compact, bare-metal-friendly C99 TCP/IPv4 network stack generated directly from formal protocol models and verified end-to-end with Lean 4.35.0, powered by [Formal-Spec-Agent](https://github.com/briliant-ben/Formal-Spec-Agent).

Instead of hand-writing tricky C state machines for ARP queues, IPv4 reassembly, TCP sliding windows, or DHCP/DNS timers, every protocol module and software-architecture controller (`sys_port`, `frame_pool`, `stack_actor`) is modeled declaratively in Protocol IR 0.6 under [model/](model/) and compiled into readable C99 under [code/generated/stack/](code/generated/stack/). The thin OS/wire/TAP adapter ([code/host_runtime.h](code/host_runtime.h), [code/host_runtime.c](code/host_runtime.c)) and lightweight POSIX-style socket wrapper ([code/tcpip_sock.h](code/tcpip_sock.h), [code/tcpip_sock.c](code/tcpip_sock.c)) contain zero protocol logic.

Alongside the 10-module stack, the original **v1 minimal single-endpoint prototype** (`v1-minimal-prototype`, [code/generated/protocol.c](code/generated/protocol.c), [demo/live_demo.py](demo/live_demo.py)) remains preserved and tested in CI. TLS, HTTP, IPv6, Wi-Fi, and BLE are intentionally outside the scope of this library.

## How the Project Is Organized

- [spec/](spec/) — RFC source bindings plus protocol and software-architecture specifications (`spec/arch/`, `spec/stack/`).
- [model/](model/) — Declarative IR 0.6 models for the 10 stack/architecture modules, the system wiring spec ([tcpip-stack-system.json](model/tcpip-stack-system.json)), and the v1 endpoint model.
- [formal/](formal/) — Lean 4.35.0 kernel proof harnesses (`formal/stack/`, `formal/lean/`) and the static system-composition & DAG termination checker ([verify_system_composition.py](formal/stack/verify_system_composition.py)).
- [code/](code/) — Generated C99 snapshots (`code/generated/stack/`), `host_runtime.{h,c}`, `tcpip_sock.{h,c}`, and build/regeneration scripts.
- [tests/](tests/) — Python regression gates ([test_case_study.py](tests/test_case_study.py), [test_generated_stack.py](tests/test_generated_stack.py)), C99 functional suites ([stack_suite.c](tests/stack_suite.c)), and strict wire fuzzer ([stack_fuzz.c](tests/stack_fuzz.c)).
- [demo/](demo/) — Out-of-tree demos and benchmarks: UDP loopback trace capture ([stack_demo.py](demo/stack_demo.py)), Linux `/dev/net/tun` kernel interop ([stack_tap_demo.c](demo/stack_tap_demo.c), [tap_interop.py](demo/tap_interop.py)), throughput benchmark ([stack_bench.c](demo/stack_bench.c)), and v1 trace archive.

## Execution Modes & Footprint

You can embed the generated stack either completely bare-metal or on top of an RTOS/OS:

- **Bare-metal polled (`FSA_HOST_NO_SYS=1`, `libtcpip_stack_nosys.a`)**: Single-threaded polled loop with zero locks, threads, or heap protocol allocations; FreeRTOS adapter compilation (`FSA_HOST_FREERTOS`) is verified in `make stack-build`.
- **Hosted actor thread (`FSA_HOST_NO_SYS=0`, `libtcpip_stack_posix.a`)**: Dedicated single-writer background stack thread with condition variables, supporting blocking calls in `tcpip_sock.h` and real Linux TAP networking.

Thanks to per-variable byte capacities (`byte_var_caps`) and a shared circular inter-module message pool (`bus_pool`), the full 10-module `tcpip_stack_system_t` fits in **`263,304 B` (`257.13 KiB`)** of static RAM (down 6.2x from `1.56 MiB`) across `12` concurrent TCP connections, `16` UDP endpoints, `16` ARP entries, and `4` IPv4 reassembly contexts.

### Code Size (`-Os`, 11 generated objects)

| Architecture | `-Os` `.text` / `__TEXT` | Budget |
|---|---:|---:|
| Apple Clang arm64 | **`73,642 B` (`71.92 KiB`)** | `<= 90 KiB` |
| Clang x86_64 | **`87,187 B` (`85.14 KiB`)** | `<= 90 KiB` |

Arm64 per-object breakdown: `fsa_tcp.o` `20,822 B`, `fsa_eth_ip.o` `14,426 B`, `tcpip_stack.o` `11,222 B`, `fsa_dhcp.o` `7,152 B`, `fsa_dns.o` `5,134 B`, `fsa_reass.o` `4,848 B`, `fsa_arp.o` `4,786 B`, `fsa_udp.o` `2,354 B`, `fsa_sys_port.o` `1,096 B`, `fsa_stack_actor.o` `1,002 B`, `fsa_frame_pool.o` `800 B`.

### `-O2` Throughput (`make stack-bench`)

| Workload | Measured Result |
|---|---:|
| Generated RFC 1071 checksum (`1460 B` x `200,000`) | **9,885.44 MiB/s** |
| End-to-end UDP TX + RX (`1400 B` x `20,000`) | **564.96 kpps** (**6,327.50 Mbps**) |
| End-to-end TCP `8 MiB` bulk stream | **3,026.06 Mbps** |
| End-to-end TCP `64 B` ping-pong RTT | **5.36 µs / iter** |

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

Pass `-DTCPIP_STACK_STRICT=ON` to enable runtime contract and invariant assertions (`-DFSA_STRICT=1`) in `tcpip_stack_nosys` and `tcpip_stack_posix`.

### Using Make

```sh
# Run Python unit tests, v1 checks, stack build/suite smoke, composition DAG check, and TAP compile
make test

# Build libraries + verify <= 90 KiB .text, <= 280 KiB RAM, and FreeRTOS port compilation
make stack-build OUT=/tmp/tcpip-stack-out

# Functional suites (NO_SYS=1, NO_SYS=0 actor, FSA_STRICT), ASan+UBSan, TSan, and 20k strict wire fuzz
make stack-test stack-asan stack-tsan stack-fuzz OUT=/tmp/tcpip-stack-out

# Run UDP-loopback PCAP demo and -O2 throughput benchmark
make stack-demo stack-bench OUT=/tmp/tcpip-stack-out

# Run real Linux kernel interop over /dev/net/tun TAP (requires Linux + CAP_NET_ADMIN / sudo)
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap

# Check static system composition (52 DAG nodes, 60 edges, max depth 11, 0 cycles)
make stack-composition

# Verify byte-identical C99 regeneration & all 10 Lean 4.35.0 timed proofs (zero sorry)
make stack-regen FRAMEWORK=../Formal-Spec-Agent
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out
```

## Formal Verification Summary

Every module under `model/arch/` and `model/stack/` passes `Formal-Spec-Agent`'s `lean-timed-check` under Lean `4.35.0` (pinned to commit `4dcf12fd6d4c66ef3688a8d48d467e9abb2f52c8`) with **zero `sorry`** and standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`), and [verify_system_composition.py](formal/stack/verify_system_composition.py) proves the cross-module route graph acyclic (`cycles: []`, bounded `drain_bus` depth `<= 11`):

| Layer | Module | Generated Prefix | States | Raw Firings | Conflict Groups |
|---|---|---|---:|---:|---:|
| Arch | `arch/sys_port` | `fsa_sys_port` | 3 | 9 | 9 |
| Arch | `arch/frame_pool` | `fsa_frame_pool` | 1 | 3 | 3 |
| Arch | `arch/stack_actor` | `fsa_stack_actor` | 3 | 9 | 8 |
| L2 | `stack/arp_neighbor` | `fsa_arp` | 3 | 19 | 14 |
| L3 | `stack/ipv4_reass` | `fsa_reass` | 2 | 5 | 4 |
| L2/L3 | `stack/eth_ipv4_icmp` | `fsa_eth_ip` | 1 | 22 | 7 |
| L4 | `stack/udp_endpoint` | `fsa_udp` | 3 | 10 | 10 |
| L4 | `stack/tcp_connection` | `fsa_tcp` | 11 | 144 | 74 |
| Control | `stack/dhcpv4_client` | `fsa_dhcp` | 5 | 12 | 8 |
| Control | `stack/dns_resolver` | `fsa_dns` | 3 | 10 | 8 |
| **Total** | **10 modules** | **`tcpip_stack`** | **35** | **243** | **145** |

For deeper details on each area, check [spec/README.md](spec/README.md), [model/README.md](model/README.md), [formal/README.md](formal/README.md), [code/README.md](code/README.md), [tests/README.md](tests/README.md), and [demo/README.md](demo/README.md).
