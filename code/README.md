# Formal-TCPIP Library & Generated C

## 1. Dual-Stack TCP/IP (v4+v6) Library Layout (`code/`)

[generated/stack/](generated/stack/) is generated directly from
`model/tcpip-stack-system.json` and the 18 IR `0.6` modules via `Formal-Spec-Agent`
`system-codegen` (`fsa-system-v1` + `c99-lib-v1`), pinned in
[stack_framework.json](stack_framework.json) (`31e5678a3e3e26cf0f89f5fc558ebb0b45658213`):

- `include/`: public C/C++ headers (`extern "C"` guarded):
  - [include/tcpip_config.h](include/tcpip_config.h): compile-time profile header (`TCPIP_PROFILE_TINY` vs Standard Dual-Stack) overriding slot capacities, `bus_pool` size, and optional module toggles.
  - [include/tcpip_os_port.h](include/tcpip_os_port.h): OS, lock, condition/semaphore wait, monotonic clock, and thread port ABI isolating the core stack from OS/RTOS headers.
  - [include/host_runtime.h](include/host_runtime.h): protocol-agnostic runtime adapter, virtual Ethernet wire, PCAP capture, UDP loopback wire, DNS `PTR`/`TXT`/`SRV` + compressed name decode + `TC=1` DNS-over-TCP fallback, and TAP interface declarations.
  - [include/tcpip_sock.h](include/tcpip_sock.h): BSD/POSIX-style dual-stack socket facade (`TCPIP_AF_INET` & `TCPIP_AF_INET6`, `SO_REUSEADDR`, `SO_BROADCAST`, `IP_TTL`/`IP_MULTICAST_TTL`, `IPV6_UNICAST_HOPS`/`IPV6_MULTICAST_HOPS`, `IP_ADD_MEMBERSHIP`/`DROP`, `IPV6_JOIN_GROUP`/`LEAVE`, `MSG_PEEK`/`MSG_DONTWAIT`/`MSG_NOSIGNAL`, `tcpip_inet_pton`/`ntop`, `tcpip_getaddrinfo`/`freeaddrinfo`, `TCPIP_TCP_NODELAY`, `TCPIP_SO_KEEPALIVE`, `TCPIP_IPV6_V6ONLY`) over `fsa_host_stack_t`.
  - [include/tcpip_mdns.h](include/tcpip_mdns.h): RFC 6762 mDNS + RFC 6763 DNS-SD responder and browser (`224.0.0.251:5353` / `[ff02::fb]:5353`, `QU` bit, `TTL=0` goodbye).
- `src/`: OS-independent runtime, socket facade, and mDNS responder:
  - [src/host_runtime.c](src/host_runtime.c), [src/tcpip_sock.c](src/tcpip_sock.c), and [src/tcpip_mdns.c](src/tcpip_mdns.c).
- `ports/`: selectable OS & wire port implementations:
  - [ports/nosys/tcpip_os_port_nosys.c](ports/nosys/tcpip_os_port_nosys.c): single-threaded / bare-metal (`FSA_HOST_NO_SYS=1`) port with clock callback hook.
  - [ports/posix/tcpip_os_port_posix.c](ports/posix/tcpip_os_port_posix.c) & [ports/posix/tcpip_wire_posix.c](ports/posix/tcpip_wire_posix.c): POSIX `pthread` actor mode (`FSA_HOST_NO_SYS=0`), `127.0.0.1` UDP loopback wire bridge, and Linux `/dev/net/tun` TAP bridge.
  - [ports/freertos/tcpip_os_port_freertos.c](ports/freertos/tcpip_os_port_freertos.c): standard FreeRTOS task/semaphore/queue port (`FSA_HOST_FREERTOS=1`).
- `generated/stack/`: generated C99 state machines (`fsa_lib_runtime.h`, `tcpip_stack.{h,c}`, and `fsa_*.{h,c}`).
- `profiles/`: Target-Platform Non-Functional Requirements (`fsa-nfr-v1` in [profiles/standard.nfr.json](profiles/standard.nfr.json), [profiles/tiny.nfr.json](profiles/tiny.nfr.json), [profiles/cortex-m3.nfr.json](profiles/cortex-m3.nfr.json)) and Lean bounds certificate ([profiles/bounds-cert.json](profiles/bounds-cert.json)) governing Stage 1 parameter bounds, Stage 2 codegen control / proof-carrying elision / static resource contracts, and Stage 3 empirical budgets (excluded from standalone release archives).
- `tv/`: IR-to-C99 Translation Validation coverage inventory ([tv/coverage-inventory.json](tv/coverage-inventory.json), [tv/coverage-summary.md](tv/coverage-summary.md)); excluded from standalone release archives.
- `tools/`: [tools/build_stack.py](tools/build_stack.py), [tools/check_nfr.py](tools/check_nfr.py), [tools/regenerate_stack.py](tools/regenerate_stack.py), [tools/run_tv.py](tools/run_tv.py), [tools/package_release.py](tools/package_release.py), and [tools/author_models.py](tools/author_models.py).
- `cmake/`: [cmake/FormalTCPIPConfig.cmake.in](cmake/FormalTCPIPConfig.cmake.in) for `find_package(FormalTCPIP)`.

CMake targets exported at the repository root: `FormalTCPIP::nosys` (`tcpip_stack_nosys`), `FormalTCPIP::posix` (`tcpip_stack_posix`), and optional `FormalTCPIP::freertos` (`-DTCPIP_ENABLE_FREERTOS=ON`), along with compatibility aliases `tcpip::nosys`, `tcpip::posix`, and `tcpip::freertos`.

```sh
python3 code/tools/check_nfr.py --framework ../Formal-Spec-Agent
python3 code/tools/build_stack.py --out /tmp/tcpip-stack-build --run-size-check --check-freertos
python3 code/tools/build_stack.py --out /tmp/tcpip-stack-tiny --tiny --run-size-check --check-freertos
python3 code/tools/regenerate_stack.py --framework ../Formal-Spec-Agent --verify
make stack-tv-inventory FRAMEWORK=../Formal-Spec-Agent
make stack-tv MODULE=frame_pool FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=sys_port FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=stack_actor FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=udp_endpoint FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=arp_neighbor FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=sntp_client FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=igmpv2_host FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=mldv2_host FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=ndp_neighbor FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=autoip_client FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=dns_resolver FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=ipv4_reass FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv MODULE=ipv6_reass FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv-negative FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv-system FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-tv-out
make stack-tv-cbmc FRAMEWORK=../Formal-Spec-Agent OUT=/tmp/tcpip-tv-out
python3 code/tools/package_release.py --version 1.1.0 --out /tmp/formal-tcpip-release
```

Next: [tests](../tests/README.md).
