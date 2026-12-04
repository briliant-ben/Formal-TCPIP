# Generated C

## 1. 14-Module Generated Dual-Stack TCP/IP (v4+v6) (`generated/stack/`)

[generated/stack/](generated/stack/) is generated directly from
`model/tcpip-stack-system.json` and the 14 IR `0.6` models via `Formal-Spec-Agent`
`system-codegen` (`fsa-system-v1` + `c99-lib-v1`), pinned in
[stack_framework.json](stack_framework.json) (`526cb04efbfa6dca2e27237a0b5c962e2ede62ba`):

- [tcpip_config.h](tcpip_config.h): compile-time profile header (`TCPIP_PROFILE_TINY` vs Standard Dual-Stack) overriding slot capacities, per-byte-variable capacities, `bus_pool` size, and optional module toggles (`ipv4_reass`, `ipv6_icmpv6`, `ndp_neighbor`, `ipv6_reass`, `dhcpv4_client`, `dns_resolver`, `igmpv2_host`).
- `fsa_lib_runtime.h` + `tcpip_stack.{h,c}`: shared runtime primitives, shared circular `bus_pool`, per-variable packed byte storage, slot allocators, `bytes_len` L3 routing, and software-architecture hooks (`309,728 B` / `302.47 KiB` Standard and `47,488 B` / `46.38 KiB` Tiny `tcpip_stack_system_t` RAM).
- `fsa_{sys_port,frame_pool,stack_actor,eth_ip,arp,reass,ip6,ndp,reass6,udp,tcp,dhcp,dns,igmp}.{h,c}`: generated C99 state machines (`167,898 B` / `163.96 KiB` arm64 and `194,591 B` / `190.03 KiB` x86_64 Standard; `86,244 B` / `84.22 KiB` arm64 and `99,209 B` / `96.88 KiB` x86_64 Tiny `-Os` `.text`; budgets `<= 220 KiB` / `<= 115 KiB`).
- [host_runtime.h](host_runtime.h) & [host_runtime.c](host_runtime.c): thin protocol-agnostic OS/wire/PCAP/Linux-TAP adapter supporting `FSA_HOST_NO_SYS=1`, POSIX `pthread` actor mode (`FSA_HOST_NO_SYS=0`), `FSA_HOST_FREERTOS`, and IPv6/SLAAC/NDP/DNS6 wrappers.
- [tcpip_sock.h](tcpip_sock.h) & [tcpip_sock.c](tcpip_sock.c): thin BSD/POSIX-style dual-stack socket facade (`TCPIP_AF_INET` & `TCPIP_AF_INET6`: `tcpip_socket_af`, `tcpip_bind6`, `tcpip_accept6`, `tcpip_connect6`, `tcpip_sendto6`, `tcpip_recvfrom6`, `tcpip_resolve6`, alongside IPv4 wrappers) over `fsa_host_stack_t`.

```sh
python3 code/build_stack.py --out /tmp/tcpip-stack-build --run-size-check --check-freertos
python3 code/build_stack.py --out /tmp/tcpip-stack-tiny --tiny --run-size-check --check-freertos
python3 code/regenerate_stack.py --framework ../Formal-Spec-Agent --verify
```

## 2. Preserved v1 Standalone Snapshot (`generated/protocol.c`)

[generated/protocol.c](generated/protocol.c) (`SHA256`:
`42386d6a7b2c7c7081a3b189b707c5141f4967b381c2fcaebb54484ac91b64ae`) and
[generated/manifest.json](generated/manifest.json) remain untouched and pinned to
[framework.json](framework.json) (`500a9a3daf779c48a1678744e32521bc1fd5f2aa`):

```sh
python3 code/build.py --out /tmp/tcpip-case-001 --run-example
python3 code/regenerate.py --framework /path/to/framework-v1 --out /tmp/tcpip-regen-001
```

Next: [tests](../tests/README.md).
