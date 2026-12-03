# Generated C

## 1. 11-Module Generated TCP/IPv4 Stack (`generated/stack/`)

[generated/stack/](generated/stack/) is generated directly from
`model/tcpip-stack-system.json` and the 11 IR `0.6` models via `Formal-Spec-Agent`
`system-codegen` (`fsa-system-v1` + `c99-lib-v1`), pinned in
[stack_framework.json](stack_framework.json) (`f8a61a860a019999d87e857dc6efa05fce8d93b0`):

- [tcpip_config.h](tcpip_config.h): compile-time profile header (`TCPIP_PROFILE_TINY` vs Standard) overriding slot capacities, per-byte-variable capacities, `bus_pool` size, and optional module toggles (`ipv4_reass`, `dhcpv4_client`, `dns_resolver`, `igmpv2_host`).
- `fsa_lib_runtime.h` + `tcpip_stack.{h,c}`: shared runtime primitives, shared circular `bus_pool`, per-variable packed byte storage, slot allocators, and software-architecture hooks (`284,960 B` / `278.28 KiB` Standard and `47,320 B` / `46.21 KiB` Tiny `tcpip_stack_system_t` RAM).
- `fsa_{sys_port,frame_pool,stack_actor,eth_ip,arp,reass,udp,tcp,dhcp,dns,igmp}.{h,c}`: generated C99 state machines (`108,607 B` / `106.06 KiB` arm64 Standard, `84,686 B` / `82.70 KiB` arm64 Tiny `-Os` `.text`; host x86_64/arm64 budgets `<= 140 KiB` / `<= 110 KiB`).
- [host_runtime.h](host_runtime.h) & [host_runtime.c](host_runtime.c): thin protocol-agnostic OS/wire/PCAP/Linux-TAP adapter supporting `FSA_HOST_NO_SYS=1`, POSIX `pthread` actor mode (`FSA_HOST_NO_SYS=0`), and `FSA_HOST_FREERTOS`.
- [tcpip_sock.h](tcpip_sock.h) & [tcpip_sock.c](tcpip_sock.c): thin BSD/POSIX-style socket facade (`tcpip_socket`, `tcpip_bind`, `tcpip_listen`, `tcpip_accept`, `tcpip_connect`, `tcpip_send`, `tcpip_recv`, `tcpip_sendto`, `tcpip_recvfrom`, `tcpip_close`, `tcpip_resolve`) over `fsa_host_stack_t`.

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
