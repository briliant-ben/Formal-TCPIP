# Generated C

## 1. 10-Module Generated TCP/IPv4 Stack (`generated/stack/`)

[generated/stack/](generated/stack/) is generated directly from
`model/tcpip-stack-system.json` and the 10 IR `0.6` models via `Formal-Spec-Agent`
`system-codegen` (`fsa-system-v1` + `c99-lib-v1`), pinned in
[stack_framework.json](stack_framework.json) (`4dcf12fd6d4c66ef3688a8d48d467e9abb2f52c8`):

- `fsa_lib_runtime.h` + `tcpip_stack.{h,c}`: shared runtime primitives, shared circular `bus_pool`, per-variable packed byte storage, slot allocators, and software-architecture hooks (`263,304 B` / `257.13 KiB` total `tcpip_stack_system_t` RAM).
- `fsa_{sys_port,frame_pool,stack_actor,eth_ip,arp,reass,udp,tcp,dhcp,dns}.{h,c}`: generated C99 state machines (`73,642 B` / `71.92 KiB` arm64 and `87,187 B` / `85.14 KiB` x86_64 total `-Os` `.text` across all 11 `.o` files).
- [host_runtime.h](host_runtime.h) & [host_runtime.c](host_runtime.c): thin protocol-agnostic OS/wire/PCAP/Linux-TAP adapter supporting `FSA_HOST_NO_SYS=1`, POSIX `pthread` actor mode (`FSA_HOST_NO_SYS=0`), and `FSA_HOST_FREERTOS`.
- [tcpip_sock.h](tcpip_sock.h) & [tcpip_sock.c](tcpip_sock.c): thin BSD/POSIX-style socket facade (`tcpip_socket`, `tcpip_bind`, `tcpip_listen`, `tcpip_accept`, `tcpip_connect`, `tcpip_send`, `tcpip_recv`, `tcpip_sendto`, `tcpip_recvfrom`, `tcpip_close`, `tcpip_resolve`) over `fsa_host_stack_t`.

```sh
python3 code/build_stack.py --out /tmp/tcpip-stack-build --run-size-check --check-freertos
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
